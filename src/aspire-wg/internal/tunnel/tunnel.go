// Package tunnel runs WireGuard entirely in this process, on a TCP/IP stack of
// its own (gVisor netstack). It needs no privileges: there is no network
// interface, no route and no firewall rule. Only code in this process can reach
// the VPN, and the VPN reaches only what this process listens on.
//
// The stack does not forward packets, so peers of a relay cannot reach each
// other except through what the relay does for them.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"aspirewg/internal/wgkey"
)

const mtu = 1420

type Peer struct {
	PublicKey string
	// Allowed is what the peer's packets may come from, and what is sent to it.
	Allowed netip.Prefix
	// Endpoint is host:port; empty for a peer that connects to us.
	Endpoint  string
	Keepalive time.Duration
}

type Config struct {
	PrivateKey string
	Address    netip.Addr // our address on the VPN
	ListenPort int        // UDP; 0 picks one
	Peers      []Peer
}

type Tunnel struct {
	dev     *device.Device
	net     *netstack.Net
	address netip.Addr
	public  string

	mu    sync.Mutex
	peers map[string]Peer // by public key
	ports map[int]*boundPort
}

func Start(c Config) (*Tunnel, error) {
	private, err := wgkey.Hex(c.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("tunnel: private key: %w", err)
	}
	public, err := wgkey.Public(c.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("tunnel: private key: %w", err)
	}
	if !c.Address.IsValid() || c.Address.IsUnspecified() {
		return nil, errors.New("tunnel: no VPN address")
	}
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{c.Address}, nil, mtu)
	if err != nil {
		return nil, fmt.Errorf("tunnel: %w", err)
	}
	t := &Tunnel{
		dev: device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "")),
		net: stack, address: c.Address, public: public, peers: map[string]Peer{}, ports: map[int]*boundPort{},
	}
	err = t.dev.IpcSet("private_key=" + private + "\nlisten_port=" + strconv.Itoa(c.ListenPort) + "\n")
	if err == nil {
		err = t.dev.Up()
	}
	if err == nil {
		err = t.SetPeers(c.Peers)
	}
	if err != nil {
		t.dev.Close()
		return nil, fmt.Errorf("tunnel: %w", err)
	}
	return t, nil
}

// peerConfig returns the configuration protocol lines that add p.
func peerConfig(p Peer) (string, error) {
	key, err := wgkey.Hex(p.PublicKey)
	if err != nil {
		return "", fmt.Errorf("peer key: %w", err)
	}
	if !p.Allowed.IsValid() {
		return "", errors.New("peer without allowed addresses")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s\n", key, p.Allowed.Masked())
	if p.Endpoint != "" {
		// Resolving also guarantees the value cannot add lines of its own.
		a, err := net.ResolveUDPAddr("udp", p.Endpoint)
		if err != nil {
			return "", fmt.Errorf("peer endpoint: %w", err)
		}
		ap := a.AddrPort()
		fmt.Fprintf(&b, "endpoint=%s\n", netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	if p.Keepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", int(p.Keepalive/time.Second))
	}
	return b.String(), nil
}

// SetPeers makes the peers exactly these. Those that stay keep their session.
func (t *Tunnel) SetPeers(peers []Peer) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	want := map[string]Peer{}
	for _, p := range peers {
		want[p.PublicKey] = p
	}
	var b strings.Builder
	for key := range t.peers {
		if _, stays := want[key]; !stays {
			h, err := wgkey.Hex(key)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", h)
		}
	}
	for key, p := range want {
		if old, ok := t.peers[key]; ok && old == p {
			continue
		}
		lines, err := peerConfig(p)
		if err != nil {
			return fmt.Errorf("tunnel: %w", err)
		}
		b.WriteString(lines)
	}
	if b.Len() == 0 {
		return nil
	}
	if err := t.dev.IpcSet(b.String()); err != nil {
		return fmt.Errorf("tunnel: %w", err)
	}
	t.peers = want
	return nil
}

// DialContext opens a TCP connection through the tunnel.
func (t *Tunnel) DialContext(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return retryDial(ctx, firstDialAttempt, func(ctx context.Context) (net.Conn, error) {
		c, err := t.net.DialContextTCPAddrPort(ctx, to)
		if err != nil {
			return nil, err
		}
		return c, nil
	})
}

type settings struct {
	listenPort string
	peers      []map[string][]string
}

func (t *Tunnel) settings() (settings, error) {
	var s settings
	out, err := t.dev.IpcGet()
	if err != nil {
		return s, fmt.Errorf("tunnel: %w", err)
	}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, "=")
		switch {
		case !ok:
		case key == "public_key":
			s.peers = append(s.peers, map[string][]string{key: {value}})
		case len(s.peers) > 0:
			p := s.peers[len(s.peers)-1]
			p[key] = append(p[key], value)
		case key == "listen_port":
			s.listenPort = value
		}
	}
	return s, nil
}

// ListenPort returns the UDP port in use.
func (t *Tunnel) ListenPort() int {
	s, err := t.settings()
	if err != nil {
		return 0
	}
	port, _ := strconv.Atoi(s.listenPort)
	return port
}

// Dump describes the tunnel in the format of `wg show <interface> dump`. The
// private key is left out.
func (t *Tunnel) Dump() (string, error) {
	s, err := t.settings()
	if err != nil {
		return "", err
	}
	first := func(p map[string][]string, key, otherwise string) string {
		if v := p[key]; len(v) > 0 {
			return v[0]
		}
		return otherwise
	}
	t.mu.Lock()
	byHex := map[string]string{}
	for key := range t.peers {
		if h, err := wgkey.Hex(key); err == nil {
			byHex[h] = key
		}
	}
	t.mu.Unlock()
	lines := []string{}
	for _, p := range s.peers {
		key, ok := byHex[first(p, "public_key", "")]
		if !ok {
			continue
		}
		lines = append(lines, strings.Join([]string{
			key, "(none)", first(p, "endpoint", "(none)"), strings.Join(p["allowed_ip"], ","),
			first(p, "last_handshake_time_sec", "0"), first(p, "rx_bytes", "0"), first(p, "tx_bytes", "0"),
			first(p, "persistent_keepalive_interval", "off"),
		}, "\t"))
	}
	slices.Sort(lines)
	head := "(hidden)\t" + t.public + "\t" + s.listenPort + "\toff"
	return strings.Join(append([]string{head}, lines...), "\n") + "\n", nil
}

func (t *Tunnel) Close() error {
	t.mu.Lock()
	for _, p := range t.ports {
		p.inner.Close()
	}
	t.mu.Unlock()
	t.dev.Close()
	return nil
}
