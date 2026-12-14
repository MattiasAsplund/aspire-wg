package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"aspirewg/internal/filelock"
	"aspirewg/internal/tunnel"
	"aspirewg/internal/wgconf"
)

// Tunnel is the userspace WireGuard device (see package tunnel).
type Tunnel interface {
	Listen(port int) (net.Listener, error)
	DialContext(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	SetPeers([]tunnel.Peer) error
	Dump() (string, error)
	Close() error
}

const (
	// tunnelLock is held by the one process that runs the tunnel. Two with the
	// same key would keep taking the connection from each other.
	tunnelLock = "tunnel.lock"
	// statusFile is where that process describes it, for `status`.
	statusFile = "status"
	keepalive  = 25 * time.Second
)

func (e Env) claimTunnel() (release func(), err error) {
	release, err = filelock.Try(e.path(tunnelLock))
	if errors.Is(err, filelock.ErrHeld) {
		return nil, fmt.Errorf("the tunnel of %s is already in use (serve, expose or connect is running): stop it first", e.Dir)
	}
	return release, err
}

// writeStatus is best effort: nothing depends on it.
func (e Env) writeStatus(t Tunnel) {
	if dump, err := t.Dump(); err == nil {
		writeFile(e.path(statusFile), []byte(dump))
	}
}

func cmdStatus(e Env) error {
	if !exists(e.path("private.key")) {
		return fmt.Errorf("status: no configuration in %s (run init or join first)", e.Dir)
	}
	release, err := filelock.Try(e.path(tunnelLock))
	if err == nil {
		release()
		fmt.Fprintln(e.Out, "the tunnel is not running: it runs while serve, expose or connect does")
		return nil
	}
	if !errors.Is(err, filelock.ErrHeld) {
		return fmt.Errorf("status: %w", err)
	}
	dump, err := os.ReadFile(e.path(statusFile))
	if err != nil {
		return fmt.Errorf("status: the tunnel is running but has not described itself yet: %w", err)
	}
	fmt.Fprint(e.Out, "the tunnel is running\n"+FormatStatus(string(dump), e.Now()))
	return nil
}

// clientConfig is an enrolled server's or consumer's side of the tunnel.
type clientConfig struct {
	enrolled bool
	private  string
	address  netip.Prefix
	relayKey string
	endpoint string
}

// readClient reads this machine's configuration, if it is a client's.
func (e Env) readClient() (clientConfig, error) {
	if exists(e.path("network.json")) {
		return clientConfig{}, errors.New("this machine is the relay host; use a server or consumer")
	}
	path := e.path(iface + ".conf")
	if !exists(path) {
		return clientConfig{}, nil
	}
	refuse := fmt.Errorf("%s already exists and is not an aspire-wg client configuration; refusing to use or overwrite it", path)
	conf, err := os.ReadFile(path)
	if err != nil {
		return clientConfig{}, fmt.Errorf("this machine is already enrolled, but its configuration cannot be read: %w", err)
	}
	c := clientConfig{enrolled: true}
	if c.address, err = wgconf.ParsePrefix(string(conf)); err != nil {
		return clientConfig{}, refuse
	}
	if c.relayKey, err = wgconf.ParseRelayKey(string(conf)); err != nil {
		return clientConfig{}, refuse
	}
	private, err := os.ReadFile(e.path("private.key"))
	if err != nil {
		return clientConfig{}, refuse
	}
	c.private = strings.TrimSpace(string(private))
	c.endpoint, _ = wgconf.ParseEndpoint(string(conf))
	return c, nil
}

// relayAt is the relay's enrolment port inside the tunnel. Its address is the
// first host address of the subnet.
func (c clientConfig) relayAt() netip.AddrPort {
	return netip.AddrPortFrom(wgconf.RelayAddr(c.address), enrolPort)
}

// startClient claims and starts this client's tunnel to its relay.
func (e Env) startClient(c clientConfig) (Tunnel, func(), error) {
	if !c.enrolled {
		return nil, nil, fmt.Errorf("no configuration in %s: run join first", e.Dir)
	}
	release, err := e.claimTunnel()
	if err != nil {
		return nil, nil, err
	}
	t, err := e.StartTunnel(tunnel.Config{
		PrivateKey: c.private, Address: c.address.Addr(),
		Peers: []tunnel.Peer{{PublicKey: c.relayKey, Allowed: c.address.Masked(), Endpoint: c.endpoint, Keepalive: keepalive}},
	})
	if err != nil {
		release()
		return nil, nil, err
	}
	return t, func() { t.Close(); release() }, nil
}

// through makes HTTP requests go through the tunnel.
func through(t Tunnel) *http.Client {
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			to, err := netip.ParseAddrPort(address)
			if err != nil {
				return nil, fmt.Errorf("the relay's address in the VPN must be numeric: %w", err)
			}
			return t.DialContext(ctx, to)
		},
	}}
}
