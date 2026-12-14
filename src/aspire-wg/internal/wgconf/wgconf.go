// Package wgconf describes the VPN: addresses, the client's configuration file
// and who may reach what (see Access). It is pure.
package wgconf

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

const (
	// Interface names the client's configuration file, which has the format of
	// a WireGuard interface's.
	Interface = "wg0"
	// DefaultEnrolPort is the TCP port of the relay, outside and inside the VPN.
	DefaultEnrolPort = 51821
)

type Role string

const (
	RoleServer   Role = "server"
	RoleConsumer Role = "consumer"
)

// Network is the shared description of the VPN.
type Network struct {
	Subnet     netip.Prefix
	Endpoint   string // relay host:port as seen by clients
	ListenPort int    // relay UDP port
	RelayKey   string // relay public key
}

type Peer struct {
	Name      string
	Role      Role
	PublicKey string
	Address   netip.Addr
	Ports     []int `json:",omitempty"` // announced by a server
	// Resources is what the server says it runs, for display only.
	Resources []Resource `json:",omitempty"`
}

// RelayAddr is the relay's address: the first host address in the subnet.
func RelayAddr(p netip.Prefix) netip.Addr { return p.Masked().Addr().Next() }

// Allocate returns the lowest free host address, skipping the network
// address, the relay address and the broadcast address.
func Allocate(p netip.Prefix, used []netip.Addr) (netip.Addr, error) {
	p = p.Masked()
	relay := RelayAddr(p)
	for a := relay.Next(); p.Contains(a); a = a.Next() {
		if !p.Contains(a.Next()) { // last address: broadcast
			break
		}
		if !slices.Contains(used, a) {
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("wgconf: address pool exhausted")
}

func RenderClient(privateKey string, addr netip.Addr, n Network) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/%d\n\n", privateKey, addr, n.Subnet.Bits())
	fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		n.RelayKey, n.Endpoint, n.Subnet.Masked())
	return b.String()
}

// ParseAddress returns the interface address from a wg-quick config.
func ParseAddress(conf string) (netip.Addr, error) {
	p, err := ParsePrefix(conf)
	return p.Addr(), err
}

// ParsePrefix returns the interface address with its mask from a wg-quick config.
func ParsePrefix(conf string) (netip.Prefix, error) {
	inInterface := false
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "["):
			inInterface = strings.EqualFold(line, "[Interface]")
		case inInterface && strings.HasPrefix(line, "Address"):
			_, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			p, err := netip.ParsePrefix(strings.TrimSpace(v))
			if err != nil {
				return netip.Prefix{}, fmt.Errorf("wgconf: bad Address: %w", err)
			}
			return p, nil
		}
	}
	return netip.Prefix{}, errors.New("wgconf: no Address in [Interface]")
}

// ParseRelayKey returns the relay's public key from a client config.
func ParseRelayKey(conf string) (string, error) { return peerValue(conf, "PublicKey") }

// ParseEndpoint returns the relay's host:port from a client config.
func ParseEndpoint(conf string) (string, error) { return peerValue(conf, "Endpoint") }

func peerValue(conf, key string) (string, error) {
	inPeer := false
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "["):
			inPeer = strings.EqualFold(line, "[Peer]")
		case inPeer:
			k, v, ok := strings.Cut(line, "=")
			if ok && strings.TrimSpace(k) == key && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v), nil
			}
		}
	}
	return "", fmt.Errorf("wgconf: no %s in [Peer]", key)
}
