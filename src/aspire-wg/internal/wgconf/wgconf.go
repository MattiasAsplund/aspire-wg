// Package wgconf generates WireGuard configuration for the three aspire-wg
// modes. It is pure: it takes a description of the network and returns text.
package wgconf

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	// Interface is the name of the WireGuard interface.
	Interface = "wg0"
	// DefaultEnrolPort is the TCP port of the enrolment and announce endpoint.
	DefaultEnrolPort = 51821
	// sessionTimeout is how long a consumer keeps its access without using it,
	// in nft's notation.
	sessionTimeout = "1h"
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
	EnrolPort  int    `json:",omitempty"` // TCP port of `serve`; 0 = DefaultEnrolPort
}

type Peer struct {
	Name      string
	Role      Role
	PublicKey string
	Address   netip.Addr
	Ports     []int `json:",omitempty"` // announced by a server (AutoPorts mode)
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

// RenderRelay returns the relay's wg-quick config: one peer per device, and the
// firewall for members loaded before the interface exists. The firewall is
// inline, not a file: Ubuntu's AppArmor profile lets nft under wg-quick talk to
// the kernel but not read files.
func RenderRelay(privateKey string, n Network, members []Member) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/%d\nListenPort = %d\n",
		privateKey, RelayAddr(n.Subnet), n.Subnet.Bits(), n.ListenPort)
	for _, statement := range firewall(n, members) {
		fmt.Fprintf(&b, "PreUp = nft '%s'\n", statement)
	}
	b.WriteString("PostUp = sysctl -w net.ipv4.ip_forward=1\n")
	b.WriteString("PostDown = nft delete table inet aspire_wg\n")
	seen := map[netip.Addr]bool{}
	for _, m := range members {
		if seen[m.Address] {
			continue
		}
		seen[m.Address] = true
		fmt.Fprintf(&b, "\n[Peer]\n# %s (%s)\nPublicKey = %s\nAllowedIPs = %s/32\n", m.Name, m.Role, m.PublicKey, m.Address)
	}
	return b.String()
}

// FirewallScript returns an `nft -f` script that atomically makes the aspire_wg
// table allow exactly what Access(members) grants.
func FirewallScript(n Network, members []Member) string {
	return strings.Join(firewall(n, members), "\n") + "\n"
}

// grantsPerStatement keeps each nft command line well below the system's limit.
const grantsPerStatement = 500

// firewall returns the nft statements, one per line, that bring the table up to
// date from any earlier state. It flushes and refills rather than recreating the
// table, so that other sets in it survive.
//
// Only traffic on the VPN interface is restricted. Between peers, packets pass
// only for a grant and while the consumer has a session, replies included, so
// withdrawing either also stops open connections. Every packet from a consumer
// renews its session. The session set is declared but never flushed or filled
// here. Peers may reach nothing on the relay itself but enrolment.
func firewall(n Network, members []Member) []string {
	enrol := n.EnrolPort
	if enrol == 0 {
		enrol = DefaultEnrolPort
	}
	const table = "inet aspire_wg"
	out := []string{
		"table " + table + " { set access { type ipv4_addr . ipv4_addr . inet_service; }; " +
			"set session { type ipv4_addr; flags dynamic, timeout; timeout " + sessionTimeout + "; }; " +
			"chain forward { type filter hook forward priority 0; policy accept; }; chain peers { }; " +
			"chain input { type filter hook input priority 0; policy accept; }; }",
		"flush chain " + table + " forward",
		"flush chain " + table + " peers",
		"flush chain " + table + " input",
		"flush set " + table + " access",
	}
	rule := func(chain, rule string) { out = append(out, "add rule "+table+" "+chain+" "+rule) }
	on := func(dir string) string { return dir + ` "` + Interface + `"` }
	rule("forward", on("iifname")+" "+on("oifname")+" jump peers")
	rule("forward", on("iifname")+" drop")
	rule("forward", on("oifname")+" drop")
	rule("peers", "ip saddr . ip daddr . tcp dport @access ip saddr @session update @session { ip saddr timeout "+sessionTimeout+" } accept")
	rule("peers", "ip daddr . ip saddr . tcp sport @access ip daddr @session ct state established accept")
	rule("peers", "drop")
	rule("input", on("iifname")+" ct state established,related accept")
	rule("input", on("iifname")+" tcp dport "+strconv.Itoa(enrol)+" accept")
	rule("input", on("iifname")+" icmp type echo-request accept")
	rule("input", on("iifname")+" drop")
	for grants := range slices.Chunk(Access(members), grantsPerStatement) {
		elements := make([]string, len(grants))
		for i, g := range grants {
			elements[i] = fmt.Sprintf("%s . %s . %d", g.Consumer, g.Server, g.Port)
		}
		out = append(out, "add element "+table+" access { "+strings.Join(elements, ", ")+" }")
	}
	return out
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
func ParseRelayKey(conf string) (string, error) {
	inPeer := false
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "["):
			inPeer = strings.EqualFold(line, "[Peer]")
		case inPeer:
			k, v, ok := strings.Cut(line, "=")
			if ok && strings.TrimSpace(k) == "PublicKey" && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v), nil
			}
		}
	}
	return "", errors.New("wgconf: no PublicKey in [Peer]")
}

// SessionScript returns an `nft -f` script that gives the consumer a full
// session, whether or not it has one. Deleting needs the element to exist, so it
// is added first; re-adding restarts the clock on every version of nft.
func SessionScript(consumer netip.Addr) string {
	element := " element inet aspire_wg session { " + consumer.String() + " }\n"
	return "add" + element + "delete" + element + "add" + element
}
