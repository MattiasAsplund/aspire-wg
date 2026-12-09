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
	Ports      []int  // TCP ports consumers may reach on servers; empty = all
	AutoPorts  bool   // servers announce their ports; only those are reachable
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

func RenderRelay(privateKey string, n Network, peers []Peer) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/%d\nListenPort = %d\n",
		privateKey, RelayAddr(n.Subnet), n.Subnet.Bits(), n.ListenPort)
	b.WriteString("PostUp = sysctl -w net.ipv4.ip_forward=1\n")
	for _, c := range firewall(n, peers) {
		fmt.Fprintf(&b, "PostUp = %s\n", c)
	}
	b.WriteString("PostDown = nft delete table inet aspire_wg\n")
	for _, p := range peers {
		fmt.Fprintf(&b, "\n[Peer]\n# %s (%s)\nPublicKey = %s\nAllowedIPs = %s/32\n", p.Name, p.Role, p.PublicKey, p.Address)
	}
	return b.String()
}

// firewall returns nft commands: default drop on forward, replies allowed,
// and consumers allowed to reach servers (optionally only on given TCP ports).
func firewall(n Network, peers []Peer) []string {
	cmds := []string{
		"nft add table inet aspire_wg",
		"nft add chain inet aspire_wg forward '{ type filter hook forward priority 0; policy drop; }'",
		"nft add rule inet aspire_wg forward 'ct state established,related accept'",
	}
	for _, rule := range accessRules(n, peers) {
		cmds = append(cmds, fmt.Sprintf("nft add rule inet aspire_wg forward '%s accept'", rule))
	}
	return cmds
}

// FirewallScript returns an `nft -f` script that atomically replaces the
// aspire_wg table with the rules for the current peers. PostUp only runs when
// the interface comes up, so the relay applies this after every peer change.
func FirewallScript(n Network, peers []Peer) string {
	var b strings.Builder
	b.WriteString("table inet aspire_wg\ndelete table inet aspire_wg\n")
	b.WriteString("table inet aspire_wg {\n\tchain forward {\n\t\ttype filter hook forward priority 0; policy drop;\n")
	b.WriteString("\t\tct state established,related accept\n")
	for _, rule := range accessRules(n, peers) {
		fmt.Fprintf(&b, "\t\t%s accept\n", rule)
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// accessRules are the matches allowing consumers to reach servers; none while
// either role has no peers. In AutoPorts mode there is one rule per server,
// limited to the ports that server announced (a server that announced none is
// unreachable). Otherwise one rule covers all servers, limited to n.Ports if set.
func accessRules(n Network, peers []Peer) []string {
	var consumers, servers []string
	var serverPeers []Peer
	for _, p := range peers {
		switch p.Role {
		case RoleConsumer:
			consumers = append(consumers, p.Address.String())
		case RoleServer:
			servers = append(servers, p.Address.String())
			serverPeers = append(serverPeers, p)
		}
	}
	if len(consumers) == 0 || len(servers) == 0 {
		return nil
	}
	from := fmt.Sprintf("ip saddr { %s }", strings.Join(consumers, ", "))
	if n.AutoPorts {
		var rules []string
		for _, s := range serverPeers {
			if len(s.Ports) == 0 {
				continue
			}
			rules = append(rules, fmt.Sprintf("%s ip daddr %s%s", from, s.Address, dports(s.Ports)))
		}
		return rules
	}
	return []string{fmt.Sprintf("%s ip daddr { %s }%s", from, strings.Join(servers, ", "), dports(n.Ports))}
}

// dports renders " tcp dport { a, b }" for the sorted, deduplicated ports, or "" for none.
func dports(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	sorted := slices.Clone(ports)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	strs := make([]string, len(sorted))
	for i, p := range sorted {
		strs[i] = strconv.Itoa(p)
	}
	return fmt.Sprintf(" tcp dport { %s }", strings.Join(strs, ", "))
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
