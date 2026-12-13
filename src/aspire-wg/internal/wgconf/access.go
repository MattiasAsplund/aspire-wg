package wgconf

import (
	"cmp"
	"net/netip"
	"slices"
)

// Member is a device as seen from one relay.
type Member struct {
	RelayID string
	Peer
}

// Grant allows one consumer to open one TCP port on one server.
type Grant struct {
	Consumer netip.Addr
	Server   netip.Addr
	Port     int
}

// Access compiles memberships into everything consumers may reach: each
// announced port of each server, for the consumers of the same relay. It is the
// whole isolation rule; whatever it does not list must be refused. The result is
// sorted and has no duplicates. Members without a relay or an IPv4 address, and
// ports out of range, grant nothing.
func Access(members []Member) []Grant {
	usable := func(m Member) bool { return m.RelayID != "" && m.Address.Is4() }
	consumers := map[string][]netip.Addr{} // by relay
	for _, m := range members {
		if usable(m) && m.Role == RoleConsumer {
			consumers[m.RelayID] = append(consumers[m.RelayID], m.Address)
		}
	}
	var grants []Grant
	for _, m := range members {
		if !usable(m) || m.Role != RoleServer {
			continue
		}
		for _, port := range m.Ports {
			if port < 1 || port > 65535 {
				continue
			}
			for _, c := range consumers[m.RelayID] {
				grants = append(grants, Grant{Consumer: c, Server: m.Address, Port: port})
			}
		}
	}
	slices.SortFunc(grants, func(a, b Grant) int {
		return cmp.Or(a.Consumer.Compare(b.Consumer), a.Server.Compare(b.Server), cmp.Compare(a.Port, b.Port))
	})
	return slices.Compact(grants)
}
