package cli

import (
	"fmt"
	"net"
	"net/netip"
)

// LocalNetwork is a network one of this machine's interfaces is on.
type LocalNetwork struct {
	Interface string
	Prefix    netip.Prefix // the interface's address and prefix length
}

// LocalNetworks lists the IPv4 networks of this machine's interfaces. Those
// that are down are included: they still own their addresses.
func LocalNetworks() ([]LocalNetwork, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var all []LocalNetwork
	for _, i := range ifaces {
		addrs, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		all = append(all, interfaceNetworks(i, addrs)...)
	}
	return all, nil
}

// interfaceNetworks picks the IPv4 networks of one interface. The VPN is IPv4
// only, and its subnet can never be on loopback.
func interfaceNetworks(iface net.Interface, addrs []net.Addr) []LocalNetwork {
	if iface.Flags&net.FlagLoopback != 0 {
		return nil
	}
	var all []LocalNetwork
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			all = append(all, LocalNetwork{Interface: iface.Name, Prefix: p})
		}
	}
	return all
}

// localNetworks is what join compares the VPN subnet with. It is read before
// anything is spent on the relay, so that failing here costs nothing.
func (e Env) localNetworks() ([]LocalNetwork, error) {
	if e.LocalNetworks == nil {
		return nil, nil
	}
	nets, err := e.LocalNetworks()
	if err != nil {
		return nil, fmt.Errorf("join: cannot list this machine's networks: %w", err)
	}
	return nets, nil
}

// checkSubnet refuses a VPN subnet that shares addresses with a local network:
// an address that is both here and on the VPN stays here, so the tunnel comes
// up and carries nothing.
func checkSubnet(subnet netip.Prefix, local []LocalNetwork) error {
	for _, l := range local {
		if subnet.Overlaps(l.Prefix) {
			return fmt.Errorf("the VPN subnet %s overlaps %s on this machine's interface %s; not writing configuration",
				subnet, l.Prefix.Masked(), l.Interface)
		}
	}
	return nil
}
