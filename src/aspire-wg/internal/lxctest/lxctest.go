// Package lxctest drives classic LXC (the lxc-* tools) for end-to-end tests.
// It needs root: containers are system containers attached to host bridges
// that the test creates and removes.
package lxctest

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

type NIC struct {
	Bridge  string // host bridge the veth is attached to
	Address string // CIDR, e.g. 192.168.210.2/24
}

type Spec struct {
	Name   string
	Rootfs string
	NICs   []NIC
}

var (
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	bridgeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`) // IFNAMSIZ-1
)

// Config renders the LXC configuration. Every NIC is a veth on a named host
// bridge; the containers never touch the host network or lxcbr0.
func (s Spec) Config() (string, error) {
	if !nameRe.MatchString(s.Name) {
		return "", fmt.Errorf("lxctest: bad container name %q", s.Name)
	}
	if s.Rootfs == "" || strings.ContainsAny(s.Rootfs, "\r\n") {
		return "", errors.New("lxctest: bad rootfs path")
	}
	if len(s.NICs) == 0 {
		return "", errors.New("lxctest: a container needs at least one NIC")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "lxc.uts.name = %s\nlxc.rootfs.path = dir:%s\nlxc.arch = linux64\n", s.Name, s.Rootfs)
	b.WriteString("lxc.include = /usr/share/lxc/config/common.conf\n")
	b.WriteString("lxc.mount.auto = proc:rw sys:rw\n")
	b.WriteString("lxc.init.cmd = /bin/sleep infinity\n")
	for i, n := range s.NICs {
		if !bridgeRe.MatchString(n.Bridge) {
			return "", fmt.Errorf("lxctest: bad bridge name %q", n.Bridge)
		}
		if _, err := netip.ParsePrefix(n.Address); err != nil {
			return "", fmt.Errorf("lxctest: NIC address %q is not a CIDR: %w", n.Address, err)
		}
		fmt.Fprintf(&b, "lxc.net.%d.type = veth\nlxc.net.%d.link = %s\nlxc.net.%d.name = eth%d\nlxc.net.%d.flags = up\nlxc.net.%d.ipv4.address = %s\n",
			i, i, n.Bridge, i, i, i, i, n.Address)
	}
	return b.String(), nil
}
