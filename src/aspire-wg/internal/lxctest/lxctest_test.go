package lxctest

import (
	"strings"
	"testing"
)

func TestConfigRendersOneVethPerNIC(t *testing.T) {
	s := Spec{Name: "relay", Rootfs: "/var/lib/lxc/relay/rootfs", NICs: []NIC{
		{Bridge: "awgA", Address: "192.168.210.1/24"},
		{Bridge: "awgB", Address: "192.168.211.1/24"},
	}}
	got, err := s.Config()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"lxc.uts.name = relay",
		"lxc.rootfs.path = dir:/var/lib/lxc/relay/rootfs",
		"lxc.net.0.type = veth", "lxc.net.0.link = awgA", "lxc.net.0.name = eth0", "lxc.net.0.ipv4.address = 192.168.210.1/24", "lxc.net.0.flags = up",
		"lxc.net.1.type = veth", "lxc.net.1.link = awgB", "lxc.net.1.name = eth1", "lxc.net.1.ipv4.address = 192.168.211.1/24",
		"lxc.mount.auto = proc:rw sys:rw", // wg-quick on the relay writes net.ipv4.ip_forward
		"lxc.init.cmd = /bin/sleep infinity",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("config lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "lxc.net.2") {
		t.Errorf("unexpected third NIC:\n%s", got)
	}
}

func TestConfigNeverUsesTheHostNetwork(t *testing.T) {
	got, _ := Spec{Name: "server", Rootfs: "/r", NICs: []NIC{{Bridge: "awgA", Address: "10.0.0.2/24"}}}.Config()
	for _, bad := range []string{"type = none", "lxcbr0", "type = phys"} {
		if strings.Contains(got, bad) {
			t.Errorf("config must not contain %q:\n%s", bad, got)
		}
	}
}

func TestConfigRejectsBadSpecs(t *testing.T) {
	ok := NIC{Bridge: "awgA", Address: "10.0.0.2/24"}
	for name, s := range map[string]Spec{
		"no name":              {Rootfs: "/r", NICs: []NIC{ok}},
		"name with newline":    {Name: "a\nlxc.net.0.type = none", Rootfs: "/r", NICs: []NIC{ok}},
		"no rootfs":            {Name: "x", NICs: []NIC{ok}},
		"no NIC":               {Name: "x", Rootfs: "/r"},
		"no bridge":            {Name: "x", Rootfs: "/r", NICs: []NIC{{Address: "10.0.0.2/24"}}},
		"bridge name too long": {Name: "x", Rootfs: "/r", NICs: []NIC{{Bridge: "bridge-name-too-long", Address: "10.0.0.2/24"}}},
		"address not CIDR":     {Name: "x", Rootfs: "/r", NICs: []NIC{{Bridge: "awgA", Address: "10.0.0.2"}}},
	} {
		if _, err := s.Config(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
