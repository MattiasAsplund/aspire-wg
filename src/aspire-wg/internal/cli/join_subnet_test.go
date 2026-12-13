package cli

import (
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func onNetworks(nets ...LocalNetwork) func() ([]LocalNetwork, error) {
	return func() ([]LocalNetwork, error) { return nets, nil }
}

func network(iface, prefix string) LocalNetwork {
	return LocalNetwork{Interface: iface, Prefix: netip.MustParsePrefix(prefix)}
}

func assertNothingWritten(t *testing.T, env Env) {
	t.Helper()
	for _, f := range []string{"wg0.conf", "private.key", "vpn-address"} {
		if exists(env.path(f)) {
			t.Errorf("%s was written", f)
		}
	}
}

// Podman's default network is 10.88.0.0/16, and Aspire here runs on Podman.
func TestTheDefaultSubnetStaysClearOfContainerNetworks(t *testing.T) {
	env, _, _ := newEnv(t)
	mustRun(t, env, "init", "intermediate", "--endpoint", "relay.example.com:51820")
	if conf := read(t, env.path("wg0.conf")); !strings.Contains(conf, "Address = 10.213.0.1/24") {
		t.Errorf("relay is not on the default subnet:\n%s", conf)
	}
	n, err := loadNetwork(env)
	if err != nil {
		t.Fatal(err)
	}
	for _, used := range []string{"10.88.0.0/16", "10.89.0.0/16", "10.0.3.0/24", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		if n.Subnet.Overlaps(netip.MustParsePrefix(used)) {
			t.Errorf("default subnet %s overlaps %s", n.Subnet, used)
		}
	}
}

// joinable is a relay on 10.88.0.0/24, serving enrolment, with a consumer invite.
func joinable(t *testing.T) (relay Env, url, token string) {
	t.Helper()
	relayEnv, _, out := newEnv(t)
	initRelay(t, relayEnv, "--subnet", "10.88.0.0/24")
	h, err := ServeHandler(relayEnv)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	tok, _ := invite(t, relayEnv, out, "consumer")
	return relayEnv, srv.URL, tok
}

func TestJoinRefusesASubnetThatOverlapsALocalNetwork(t *testing.T) {
	for name, local := range map[string]string{
		"wider network":    "10.88.0.1/16",
		"the same network": "10.88.0.200/24",
		"inside it":        "10.88.0.9/30",
	} {
		t.Run(name, func(t *testing.T) {
			_, url, tok := joinable(t)
			env, _, _ := newEnv(t)
			env.LocalNetworks = onNetworks(network("eth0", "192.168.1.5/24"), network("podman0", local))
			_, err := run(t, env, "join", tok, "--relay", url, "--name", "biz")
			if err == nil {
				t.Fatal("joined a subnet that collides with a local network")
			}
			// The relay has already registered us, so the way back is part of the message.
			for _, want := range []string{"10.88.0.0/24", "podman0", netip.MustParsePrefix(local).Masked().String(), "revoke biz"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error does not mention %q: %v", want, err)
				}
			}
			assertNothingWritten(t, env)
		})
	}
}

func TestJoinAcceptsASubnetClearOfLocalNetworks(t *testing.T) {
	_, url, tok := joinable(t)
	env, _, _ := newEnv(t)
	env.LocalNetworks = onNetworks(network("eth0", "192.168.1.5/24"), network("podman1", "10.89.0.1/24"))
	mustRun(t, env, "join", tok, "--relay", url, "--name", "biz")
	if !exists(env.path("wg0.conf")) {
		t.Error("no configuration")
	}
}

func TestJoinKeepsTheInviteWhenLocalNetworksCannotBeListed(t *testing.T) {
	_, url, tok := joinable(t)
	env, _, _ := newEnv(t)
	env.LocalNetworks = func() ([]LocalNetwork, error) { return nil, errors.New("netlink is unhappy") }
	if _, err := run(t, env, "join", tok, "--relay", url, "--name", "biz"); err == nil || !strings.Contains(err.Error(), "netlink is unhappy") {
		t.Fatalf("got %v", err)
	}
	assertNothingWritten(t, env)
	env.LocalNetworks = onNetworks()
	mustRun(t, env, "join", tok, "--relay", url, "--name", "biz")
}

// An enrolled machine's own tunnel is on the VPN subnet; that is no collision.
func TestSecondJoinIsNotStoppedByTheOwnTunnel(t *testing.T) {
	e := newEnrolled(t)
	e.client.LocalNetworks = onNetworks(network("wg0", "10.213.0.2/24"), network("wg0", "10.88.0.2/24"))
	mustRun(t, e.client, "join", e.invite(t, "consumer"), "--name", "anna")
}

func TestRelayAPIJoinRefusesAnOverlappingSubnet(t *testing.T) {
	f := newFakeRelayAPI(t)
	env, _, _ := relayEnv(t)
	env.LocalNetworks = onNetworks(network("podman0", "10.88.0.1/16"))
	_, err := run(t, env, "join", "--relay-api", f.url, "--relay", "r-own", "--mode", "server", "--name", "dev")
	if err == nil {
		t.Fatal("joined a subnet that collides with a local network")
	}
	for _, want := range []string{"10.88.0.0/24", "podman0", `"dev"`, "remove"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q: %v", want, err)
		}
	}
	assertNothingWritten(t, env)
}

func TestRelayAPIJoinListsNetworksBeforeSigningIn(t *testing.T) {
	f := newFakeRelayAPI(t)
	env, _, _ := relayEnv(t)
	env.LocalNetworks = func() ([]LocalNetwork, error) { return nil, errors.New("netlink is unhappy") }
	_, err := run(t, env, "join", "--relay-api", f.url, "--relay", "r-own", "--mode", "server", "--name", "dev")
	if err == nil || f.signIns != 0 || len(f.calls) != 0 {
		t.Fatalf("err=%v sign-ins=%d calls=%v", err, f.signIns, f.calls)
	}
}

func TestInterfaceNetworks(t *testing.T) {
	ipNet := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	addrs := []net.Addr{ipNet("10.88.0.1/16"), ipNet("fe80::1/64")}
	// A bridge with nothing attached is down, but still owns its address.
	got := interfaceNetworks(net.Interface{Name: "podman0"}, addrs)
	if want := []LocalNetwork{network("podman0", "10.88.0.1/16")}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := interfaceNetworks(net.Interface{Name: "lo", Flags: net.FlagUp | net.FlagLoopback}, []net.Addr{ipNet("127.0.0.1/8")}); len(got) != 0 {
		t.Errorf("loopback listed: %v", got)
	}
}
