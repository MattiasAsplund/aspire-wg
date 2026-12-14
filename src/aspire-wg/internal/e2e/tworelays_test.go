// End-to-end test of two relays on one relay host, on one VPN:
// each has its own server and consumer, nothing may cross between them unless a
// machine has joined both, and a consumer's access ends when it goes unused.
//
//	consumer, consumer2 ── awgB ── relay ── awgA ── server, server2
//
// It needs what e2e_test.go needs:
//
//	sudo ASPIRE_WG_LXC=1 $(command -v go) test -count=1 -v -run TwoRelays ./internal/e2e
package e2e

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/lxctest"
)

func TestTwoRelaysStayIsolatedOnOneInterface(t *testing.T) {
	requireLab(t)
	h := lxctest.ExecRunner{}
	lab := &lxctest.Lab{R: h, Dir: lxcDir, Base: rootfs(t, h)}

	aspirewg, healthd, probe := build(t, h, "./cmd/aspire-wg"), build(t, h, "./internal/e2e/healthd"), build(t, h, "./internal/e2e/probe")

	t.Cleanup(func() {
		if err := lab.Close(); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	for _, b := range []string{netA.bridge, netB.bridge} {
		if err := lab.AddBridge(b); err != nil {
			t.Fatal(err)
		}
	}
	const server2Underlay, consumer2Underlay = "192.168.210.3", "192.168.211.3"
	machines := []string{"relay", "server", "server2", "consumer", "consumer2"}
	l := newVPNLab(t, lab)
	for _, s := range []lxctest.Spec{
		{Name: "relay", NICs: []lxctest.NIC{{Bridge: netA.bridge, Address: netA.relay + "/24"}, {Bridge: netB.bridge, Address: netB.relay + "/24"}}},
		{Name: "server", NICs: []lxctest.NIC{{Bridge: netA.bridge, Address: netA.server + "/24"}}},
		{Name: "server2", NICs: []lxctest.NIC{{Bridge: netA.bridge, Address: server2Underlay + "/24"}}},
		{Name: "consumer", NICs: []lxctest.NIC{{Bridge: netB.bridge, Address: netB.consumer + "/24"}}},
		{Name: "consumer2", NICs: []lxctest.NIC{{Bridge: netB.bridge, Address: consumer2Underlay + "/24"}}},
	} {
		if err := lab.AddContainer(s); err != nil {
			t.Fatal(err)
		}
		l.install(s.Name, aspirewg)
		l.put(s.Name, "/usr/local/bin/healthd", healthd, 0o755)
		l.put(s.Name, "/usr/local/bin/probe", probe, 0o755)
	}
	l.logsOnFailure(machines...)

	// A stand-in for the aspire CLI. --apphost names the file, as it names an
	// AppHost, so that one server can have two.
	for _, s := range []string{"server", "server2"} {
		l.put(s, "/usr/local/bin/aspire", []byte("#!/bin/sh\nf=/etc/apphost.json\nwhile [ $# -gt 0 ]; do [ \"$1\" = --apphost ] && f=$2; shift; done\ncat \"$f\"\n"), 0o755)
	}
	l.put("server", "/etc/apphost.json", describeJSON(5000), 0o644)
	l.put("server", "/etc/apphost-b.json", describeJSON(5001), 0o644)
	l.put("server2", "/etc/apphost.json", describeJSON(6000), 0o644)

	l.sh("relay", "ip addr add "+relayVIP+"/32 dev lo")
	for m, via := range map[string]string{"server": netA.relay, "server2": netA.relay, "consumer": netB.relay, "consumer2": netB.relay} {
		l.sh(m, "ip route add "+relayVIP+"/32 via "+via)
	}

	// Relay host: two relays. init makes the first.
	l.startRelay()
	relayA := strings.Fields(l.sh("relay", "aspire-wg relay list"))[0]
	created := regexp.MustCompile(`created relay (\S+)`).FindStringSubmatch(l.sh("relay", "aspire-wg relay create second"))
	if created == nil {
		t.Fatal("no relay ID from relay create")
	}
	relayB := created[1]

	// The same names in both relays: names belong to a relay.
	l.join("server", relayA, "server", "dev")
	l.join("consumer", relayA, "consumer", "biz")
	l.join("server2", relayB, "server", "dev")
	l.join("consumer2", relayB, "consumer", "biz")
	server, server2 := l.vpn["server"], l.vpn["server2"]
	const relayVPN = "10.213.0.1"

	l.background("server", "web", "exec healthd -listen 127.0.0.1:5000 -name web")
	l.background("server", "shared", "exec healthd -listen 127.0.0.1:5001 -name shared")
	l.background("server2", "other", "exec healthd -listen 127.0.0.1:6000 -name other")
	exposeA := "expose --relay-id " + relayA + " --interval 1s"
	l.background("server", "expose", "exec aspire-wg "+exposeA)
	l.background("server2", "expose", "exec aspire-wg expose --interval 1s")
	const connect = "connect --interval 1s"
	l.connect("consumer")
	l.connect("consumer2")
	// Listeners that no expose announces.
	l.background("server", "private", "exec healthd -listen 127.0.0.1:5002 -name private")
	l.background("consumer", "local", "exec healthd -listen 127.0.0.1:7000 -name local")
	l.background("relay", "admin", "exec healthd -listen 0.0.0.0:9999 -name admin")

	// Each consumer has its own relay's "dev".
	t.Run("each consumer reaches its own relay's server", func(t *testing.T) {
		l.t = t
		l.reaches("consumer", "dev", 5000, "web")
		l.reaches("consumer2", "dev", 6000, "other")
	})
	l.t = t
	if t.Failed() {
		return
	}

	t.Run("nothing needs privileges", func(t *testing.T) {
		l.t = t
		l.unprivileged(machines...)
	})

	t.Run("nothing crosses between the relays", func(t *testing.T) {
		l.t = t
		l.refused("consumer", "dev", 6000)
		l.refused("consumer2", "dev", 5000)
		l.hostile("consumer", connect, map[string]string{
			"connect:" + server + ":5000":  "open",
			"connect:" + server2 + ":6000": "refused",
			"dial:" + server2 + ":6000":    "refused",
		})
		l.hostile("consumer2", connect, map[string]string{
			"connect:" + server2 + ":6000": "open",
			"connect:" + server + ":5000":  "refused",
			"dial:" + server + ":5000":     "refused",
		})
		l.hostile("server", exposeA, map[string]string{
			"connect:" + server2 + ":6000": "refused",
			"dial:" + server2 + ":6000":    "refused",
		})
	})

	t.Run("peers reach nothing but announced ports, and no service on the relay host", func(t *testing.T) {
		l.t = t
		if _, err := l.get("relay", "127.0.0.1:9999"); err != nil {
			t.Fatalf("the relay host's own service does not answer: %v", err)
		}
		l.hostile("consumer", connect, map[string]string{
			"connect:" + server + ":5000":             "open",
			"connect:" + server + ":5002":             "refused",
			"connect:" + l.vpn["consumer2"] + ":7000": "refused",
			"connect:127.0.0.1:9999":                  "refused",
			"connect:" + relayVPN + ":9999":           "refused",
			"connect:" + relayVIP + ":9999":           "refused",
			"dial:" + relayVPN + ":9999":              "refused",
			"dial:127.0.0.1:9999":                     "refused",
		})
	})

	t.Run("a server shares one AppHost in each of two relays", func(t *testing.T) {
		l.t = t
		l.stop("server", "expose")
		l.join("server", relayB, "server", "laptop")
		l.background("server", "expose", "exec aspire-wg expose --interval 1s --share "+relayA+"=/etc/apphost.json --share "+relayB+"=/etc/apphost-b.json")
		l.reaches("consumer2", "laptop", 5001, "shared")
		l.reaches("consumer", "dev", 5000, "web")
		l.refused("consumer", "dev", 5001)
		l.notOffered("consumer2", "laptop", 5000)
	})

	t.Run("a consumer's access lasts only while it is used", func(t *testing.T) {
		l.t = t
		const c = "consumer2"
		addr := l.vpn[c]
		// Joining gave it a session.
		l.reaches(c, "dev", 6000, "other")
		if left, ok := l.session(addr); !ok || left < 50*time.Minute {
			t.Fatalf("after joining: %v %v", left, ok)
		}

		l.setSession(addr, 10*time.Minute)
		l.sh("relay", "aspire-wg relay delete $(aspire-wg relay create scratch | sed -n \"s/^created relay //p\")") // changes the state
		if left, ok := l.session(addr); !ok || left > 10*time.Minute {
			t.Errorf("a change to the relays changed the session: %v %v", left, ok)
		}
		l.reaches(c, "dev", 6000, "other")
		if left, ok := l.session(addr); !ok || left < 50*time.Minute {
			t.Errorf("using it did not extend the session: %v %v", left, ok)
		}

		l.setSession(addr, 3*time.Second)
		eventually(t, "the idle session to end", 20*time.Second, func() error {
			if left, ok := l.session(addr); ok {
				return fmt.Errorf("%v left", left)
			}
			return nil
		})
		l.refused(c, "dev", 6000)
		if _, ok := l.session(addr); ok {
			t.Error("a refused connection started a session")
		}
		l.sh("relay", "aspire-wg activate --relay-id "+relayB+" biz")
		l.reaches(c, "dev", 6000, "other")

		// An open connection must not outlive the session. A live stream keeps
		// renewing it, so end it the way the timeout would.
		l.stream(c, "dev", 6000)
		l.setSession(addr, 0)
		l.stalls(c)
		l.sh("relay", "aspire-wg activate --relay-id "+relayB+" biz")
		l.sh(c, "pkill curl || true")
	})

	t.Run("revoking cuts an open connection while the tunnel stays", func(t *testing.T) {
		l.t = t
		l.stop("consumer", "connect")
		l.join("consumer", relayB, "consumer", "anna")
		l.connect("consumer")
		l.reaches("consumer", "dev", 6000, "other")
		l.stream("consumer", "dev", 5000)

		l.sh("relay", "aspire-wg revoke --relay-id "+relayA+" biz")

		l.stalls("consumer")
		l.refused("consumer", "dev", 5000)
		// Its tunnel and its other membership are untouched.
		l.reaches("consumer", "dev", 6000, "other")
	})

	t.Run("deleting a relay ends its access and no other", func(t *testing.T) {
		l.t = t
		// Back into relay A, so that there is something there to survive.
		l.stop("consumer", "connect")
		l.join("consumer", relayA, "consumer", "biz")
		l.connect("consumer")
		l.reaches("consumer", "dev", 5000, "web")
		l.sh("relay", "aspire-wg relay delete "+relayB)
		l.notOffered("consumer", "dev", 6000)
		l.notOffered("consumer", "laptop", 5001)
		l.hostile("consumer", connect, map[string]string{
			"connect:" + server + ":5000":  "open",
			"connect:" + server + ":5001":  "refused",
			"connect:" + server2 + ":6000": "refused",
		})
		l.reaches("consumer", "dev", 5000, "web")
		if list := l.sh("relay", "aspire-wg relay list"); !strings.Contains(list, "dev (server) "+server) || strings.Contains(list, relayB) {
			t.Errorf("relay list:\n%s", list)
		}
	})
}
