// End-to-end test of two relays on one relay host, with one WireGuard interface:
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
	"strconv"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/lxctest"
)

// twoRelayLab wraps the containers of the test.
type twoRelayLab struct {
	t        *testing.T
	lab      *lxctest.Lab
	relayKey string
	vpn      map[string]string // machine -> VPN address
}

func (l *twoRelayLab) sh(name, script string) string {
	l.t.Helper()
	out, err := l.lab.Exec(name, "sh", "-ec", script)
	if err != nil {
		l.t.Fatalf("%s: %v", name, err)
	}
	return strings.TrimSpace(out)
}

// background starts a long-running command, logging to /var/log/<tag>.log.
func (l *twoRelayLab) background(name, tag, cmd string) {
	l.t.Helper()
	l.sh(name, fmt.Sprintf("setsid sh -c '%s' >/var/log/%s.log 2>&1 </dev/null &", cmd, tag))
}

// join invites the machine to a relay and runs the printed command on it. A
// machine that is already enrolled joins through its tunnel.
func (l *twoRelayLab) join(machine, relayID, role, name string) {
	l.t.Helper()
	inv := l.sh("relay", fmt.Sprintf("aspire-wg invite --relay-id %s --role %s --url %s", relayID, role, enrolURL))
	tok := regexp.MustCompile(`join (\S+) --relay`).FindStringSubmatch(inv)
	if tok == nil {
		l.t.Fatalf("no token in %q", inv)
	}
	out := l.sh(machine, fmt.Sprintf("aspire-wg join %s --relay %s --relay-key %s --name %s --mode %s", tok[1], enrolURL, l.relayKey, name, role))
	if _, enrolled := l.vpn[machine]; enrolled {
		return
	}
	a := regexp.MustCompile(`with address (\S+)`).FindStringSubmatch(out)
	if a == nil {
		l.t.Fatalf("no address in %q", out)
	}
	l.vpn[machine] = a[1]
	l.sh(machine, "aspire-wg up")
}

func (l *twoRelayLab) get(from, addr string, port int) (string, error) {
	return l.lab.Exec(from, "curl", "-sS", "--max-time", "3", "http://"+addr+":"+strconv.Itoa(port)+"/healthz")
}

// reaches waits until from gets an answer from the named service.
func (l *twoRelayLab) reaches(from, addr string, port int, service string) {
	l.t.Helper()
	eventually(l.t, fmt.Sprintf("%s reaching %s:%d", from, addr, port), 30*time.Second, func() error {
		out, err := l.get(from, addr, port)
		if err == nil && !strings.Contains(out, `"service":"`+service+`"`) {
			err = fmt.Errorf("unexpected body %q", out)
		}
		return err
	})
}

// refused fails if from gets an answer. Every use needs a reaches for the same
// address and port, or a listening would-be victim, or it proves nothing.
func (l *twoRelayLab) refused(from, addr string, port int) {
	l.t.Helper()
	if out, err := l.get(from, addr, port); err == nil {
		l.t.Errorf("%s reached %s:%d: %s", from, addr, port, out)
	}
}

// ticks counts the lines a machine's stream has delivered to /var/log/ticks.log.
func (l *twoRelayLab) ticks(name string) int {
	l.t.Helper()
	n, err := strconv.Atoi(l.sh(name, "wc -l </var/log/ticks.log"))
	if err != nil {
		l.t.Fatal(err)
	}
	return n
}

func (l *twoRelayLab) streaming(name string) {
	l.t.Helper()
	eventually(l.t, "the stream to flow", 15*time.Second, func() error {
		if n := l.ticks(name); n < 5 {
			return fmt.Errorf("%d lines", n)
		}
		return nil
	})
}

// stalls waits for the stream to stop. Silence can only be observed over a
// window; a live stream sends about ten lines in this one.
func (l *twoRelayLab) stalls(name string) {
	l.t.Helper()
	eventually(l.t, "the open stream to stop", 15*time.Second, func() error {
		before := l.ticks(name)
		time.Sleep(2 * time.Second)
		if after := l.ticks(name); after != before {
			return fmt.Errorf("still flowing: %d -> %d", before, after)
		}
		return nil
	})
}

// session returns how long the address's session on the relay still has.
func (l *twoRelayLab) session(addr string) (time.Duration, bool) {
	l.t.Helper()
	out := l.sh("relay", "nft list set inet aspire_wg session")
	m := regexp.MustCompile(regexp.QuoteMeta(addr) + ` (?:timeout \S+ )?expires ([0-9hms]+)`).FindStringSubmatch(out)
	if m == nil {
		if strings.Contains(out, addr+" ") {
			l.t.Fatalf("cannot read the expiry in:\n%s", out)
		}
		return 0, false
	}
	d, err := time.ParseDuration(m[1])
	if err != nil {
		l.t.Fatal(err)
	}
	return d, true
}

func (l *twoRelayLab) setSession(addr, timeout string) {
	l.t.Helper()
	e := "element inet aspire_wg session { " + addr
	l.sh("relay", fmt.Sprintf("printf '%%s\\n' 'add %s }' 'delete %s }' 'add %s timeout %s }' | nft -f -", e, e, e, timeout))
}

func TestTwoRelaysStayIsolatedOnOneInterface(t *testing.T) {
	requireLab(t)
	h := lxctest.ExecRunner{}
	lab := &lxctest.Lab{R: h, Dir: lxcDir, Base: rootfs(t, h)}
	h.Run("", "modprobe", "wireguard") // best effort; the container may also autoload it
	h.Run("", "modprobe", "nf_tables")

	aspirewg, healthd := build(t, h, "./cmd/aspire-wg"), build(t, h, "./internal/e2e/healthd")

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
		for path, bin := range map[string][]byte{"/usr/local/bin/aspire-wg": aspirewg, "/usr/local/bin/healthd": healthd} {
			if err := lab.Put(s.Name, path, bin, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	l := &twoRelayLab{t: t, lab: lab, vpn: map[string]string{}}

	// A stand-in for the aspire CLI. $DESCRIBE lets one server run two AppHosts.
	describe := func(machine, file string, ports ...int) {
		t.Helper()
		if err := lab.Put(machine, "/etc/"+file, describeJSON(ports...), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{"server", "server2"} {
		lab.Put(s, "/usr/local/bin/aspire", []byte("#!/bin/sh\ncat \"${DESCRIBE:-/etc/apphost.json}\"\n"), 0o755)
	}
	describe("server", "apphost.json", 5000)
	describe("server", "apphost-b.json", 5001)
	describe("server2", "apphost.json", 6000)

	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, m := range machines {
			cmd := "cat /var/log/*.log; wg show; nft list ruleset"
			out, _ := lab.Exec(m, "sh", "-c", cmd+" 2>&1")
			t.Logf("--- %s: %s\n%s", m, cmd, out)
		}
	})

	sh := l.sh
	sh("relay", "ip addr add "+relayVIP+"/32 dev lo")
	for m, via := range map[string]string{"server": netA.relay, "server2": netA.relay, "consumer": netB.relay, "consumer2": netB.relay} {
		sh(m, "ip route add "+relayVIP+"/32 via "+via)
	}

	// Relay host: two relays. init makes the first.
	initOut := sh("relay", "aspire-wg init intermediate --endpoint "+relayVIP+":"+relayWGUDP)
	m := regexp.MustCompile(`public key (\S+)`).FindStringSubmatch(initOut)
	if m == nil {
		t.Fatalf("no relay key in %q", initOut)
	}
	l.relayKey = m[1]
	sh("relay", "aspire-wg up")
	l.background("relay", "serve", "exec aspire-wg serve")
	eventually(t, "enrolment endpoint", 15*time.Second, func() error {
		_, err := lab.Exec("relay", "curl", "-s", "-o", "/dev/null", "--max-time", "2", enrolURL+"/")
		return err
	})
	relayA := strings.Fields(sh("relay", "aspire-wg relay list"))[0]
	created := regexp.MustCompile(`created relay (\S+)`).FindStringSubmatch(sh("relay", "aspire-wg relay create second"))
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
	relayVPN := "10.213.0.1"

	l.background("server", "web", "exec healthd -listen 127.0.0.1:5000 -name web")
	l.background("server", "shared", "exec healthd -listen 127.0.0.1:5001 -name shared")
	l.background("server2", "other", "exec healthd -listen 127.0.0.1:6000 -name other")
	l.background("server", "expose", "exec aspire-wg expose --relay-id "+relayA+" --interval 1s")
	l.background("server2", "expose", "exec aspire-wg expose --interval 1s")
	// Listeners that no expose announces: only the firewall protects them.
	l.background("server", "private", "exec healthd -listen "+server+":5002 -name private")
	l.background("consumer", "local", "exec healthd -listen "+l.vpn["consumer"]+":7000 -name local")
	l.background("relay", "admin", "exec healthd -listen "+relayVPN+":9999 -name admin")

	t.Run("each consumer reaches its own relay's server", func(t *testing.T) {
		l.t = t
		l.reaches("consumer", server, 5000, "web")
		l.reaches("consumer2", server2, 6000, "other")
	})

	t.Run("nothing crosses between the relays", func(t *testing.T) {
		l.t = t
		l.refused("consumer", server2, 6000)
		l.refused("consumer2", server, 5000)
		l.refused("server", server2, 6000)
	})

	t.Run("peers reach nothing but announced ports", func(t *testing.T) {
		l.t = t
		l.reaches("relay", server, 5002, "private")
		l.reaches("relay", l.vpn["consumer"], 7000, "local")
		l.refused("consumer", server, 5002)
		l.refused("server", l.vpn["consumer"], 7000)
		l.refused("consumer2", l.vpn["consumer"], 7000)
	})

	t.Run("peers reach no service on the relay host", func(t *testing.T) {
		l.t = t
		l.reaches("relay", relayVPN, 9999, "admin")
		l.refused("consumer", relayVPN, 9999)
		l.refused("server", relayVPN, 9999)
		l.sh("consumer", "ping -c1 -W2 "+relayVPN) // ping stays allowed
	})

	t.Run("traffic that does not use the VPN is still forwarded", func(t *testing.T) {
		l.t = t
		l.sh("consumer", "ip route add "+netA.server+"/32 via "+netB.relay)
		l.sh("server", "ip route add "+netB.consumer+"/32 via "+netA.relay)
		l.sh("consumer", "ping -c1 -W3 "+netA.server)
	})

	t.Run("a server shares one AppHost in each of two relays", func(t *testing.T) {
		l.t = t
		l.join("server", relayB, "server", "laptop")
		l.background("server", "expose-b", "DESCRIBE=/etc/apphost-b.json exec aspire-wg expose --relay-id "+relayB+" --interval 1s")
		l.reaches("consumer2", server, 5001, "shared")
		l.refused("consumer", server, 5001)
		l.refused("consumer2", server, 5000)
		l.reaches("consumer", server, 5000, "web")
	})

	t.Run("a consumer's access lasts only while it is used", func(t *testing.T) {
		l.t = t
		const c = "consumer2"
		addr := l.vpn[c]
		// Joining gave it a session.
		l.reaches(c, server2, 6000, "other")
		if left, ok := l.session(addr); !ok || left < 50*time.Minute {
			t.Fatalf("after joining: %v %v", left, ok)
		}

		l.setSession(addr, "10m")
		l.sh("relay", "aspire-wg relay delete $(aspire-wg relay create scratch | sed -n \"s/^created relay //p\")") // reloads
		if left, ok := l.session(addr); !ok || left > 10*time.Minute {
			t.Errorf("a reload changed the session: %v %v", left, ok)
		}
		l.reaches(c, server2, 6000, "other")
		if left, ok := l.session(addr); !ok || left < 50*time.Minute {
			t.Errorf("using it did not extend the session: %v %v", left, ok)
		}

		l.setSession(addr, "3s")
		eventually(t, "the idle session to end", 20*time.Second, func() error {
			if left, ok := l.session(addr); ok {
				return fmt.Errorf("%v left", left)
			}
			return nil
		})
		l.refused(c, server2, 6000)
		if _, ok := l.session(addr); ok {
			t.Error("a refused connection started a session")
		}
		l.sh("relay", "aspire-wg activate --relay-id "+relayB+" biz")
		l.reaches(c, server2, 6000, "other")

		// An open connection must not outlive the session. A live stream keeps
		// renewing it, so end it the way the timeout would.
		l.background(c, "ticks", "exec curl -sSN --max-time 120 http://"+server2+":6000/stream")
		l.streaming(c)
		l.sh("relay", "nft delete element inet aspire_wg session { "+addr+" }")
		l.stalls(c)
		l.sh("relay", "aspire-wg activate --relay-id "+relayB+" biz")
		l.sh(c, "pkill curl || true")
	})

	t.Run("revoking cuts an open connection while the tunnel stays", func(t *testing.T) {
		l.t = t
		l.join("consumer", relayB, "consumer", "anna")
		l.reaches("consumer", server2, 6000, "other")
		l.background("consumer", "ticks", "exec curl -sSN --max-time 120 http://"+server+":5000/stream")
		l.streaming("consumer")

		l.sh("relay", "aspire-wg revoke --relay-id "+relayA+" biz")

		l.stalls("consumer")
		l.refused("consumer", server, 5000)
		// Its tunnel and its other membership are untouched.
		l.reaches("consumer", server2, 6000, "other")
	})

	t.Run("deleting a relay ends its access and no other", func(t *testing.T) {
		l.t = t
		// Back into relay A, so that there is something there to survive.
		l.join("consumer", relayA, "consumer", "biz")
		l.reaches("consumer", server, 5000, "web")
		l.sh("relay", "aspire-wg relay delete "+relayB)
		l.refused("consumer2", server2, 6000)
		l.refused("consumer2", server, 5001)
		l.refused("consumer", server2, 6000)
		l.reaches("consumer", server, 5000, "web")
		if list := l.sh("relay", "aspire-wg relay list"); !strings.Contains(list, "dev (server) "+server) || strings.Contains(list, relayB) {
			t.Errorf("relay list:\n%s", list)
		}
	})
}
