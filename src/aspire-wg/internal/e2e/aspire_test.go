// End-to-end test with a real Aspire AppHost. On the server container it
// installs the Aspire CLI from https://aspire.dev, generates a web site from
// one of the CLI's templates, and runs it. Aspire picks its endpoint ports at
// random on every run, so the relay cannot know them in advance: the relay
// runs with `--ports auto` and the server's `expose` must announce the ports
// it actually forwards. The consumer must then reach every one of them.
//
//	consumer ── awgB ── relay ── awgA ── server ── awgN ══ host NAT ══ internet
//
// It is opt-in because it needs internet access and installs software from
// the network inside the server container (several minutes on the first run):
//
//	sudo ASPIRE_WG_LXC=1 ASPIRE_WG_ASPIRE=1 $(command -v go) test -count=1 -v -timeout 30m -run Aspire ./internal/e2e
//
// Besides what e2e_test.go needs it uses the host's nft and sysctl: a private
// NAT table for the server's internet access, removed again afterwards. A host
// firewall that drops forwarded traffic (firewalld, docker) can block it.
package e2e

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/discover"
	"aspirewg/internal/lxctest"
)

const (
	natBridge = "awgN"
	natHost   = "192.168.212.1"
	natServer = "192.168.212.2"
	natTable  = "aspire_wg_e2e_nat"

	// Any of the CLI's starter templates would do. This one needs no .NET SDK
	// and starts two web endpoints (an API and a front end).
	template = "aspire-ts-starter"

	// The container's lxc-attach environment is minimal.
	serverEnv = "export HOME=/root DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 ASPIRE_CONTAINER_RUNTIME=podman PATH=/root/.aspire/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; "
)

func requireAspire(t *testing.T) {
	t.Helper()
	requireLab(t)
	if os.Getenv("ASPIRE_WG_ASPIRE") != "1" {
		t.Skip("set ASPIRE_WG_ASPIRE=1 to run the Aspire end-to-end test (installs the Aspire CLI from aspire.dev inside the lab; needs internet)")
	}
}

func aspireRootfs(t *testing.T, h lxctest.Runner) string {
	t.Helper()
	if d := os.Getenv("ASPIRE_WG_LXC_ROOTFS_ASPIRE"); d != "" {
		return d
	}
	return rootfsFrom(t, h, "aspire-wg-e2e-aspire", "rootfs-aspire-node24", "image-aspire")
}

func TestAspireTemplatePortsReachConsumerThroughRelay(t *testing.T) {
	requireAspire(t)
	h := lxctest.ExecRunner{}
	lab := &lxctest.Lab{R: h, Dir: lxcDir, Base: aspireRootfs(t, h)}
	h.Run("", "modprobe", "wireguard")
	h.Run("", "modprobe", "nf_tables")
	aspirewg := build(t, h, "./cmd/aspire-wg")

	t.Cleanup(func() {
		if err := lab.Close(); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	for _, b := range []string{netA.bridge, netB.bridge, natBridge} {
		if err := lab.AddBridge(b); err != nil {
			t.Fatal(err)
		}
	}
	setupNAT(t, h)

	for _, s := range []lxctest.Spec{
		{Name: "relay", NICs: []lxctest.NIC{{Bridge: netA.bridge, Address: netA.relay + "/24"}, {Bridge: netB.bridge, Address: netB.relay + "/24"}}},
		{Name: "server", NICs: []lxctest.NIC{{Bridge: netA.bridge, Address: netA.server + "/24"}, {Bridge: natBridge, Address: natServer + "/24"}}},
		{Name: "consumer", NICs: []lxctest.NIC{{Bridge: netB.bridge, Address: netB.consumer + "/24"}}},
	} {
		if err := lab.AddContainer(s); err != nil {
			t.Fatal(err)
		}
		if err := lab.Put(s.Name, "/usr/local/bin/aspire-wg", aspirewg, 0o755); err != nil {
			t.Fatal(err)
		}
		// `podman export` leaves out /etc/hosts. Without it "localhost" does
		// not resolve and Aspire's DCP cannot allocate an address for the
		// frontend ("Service frontend should have valid address").
		hosts := "127.0.0.1 localhost " + s.Name + "\n::1 localhost ip6-localhost\n"
		if err := lab.Put(s.Name, "/etc/hosts", []byte(hosts), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dns := os.Getenv("ASPIRE_WG_DNS")
	if dns == "" {
		dns = "1.1.1.1"
	}
	if err := lab.Put("server", "/etc/resolv.conf", []byte("nameserver "+dns+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sh := func(name, script string) string {
		t.Helper()
		out, err := lab.Exec(name, "sh", "-ec", serverEnv+script)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return strings.TrimSpace(out)
	}
	background := func(name, tag, cmd string) {
		t.Helper()
		sh(name, fmt.Sprintf("setsid sh -c '%s' >/var/log/%s.log 2>&1 </dev/null &", cmd, tag))
	}
	t.Cleanup(func() {
		if t.Failed() {
			// Collect evidence while the AppHost is still running.
			for _, c := range []struct{ name, cmd string }{
				{"relay", "cat /var/log/serve.log; cat /etc/aspire-wg/state.json; nft list ruleset"},
				{"server", "cat /var/log/expose.log; wg show; ip -br addr; ss -ltnp; getent hosts localhost; cd /root/demo && aspire describe --non-interactive --nologo; for f in $(ls -t /root/.aspire/logs/* | head -4); do echo \"== $f\"; tail -n 40 $f; done"},
				{"consumer", "wg show; ip -br addr"},
			} {
				out, _ := lab.Exec(c.name, "sh", "-c", serverEnv+c.cmd+" 2>&1")
				t.Logf("--- %s: %s\n%s", c.name, c.cmd, out)
			}
		}
		// Stop the AppHost the supported way before the container goes.
		lab.Exec("server", "sh", "-c", serverEnv+"cd /root/demo && aspire stop --non-interactive --nologo")
	})

	// Underlay: as in the other lab, the relay answers on one address from
	// both segments. The server also has a route to the internet for the install.
	sh("relay", "ip addr add "+relayVIP+"/32 dev lo")
	sh("server", "ip route add "+relayVIP+"/32 via "+netA.relay)
	sh("server", "ip route add default via "+natHost)
	sh("consumer", "ip route add "+relayVIP+"/32 via "+netB.relay)

	// 1. Install the Aspire CLI on the server from aspire.dev.
	t.Run("install the Aspire CLI from aspire.dev", func(t *testing.T) {
		if _, err := lab.Exec("server", "sh", "-c", "curl -sSf --max-time 20 -o /dev/null https://aspire.dev/install.sh"); err != nil {
			t.Fatalf("the server container has no internet access (host NAT/firewall? DNS %s): %v", dns, err)
		}
		sh("server", "curl -fsSL --retry 3 https://aspire.dev/install.sh -o /tmp/install-aspire.sh && bash /tmp/install-aspire.sh")
		if v := sh("server", "aspire --version"); !regexp.MustCompile(`^\d+\.\d+`).MatchString(v) {
			t.Fatalf("unexpected `aspire --version`: %q", v)
		}
	})
	if t.Failed() {
		return
	}

	// 2. Generate the web site from a template.
	t.Run("generate the web site from a template", func(t *testing.T) {
		sh("server", "cd /root && aspire new "+template+" -n demo -o /root/demo --non-interactive --nologo --suppress-agent-init --agents none --skills none")
		sh("server", "test -f /root/demo/apphost.mts -o -f /root/demo/apphost.cs -o -f /root/demo/apphost.go -o -f /root/demo/apphost.py")
	})
	if t.Failed() {
		return
	}

	// 3. The VPN. The relay only opens what servers announce.
	initOut := sh("relay", "aspire-wg init intermediate --endpoint "+relayVIP+":"+relayWGUDP+" --ports auto")
	m := regexp.MustCompile(`public key (\S+)`).FindStringSubmatch(initOut)
	if m == nil {
		t.Fatalf("no relay key in %q", initOut)
	}
	relayKey := m[1]
	sh("relay", "aspire-wg up")
	background("relay", "serve", "exec aspire-wg serve")
	eventually(t, "enrolment endpoint", 15*time.Second, func() error {
		_, err := lab.Exec("relay", "curl", "-s", "-o", "/dev/null", "--max-time", "2", enrolURL+"/")
		return err
	})
	vpnAddr := map[string]string{}
	join := func(name, role string) {
		t.Helper()
		inv := sh("relay", "aspire-wg invite --role "+role+" --url "+enrolURL)
		tok := regexp.MustCompile(`join (\S+) --relay`).FindStringSubmatch(inv)
		if tok == nil {
			t.Fatalf("no token in %q", inv)
		}
		out := sh(name, fmt.Sprintf("aspire-wg join %s --relay %s --relay-key %s --name %s --mode %s", tok[1], enrolURL, relayKey, name, role))
		a := regexp.MustCompile(`with address (\S+)`).FindStringSubmatch(out)
		if a == nil {
			t.Fatalf("no address in %q", out)
		}
		vpnAddr[name] = a[1]
		sh(name, "aspire-wg up")
	}
	join("server", "server")
	join("consumer", "consumer")

	// 4. Run the site. Its ports are chosen by Aspire, not by us.
	sh("server", "cd /root/demo && aspire run --detach --non-interactive --nologo")
	var eps []discover.Endpoint
	eventually(t, "the AppHost to report its web endpoints", 5*time.Minute, func() error {
		out, err := lab.Exec("server", "sh", "-c", serverEnv+"cd /root/demo && aspire describe --format Json --non-interactive --nologo")
		if err != nil {
			return err
		}
		if eps, err = discover.Parse([]byte(out)); err != nil {
			return err
		}
		if len(eps) < 2 {
			return fmt.Errorf("only %d running web endpoint(s) so far", len(eps))
		}
		return nil
	})
	var want []int
	for _, e := range eps {
		want = append(want, e.Port)
	}
	slices.Sort(want)
	t.Logf("Aspire chose these ephemeral ports: %v", want)

	background("server", "expose", "cd /root/demo && exec aspire-wg expose --interval 2s")

	// 5. The ports must arrive on the relay (state and firewall) ...
	t.Run("the ephemeral ports are transferred to the relay", func(t *testing.T) {
		eventually(t, "relay state to hold the server's ports", 60*time.Second, func() error {
			out, err := lab.Exec("relay", "cat", "/etc/aspire-wg/state.json")
			if err != nil {
				return err
			}
			got, err := peerPorts([]byte(out), "server")
			if err != nil {
				return err
			}
			if !slices.Equal(got, want) {
				return fmt.Errorf("relay has %v, AppHost uses %v", got, want)
			}
			return nil
		})
		rules, err := lab.Exec("relay", "nft", "list", "chain", "inet", "aspire_wg", "forward")
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range want {
			if !regexp.MustCompile(fmt.Sprintf(`tcp dport \{[^}]*\b%d\b[^}]*\}`, p)).MatchString(rules) {
				t.Errorf("port %d is not open in the relay's firewall:\n%s", p, rules)
			}
		}
	})

	// ... and every one of them must be reachable from the consumer.
	code := func(port int) string {
		out, _ := lab.Exec("consumer", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5", fmt.Sprintf("http://%s:%d/", vpnAddr["server"], port))
		return strings.TrimSpace(out)
	}
	t.Run("the consumer reaches every port", func(t *testing.T) {
		for _, e := range eps {
			eventually(t, fmt.Sprintf("%s (port %d) from the consumer", e.Resource, e.Port), 60*time.Second, func() error {
				if c := code(e.Port); !reachable(c) {
					return fmt.Errorf("no HTTP answer (curl status %q)", c)
				}
				return nil
			})
		}
	})

	t.Run("a port nobody announced stays closed", func(t *testing.T) {
		unused := 1
		for slices.Contains(want, unused+40000) {
			unused++
		}
		if c := code(unused + 40000); reachable(c) {
			t.Errorf("port %d answered although nobody announced it", unused+40000)
		}
	})

	// 6. Stopping the AppHost closes its ports on the relay again.
	t.Run("stopping the AppHost closes the ports on the relay", func(t *testing.T) {
		sh("server", "cd /root/demo && aspire stop --non-interactive --nologo")
		eventually(t, "relay to drop the ports", 60*time.Second, func() error {
			out, err := lab.Exec("relay", "cat", "/etc/aspire-wg/state.json")
			if err != nil {
				return err
			}
			if got, err := peerPorts([]byte(out), "server"); err != nil || len(got) != 0 {
				return fmt.Errorf("relay still holds %v (%v)", got, err)
			}
			return nil
		})
		for _, p := range want {
			if c := code(p); reachable(c) {
				t.Errorf("port %d still answers after the AppHost stopped", p)
			}
		}
	})
}

// setupNAT gives the server's internet bridge a host address, enables
// forwarding and masquerades it, and undoes all of that at the end.
func setupNAT(t *testing.T, h lxctest.Runner) {
	t.Helper()
	if _, err := netip.ParsePrefix(natHost + "/24"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Run("", "ip", "addr", "add", natHost+"/24", "dev", natBridge); err != nil {
		t.Fatal(err)
	}
	old, _ := h.Run("", "sysctl", "-n", "net.ipv4.ip_forward")
	old = strings.TrimSpace(old)
	if _, err := h.Run("", "sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
		t.Fatal(err)
	}
	rules := fmt.Sprintf(`table ip %[1]s
delete table ip %[1]s
table ip %[1]s {
	chain post { type nat hook postrouting priority srcnat; ip saddr %[2]s/24 oifname != "%[3]s" masquerade; }
	chain allow { type filter hook forward priority -10; iifname "%[3]s" accept; oifname "%[3]s" ct state established,related accept; }
}
`, natTable, "192.168.212.0", natBridge)
	if _, err := h.Run(rules, "nft", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		h.Run("", "nft", "delete", "table", "ip", natTable)
		if old != "" {
			h.Run("", "sysctl", "-w", "net.ipv4.ip_forward="+old)
		}
	})
}
