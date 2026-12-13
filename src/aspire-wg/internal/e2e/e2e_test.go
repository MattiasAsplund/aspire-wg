// End-to-end test: three LXC system containers, a relay joined to two
// otherwise unconnected segments, a server on one and a consumer on the other.
// aspire-wg sets up the VPN, and the consumer must reach the server's web
// endpoints through the relay.
//
//	consumer ── awgB ── relay ── awgA ── server
//	192.168.211.2   .211.1  .210.1   192.168.210.2
//
// It needs root, the lxc-* tools, wg, ip and either podman (to build the
// rootfs from image/Containerfile) or a prepared ASPIRE_WG_LXC_ROOTFS:
//
//	sudo ASPIRE_WG_LXC=1 $(command -v go) test -count=1 -v ./internal/e2e
package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/lxctest"
)

const (
	lxcDir     = "/var/lib/lxc"
	relayVIP   = "192.168.250.1" // the relay's address as seen by both clients (on its loopback)
	relayWGUDP = "51820"
	enrolURL   = "http://" + relayVIP + ":51821"
)

var (
	netA = struct{ bridge, relay, server string }{"awgA", "192.168.210.1", "192.168.210.2"}
	netB = struct{ bridge, relay, consumer string }{"awgB", "192.168.211.1", "192.168.211.2"}
)

func describeJSON(ports ...int) []byte {
	var rs []string
	for i, p := range ports {
		rs = append(rs, fmt.Sprintf(`{"name":"svc%d-x","displayName":"svc%d","resourceType":"Project","state":"Running","urls":[{"name":"http","displayName":"http","url":"http://localhost:%d"}]}`, i, i, p))
	}
	return []byte(`{"resources":[` + strings.Join(rs, ",") + `]}`)
}

func requireLab(t *testing.T) {
	t.Helper()
	if os.Getenv("ASPIRE_WG_LXC") != "1" {
		t.Skip("set ASPIRE_WG_LXC=1 to run the LXC end-to-end test (needs root)")
	}
	if os.Geteuid() != 0 {
		t.Skip("the LXC end-to-end test needs root (bridges and system containers); run it with sudo")
	}
	for _, tool := range []string{"lxc-start", "lxc-attach", "lxc-wait", "lxc-destroy", "ip", "wg", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found", tool)
		}
	}
}

// rootfs returns a directory holding the container root filesystem, building
// it with podman on first use.
func rootfs(t *testing.T, h lxctest.Runner) string {
	t.Helper()
	if d := os.Getenv("ASPIRE_WG_LXC_ROOTFS"); d != "" {
		return d
	}
	return rootfsFrom(t, h, "aspire-wg-e2e", "rootfs", "image")
}

// rootfsFrom builds the image in contextDir with podman, tagged tag, and
// unpacks it into <cache>/<cacheName> (first use only).
func rootfsFrom(t *testing.T, h lxctest.Runner, tag, cacheName, contextDir string) string {
	t.Helper()
	cache := os.Getenv("ASPIRE_WG_LXC_CACHE")
	if cache == "" {
		cache = "/var/cache/aspire-wg-e2e"
	}
	dir := filepath.Join(cache, cacheName)
	if _, err := os.Stat(filepath.Join(dir, "usr/bin/wg")); err == nil {
		return dir
	}
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skip("no rootfs: set ASPIRE_WG_LXC_ROOTFS, or install podman to build one")
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := h.Run("", args[0], args[1:]...)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out)
	}
	t.Log("building the container rootfs (first run only)")
	must("podman", "build", "-q", "-t", tag, "-f", contextDir+"/Containerfile", contextDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	id := must("podman", "create", tag, "/bin/true")
	defer h.Run("", "podman", "rm", id)
	must("sh", "-c", `podman export "$1" | tar -x -C "$2"`, "_", id, dir)
	return dir
}

func build(t *testing.T, h lxctest.Runner, pkg string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), filepath.Base(pkg))
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func eventually(t *testing.T, what string, within time.Duration, f func() error) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		err := f()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func TestConsumerReachesServerThroughRelay(t *testing.T) {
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
	for _, s := range []lxctest.Spec{
		{Name: "relay", NICs: []lxctest.NIC{{Bridge: netA.bridge, Address: netA.relay + "/24"}, {Bridge: netB.bridge, Address: netB.relay + "/24"}}},
		{Name: "server", NICs: []lxctest.NIC{{Bridge: netA.bridge, Address: netA.server + "/24"}}},
		{Name: "consumer", NICs: []lxctest.NIC{{Bridge: netB.bridge, Address: netB.consumer + "/24"}}},
	} {
		if err := lab.AddContainer(s); err != nil {
			t.Fatal(err)
		}
		if err := lab.Put(s.Name, "/usr/local/bin/aspire-wg", aspirewg, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := lab.Put("server", "/usr/local/bin/healthd", healthd, 0o755); err != nil {
		t.Fatal(err)
	}
	// A stand-in for the aspire CLI: `expose` only needs `aspire describe`.
	lab.Put("server", "/usr/local/bin/aspire", []byte("#!/bin/sh\ncat /etc/aspire-describe.json\n"), 0o755)
	setDescribe := func(ports ...int) {
		t.Helper()
		if err := lab.Put("server", "/etc/aspire-describe.json", describeJSON(ports...), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	setDescribe()

	sh := func(name, script string) string {
		t.Helper()
		out, err := lab.Exec(name, "sh", "-ec", script)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return strings.TrimSpace(out)
	}
	// background starts a long-running command, logging to /var/log/<tag>.log.
	background := func(name, tag, cmd string) {
		t.Helper()
		sh(name, fmt.Sprintf("setsid sh -c '%s' >/var/log/%s.log 2>&1 </dev/null &", cmd, tag))
	}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, c := range []struct{ name, cmd string }{
			{"relay", "cat /var/log/serve.log; wg show; nft list ruleset"},
			{"server", "cat /var/log/expose.log; wg show; ip -br addr"},
			{"consumer", "wg show; ip -br addr"},
		} {
			out, _ := lab.Exec(c.name, "sh", "-c", c.cmd+" 2>&1")
			t.Logf("--- %s: %s\n%s", c.name, c.cmd, out)
		}
	})

	// Underlay: the relay is reachable on one shared address from both
	// segments, but the segments themselves are not connected.
	sh("relay", "ip addr add "+relayVIP+"/32 dev lo")
	sh("server", "ip route add "+relayVIP+"/32 via "+netA.relay)
	sh("consumer", "ip route add "+relayVIP+"/32 via "+netB.relay)

	t.Run("segments start out isolated", func(t *testing.T) {
		for _, c := range []struct{ from, to string }{{"server", netB.consumer}, {"consumer", netA.server}, {"consumer", netA.relay}, {"server", netB.relay}} {
			if _, err := lab.Exec(c.from, "ping", "-c1", "-W1", c.to); err == nil {
				t.Errorf("%s can reach %s without the VPN", c.from, c.to)
			}
		}
		for _, c := range []struct{ from, to string }{{"server", relayVIP}, {"consumer", relayVIP}} {
			if _, err := lab.Exec(c.from, "ping", "-c1", "-W2", c.to); err != nil {
				t.Errorf("%s cannot reach the relay: %v", c.from, err)
			}
		}
	})

	// Relay: consumers reach only what the server announces.
	initOut := sh("relay", "aspire-wg init intermediate --endpoint "+relayVIP+":"+relayWGUDP)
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

	// Server: two web services on loopback, published by `expose`.
	background("server", "web", "exec healthd -listen 127.0.0.1:5000 -name web")
	background("server", "api", "exec healthd -listen 127.0.0.1:5001 -name api")
	// On the VPN address but not part of the AppHost: only the firewall can stop it.
	background("server", "other", "exec healthd -listen "+vpnAddr["server"]+":5002 -name other")
	setDescribe(5000, 5001)
	background("server", "expose", "exec aspire-wg expose --interval 1s")

	get := func(port int) (string, error) {
		return lab.Exec("consumer", "curl", "-sS", "--max-time", "3", fmt.Sprintf("http://%s:%d/healthz", vpnAddr["server"], port))
	}

	t.Run("consumer reaches the server's endpoint through the relay", func(t *testing.T) {
		eventually(t, "health check from the consumer", 30*time.Second, func() error {
			out, err := get(5000)
			if err != nil {
				return err
			}
			if !strings.Contains(out, `"status":"ok"`) || !strings.Contains(out, `"service":"web"`) {
				return fmt.Errorf("unexpected body %q", out)
			}
			return nil
		})
	})

	t.Run("relay blocks ports the server did not announce", func(t *testing.T) {
		eventually(t, "the unannounced listener to answer the relay", 10*time.Second, func() error {
			_, err := lab.Exec("relay", "curl", "-sS", "--max-time", "3", "http://"+vpnAddr["server"]+":5002/healthz")
			return err
		})
		if out, err := get(5002); err == nil {
			t.Errorf("port 5002 reachable although it was never announced: %s", out)
		}
	})

	t.Run("server cannot initiate towards the consumer", func(t *testing.T) {
		if _, err := lab.Exec("server", "ping", "-c1", "-W2", vpnAddr["consumer"]); err == nil {
			t.Error("server reached the consumer")
		}
	})

	t.Run("consumer cannot reach the server outside the VPN", func(t *testing.T) {
		if _, err := lab.Exec("consumer", "curl", "-s", "--max-time", "2", "http://"+netA.server+":5000/healthz"); err == nil {
			t.Error("consumer reached the server's underlay address")
		}
	})

	t.Run("forwards follow the AppHost", func(t *testing.T) {
		setDescribe(5001) // web goes away
		eventually(t, "endpoint to close", 20*time.Second, func() error {
			if _, err := get(5000); err == nil {
				return fmt.Errorf("port 5000 still reachable")
			}
			return nil
		})
		setDescribe(5000, 5001)
		eventually(t, "endpoint to return", 20*time.Second, func() error { _, err := get(5000); return err })
	})

	t.Run("a revoked consumer loses access", func(t *testing.T) {
		sh("relay", "aspire-wg revoke consumer")
		eventually(t, "access to be cut", 20*time.Second, func() error {
			if _, err := get(5000); err == nil {
				return fmt.Errorf("still reachable")
			}
			return nil
		})
	})
}
