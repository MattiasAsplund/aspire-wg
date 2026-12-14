// End-to-end test: three LXC system containers, a relay joined to two
// otherwise unconnected segments, a server on one and a consumer on the other.
// aspire-wg sets up the VPN, and the consumer must reach the server's web
// endpoints through the relay. In the containers it runs as an ordinary user:
// no WireGuard interface, no firewall rules, nothing that needs root.
//
//	consumer ── awgB ── relay ── awgA ── server
//	192.168.211.2   .211.1  .210.1   192.168.210.2
//
// The test itself needs root, for the containers and bridges: the lxc-* tools,
// ip and either podman (to build the
// rootfs from image/Containerfile) or a prepared ASPIRE_WG_LXC_ROOTFS:
//
//	sudo ASPIRE_WG_LXC=1 $(command -v go) test -count=1 -v ./internal/e2e
package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
		t.Skip("the LXC end-to-end test needs root for bridges and system containers (aspire-wg in them does not); run it with sudo")
	}
	for _, tool := range []string{"lxc-start", "lxc-attach", "lxc-wait", "lxc-destroy", "ip", "go"} {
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
	l := newVPNLab(t, lab)
	for _, s := range []lxctest.Spec{
		{Name: "relay", NICs: []lxctest.NIC{{Bridge: netA.bridge, Address: netA.relay + "/24"}, {Bridge: netB.bridge, Address: netB.relay + "/24"}}},
		{Name: "server", NICs: []lxctest.NIC{{Bridge: netA.bridge, Address: netA.server + "/24"}}},
		{Name: "consumer", NICs: []lxctest.NIC{{Bridge: netB.bridge, Address: netB.consumer + "/24"}}},
	} {
		if err := lab.AddContainer(s); err != nil {
			t.Fatal(err)
		}
		l.install(s.Name, aspirewg)
		l.put(s.Name, "/usr/local/bin/probe", probe, 0o755)
	}
	l.put("server", "/usr/local/bin/healthd", healthd, 0o755)
	// A stand-in for the aspire CLI: `expose` only needs `aspire describe`.
	l.put("server", "/usr/local/bin/aspire", []byte("#!/bin/sh\ncat /etc/aspire-describe.json\n"), 0o755)
	setDescribe := func(ports ...int) {
		t.Helper()
		l.put("server", "/etc/aspire-describe.json", describeJSON(ports...), 0o644)
	}
	setDescribe()
	l.logsOnFailure("relay", "server", "consumer")

	// Underlay: the relay is reachable on one shared address from both
	// segments, but the segments themselves are not connected.
	l.sh("relay", "ip addr add "+relayVIP+"/32 dev lo")
	l.sh("server", "ip route add "+relayVIP+"/32 via "+netA.relay)
	l.sh("consumer", "ip route add "+relayVIP+"/32 via "+netB.relay)

	t.Run("segments start out isolated", func(t *testing.T) {
		for _, c := range []struct{ from, to string }{{"server", netB.consumer}, {"consumer", netA.server}, {"consumer", netA.relay}, {"server", netB.relay}} {
			if _, err := lab.Exec(c.from, "ping", "-c1", "-W1", c.to); err == nil {
				t.Errorf("%s can reach %s without the VPN", c.from, c.to)
			}
		}
		for _, from := range []string{"server", "consumer"} {
			if _, err := lab.Exec(from, "ping", "-c1", "-W2", relayVIP); err != nil {
				t.Errorf("%s cannot reach the relay: %v", from, err)
			}
		}
	})

	// Relay: consumers reach only what the server announces.
	l.startRelay()
	l.join("server", "", "server", "server")
	l.join("consumer", "", "consumer", "consumer")

	// Server: two web services on loopback, published by `expose`, and one
	// that is not part of the AppHost.
	l.background("server", "web", "exec healthd -listen 127.0.0.1:5000 -name web")
	l.background("server", "api", "exec healthd -listen 127.0.0.1:5001 -name api")
	l.background("server", "other", "exec healthd -listen 127.0.0.1:5002 -name other")
	setDescribe(5000, 5001)
	const expose = "expose --interval 1s"
	l.background("server", "expose", "exec aspire-wg "+expose)
	l.connect("consumer")

	t.Run("consumer reaches the server's endpoints through the relay", func(t *testing.T) {
		l.t = t
		l.reaches("consumer", "server", 5000, "web")
		l.reaches("consumer", "server", 5001, "api")
	})
	l.t = t
	if t.Failed() {
		return
	}

	t.Run("nothing needs privileges", func(t *testing.T) {
		l.t = t
		l.unprivileged("relay", "server", "consumer")
	})

	t.Run("nothing listens that should not", func(t *testing.T) {
		l.t = t
		// The consumer's ports are for its own machine only.
		for _, line := range strings.Split(l.sh("consumer", "ss -Hltnp"), "\n") {
			if f := strings.Fields(line); strings.Contains(line, `"aspire-wg"`) && !strings.HasPrefix(f[3], "127.0.0.1:") {
				t.Errorf("consumer listens beyond loopback: %s", line)
			}
		}
		// The server listens inside the tunnel only: nothing on its interfaces.
		if out := l.sh("server", "ss -Hltnp"); strings.Contains(out, `"aspire-wg"`) {
			t.Errorf("server listens on its host:\n%s", out)
		}
	})

	t.Run("a hostile consumer gets the announced ports and nothing else", func(t *testing.T) {
		l.t = t
		server := l.vpn["server"]
		l.hostile("consumer", "connect --interval 1s", map[string]string{
			"connect:" + server + ":5000":    "open",
			"connect:" + server + ":5002":    "refused",
			"connect:127.0.0.1:51821":        "refused",
			"connect:10.213.0.1:51821":       "refused",
			"connect:" + netA.server + ":22": "refused",
			"dial:" + server + ":5000":       "refused", // no route between peers
			"dial:10.213.0.1:22":             "refused",
			"dial:127.0.0.1:51821":           "refused",
		})
		l.reaches("consumer", "server", 5000, "web")
	})

	t.Run("a hostile server cannot reach the consumer", func(t *testing.T) {
		l.t = t
		l.background("consumer", "local", "exec healthd -listen 127.0.0.1:7000 -name local")
		l.hostile("server", expose, map[string]string{
			"dial:" + l.vpn["consumer"] + ":7000":    "refused",
			"connect:" + l.vpn["consumer"] + ":7000": "refused",
			"connect:" + l.vpn["server"] + ":5000":   "refused", // it is not a consumer
		})
		l.reaches("consumer", "server", 5000, "web")
	})

	t.Run("consumer cannot reach the server outside the VPN", func(t *testing.T) {
		if _, err := lab.Exec("consumer", "curl", "-s", "--max-time", "2", "http://"+netA.server+":5000/healthz"); err == nil {
			t.Error("consumer reached the server's underlay address")
		}
	})

	t.Run("forwards follow the AppHost", func(t *testing.T) {
		l.t = t
		setDescribe(5001) // web goes away
		l.notOffered("consumer", "server", 5000)
		l.reaches("consumer", "server", 5001, "api")
		setDescribe(5000, 5001)
		l.reaches("consumer", "server", 5000, "web")
	})

	t.Run("a revoked consumer loses access, open connections included", func(t *testing.T) {
		l.t = t
		l.stream("consumer", "server", 5000)
		l.sh("relay", "aspire-wg revoke consumer")
		l.stalls("consumer")
		l.refused("consumer", "server", 5000)
	})
}
