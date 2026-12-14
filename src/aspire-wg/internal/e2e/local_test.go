// End-to-end test on one machine, with no privileges at all: the real
// aspire-wg binary as relay, server and consumer, with real WireGuard between
// them over loopback. It runs with every `go test ./...`. The LXC tests add the
// separate networks.
package e2e

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type output struct {
	mu sync.Mutex
	b  strings.Builder
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}
func (o *output) String() string { o.mu.Lock(); defer o.mu.Unlock(); return o.b.String() }

type localLab struct {
	t       *testing.T
	root    string
	bin     map[string]string
	relayAt string // enrolment URL
	key     string
}

// env is a clean environment: nothing of this user's configuration or Aspire.
func (l *localLab) env(machine string, extra ...string) []string {
	home := filepath.Join(l.root, machine)
	return append([]string{"HOME=" + home, "ASPIRE_WG_DIR=" + filepath.Join(home, "aspire-wg"),
		"PATH=" + l.root + "/fake:/usr/bin:/bin"}, extra...)
}

func (l *localLab) command(machine, program string, args ...string) *exec.Cmd {
	cmd := exec.Command(l.bin[program], args...)
	cmd.Env = l.env(machine, "DESCRIBE="+filepath.Join(l.root, machine, "apphost.json"))
	return cmd
}

// wg runs an aspire-wg command to completion.
func (l *localLab) wg(machine string, args ...string) string {
	l.t.Helper()
	out, err := l.command(machine, "aspire-wg", args...).CombinedOutput()
	if err != nil {
		l.t.Fatalf("%s: aspire-wg %v: %v\n%s", machine, args, err, out)
	}
	return string(out)
}

// start runs a program until stop is called or the test ends.
func (l *localLab) start(machine, program string, args ...string) (log *output, stop func()) {
	l.t.Helper()
	cmd := l.command(machine, program, args...)
	log = &output{}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cmd.Process.Signal(syscall.SIGINT)
			done := make(chan struct{})
			go func() { cmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				cmd.Process.Kill()
				<-done
				l.t.Errorf("%s %v did not stop", machine, args)
			}
		})
	}
	l.t.Cleanup(func() {
		stop()
		if l.t.Failed() && program == "aspire-wg" {
			l.t.Logf("--- %s: aspire-wg %v\n%s", machine, args, log)
		}
	})
	return log, stop
}

func (l *localLab) describe(machine, file string, ports ...int) {
	l.t.Helper()
	if err := os.WriteFile(filepath.Join(l.root, machine, file), describeJSON(ports...), 0o600); err != nil {
		l.t.Fatal(err)
	}
}

func (l *localLab) join(machine, relayID, role string) string {
	l.t.Helper()
	inv := l.wg("relay", "invite", "--relay-id", relayID, "--role", role, "--url", l.relayAt)
	tok := regexp.MustCompile(`join (\S+) --relay`).FindStringSubmatch(inv)
	if tok == nil {
		l.t.Fatalf("no token in %q", inv)
	}
	return l.wg(machine, "join", tok[1], "--relay", l.relayAt, "--relay-key", l.key, "--name", machine, "--mode", role)
}

func freeTCP(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func freeUDP(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func health(at, service string) error {
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	res, err := c.Get("http://" + at + "/healthz")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err == nil && !strings.Contains(string(b), `"service":"`+service+`"`) {
		err = fmt.Errorf("unexpected body %q", b)
	}
	return err
}

// opened waits for connect to have a local address for the server's port.
func opened(t *testing.T, log *output, server string, port int) string {
	t.Helper()
	var at string
	re := regexp.MustCompile(`(127\.0\.0\.1:\d+) +-> +` + server + `:` + strconv.Itoa(port) + `\n`)
	eventually(t, fmt.Sprintf("%s:%d to be opened", server, port), 30*time.Second, func() error {
		m := re.FindAllStringSubmatch(log.String(), -1)
		if m == nil {
			return fmt.Errorf("output:\n%s", log)
		}
		at = m[len(m)-1][1]
		return nil
	})
	return at
}

// stream follows /stream and returns a count of lines and a channel that is
// closed when the connection ends.
func stream(t *testing.T, at string) (lines func() int, ended <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+at+"/stream", nil)
	res, err := (&http.Client{Transport: &http.Transport{}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	n, done := 0, make(chan struct{})
	go func() {
		defer close(done)
		defer res.Body.Close()
		for s := bufio.NewScanner(res.Body); s.Scan(); {
			mu.Lock()
			n++
			mu.Unlock()
		}
	}()
	lines = func() int { mu.Lock(); defer mu.Unlock(); return n }
	eventually(t, "the stream to flow", 10*time.Second, func() error {
		if lines() < 3 {
			return fmt.Errorf("%d lines", lines())
		}
		return nil
	})
	return lines, done
}

func cut(t *testing.T, ended <-chan struct{}) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(15 * time.Second):
		t.Fatal("the open connection was not cut")
	}
}

func newLocalLab(t *testing.T) *localLab {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the aspire CLI")
	}
	if testing.Short() {
		t.Skip("-short")
	}
	l := &localLab{t: t, root: t.TempDir(), bin: map[string]string{}}
	for name, pkg := range map[string]string{"aspire-wg": "./cmd/aspire-wg", "healthd": "./internal/e2e/healthd", "probe": "./internal/e2e/probe"} {
		out := filepath.Join(l.root, name)
		cmd := exec.Command("go", "build", "-o", out, pkg)
		cmd.Dir = "../.."
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build %s: %v\n%s", pkg, err, b)
		}
		l.bin[name] = out
	}
	for _, dir := range []string{"fake", "relay", "server", "server2", "consumer", "consumer2"} {
		if err := os.Mkdir(filepath.Join(l.root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A stand-in for the aspire CLI: `expose` only needs `aspire describe`.
	script := "#!/bin/sh\nf=$DESCRIBE\nwhile [ $# -gt 0 ]; do [ \"$1\" = --apphost ] && f=$2; shift; done\ncat \"$f\"\n"
	if err := os.WriteFile(filepath.Join(l.root, "fake", "aspire"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestUserspaceSharingWithoutPrivileges(t *testing.T) {
	l := newLocalLab(t)
	tcp, udp := freeTCP(t), freeUDP(t)
	l.relayAt = fmt.Sprintf("http://127.0.0.1:%d", tcp)

	initOut := l.wg("relay", "init", "intermediate", "--endpoint", fmt.Sprintf("127.0.0.1:%d", udp))
	l.key = regexp.MustCompile(`public key (\S+)`).FindStringSubmatch(initOut)[1]
	l.start("relay", "aspire-wg", "serve", "--listen", fmt.Sprintf("127.0.0.1:%d", tcp))
	eventually(t, "the enrolment endpoint", 15*time.Second, func() error {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", tcp))
		if err == nil {
			c.Close()
		}
		return err
	})
	relayA := strings.Fields(l.wg("relay", "relay", "list"))[0]
	relayB := regexp.MustCompile(`created relay (\S+)`).FindStringSubmatch(l.wg("relay", "relay", "create", "second"))[1]

	l.join("server", relayA, "server")
	l.join("consumer", relayA, "consumer")
	l.join("server2", relayB, "server")
	l.join("consumer2", relayB, "consumer")
	const server, server2 = "10.213.0.2", "10.213.0.4"

	web, private, other := freeTCP(t), freeTCP(t), freeTCP(t)
	for _, s := range []struct {
		machine, name string
		port          int
	}{{"server", "web", web}, {"server", "private", private}, {"server2", "other", other}} {
		l.start(s.machine, "healthd", "-listen", "127.0.0.1:"+strconv.Itoa(s.port), "-name", s.name)
	}
	l.describe("server", "apphost.json", web)
	l.describe("server2", "apphost.json", other)
	_, stopExpose := l.start("server", "aspire-wg", "expose", "--interval", "200ms")
	l.start("server2", "aspire-wg", "expose", "--interval", "200ms")
	consumer, stopConsumer := l.start("consumer", "aspire-wg", "connect", "--interval", "200ms")
	consumer2, _ := l.start("consumer2", "aspire-wg", "connect", "--interval", "200ms")

	var atWeb, atOther string
	t.Run("each consumer reaches its own relay's server", func(t *testing.T) {
		atWeb, atOther = opened(t, consumer, "server", web), opened(t, consumer2, "server2", other)
		eventually(t, "web", 30*time.Second, func() error { return health(atWeb, "web") })
		eventually(t, "other", 30*time.Second, func() error { return health(atOther, "other") })
		if strings.Contains(consumer.String(), "server2:") || strings.Contains(consumer2.String(), "server:") {
			t.Errorf("a consumer was offered the other relay's ports:\n%s\n%s", consumer, consumer2)
		}
	})
	if t.Failed() {
		return
	}

	t.Run("status describes the running tunnel", func(t *testing.T) {
		if out := l.wg("server", "status"); !strings.Contains(out, "handshake") {
			t.Errorf("status:\n%s", out)
		}
		if out := l.wg("relay", "status"); strings.Count(out, "peer ") != 4 {
			t.Errorf("relay status:\n%s", out)
		}
	})

	t.Run("a second tunnel on one configuration is refused", func(t *testing.T) {
		if out, err := l.command("consumer", "aspire-wg", "connect").CombinedOutput(); err == nil || !strings.Contains(string(out), "already in use") {
			t.Errorf("%v %s", err, out)
		}
	})

	t.Run("forwards follow the AppHost", func(t *testing.T) {
		l.describe("server", "apphost.json")
		eventually(t, "the port to close", 20*time.Second, func() error {
			if health(atWeb, "web") == nil {
				return fmt.Errorf("still reachable")
			}
			return nil
		})
		l.describe("server", "apphost.json", web)
		eventually(t, "the port to return", 20*time.Second, func() error {
			atWeb = opened(t, consumer, "server", web)
			return health(atWeb, "web")
		})
	})

	t.Run("a hostile client gets no further than connect does", func(t *testing.T) {
		stopConsumer()
		target := func(how, ip string, port int) string { return how + ":" + ip + ":" + strconv.Itoa(port) }
		want := map[string]string{
			target("connect", server, web):         "open", // or nothing below means anything
			target("connect", server, private):     "refused",
			target("connect", server2, other):      "refused",
			target("connect", "127.0.0.1", web):    "refused",
			target("connect", "127.0.0.1", tcp):    "refused",
			target("connect", "10.213.0.1", 51821): "refused",
			target("connect", "10.213.0.3", web):   "refused",
			target("dial", server, web):            "refused", // no route between peers
			target("dial", server2, other):         "refused",
			target("dial", "10.213.0.1", web):      "refused",
			target("dial", "127.0.0.1", tcp):       "refused", // the relay host's own services
			target("dial", "10.213.0.1", 22):       "refused",
			target("dial", "192.0.2.1", 80):        "refused",
		}
		args := []string{filepath.Join(l.root, "consumer", "aspire-wg")}
		for a := range want {
			args = append(args, a)
		}
		out, err := l.command("consumer", "probe", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		for target, expect := range want {
			if !strings.Contains(string(out), target+" "+expect+"\n") {
				t.Errorf("%s: want %s\n%s", target, expect, out)
			}
		}
		consumer, stopConsumer = l.start("consumer", "aspire-wg", "connect", "--interval", "200ms")
		atWeb = opened(t, consumer, "server", web)
		eventually(t, "web again", 30*time.Second, func() error { return health(atWeb, "web") })
	})

	t.Run("revoking cuts an open connection", func(t *testing.T) {
		_, ended := stream(t, atWeb)
		lines2, ended2 := stream(t, atOther)
		l.wg("relay", "revoke", "--relay-id", relayA, "consumer")
		cut(t, ended)
		if health(atWeb, "web") == nil {
			t.Error("still reachable")
		}
		before := lines2()
		eventually(t, "the other relay's stream to go on", 5*time.Second, func() error {
			if lines2() == before {
				return fmt.Errorf("stopped")
			}
			return nil
		})
		select {
		case <-ended2:
			t.Error("the other relay's connection was cut too")
		default:
		}
	})

	t.Run("one server shares an AppHost in each of two relays", func(t *testing.T) {
		stopExpose()
		l.join("server", relayB, "server")
		second := freeTCP(t)
		l.start("server", "healthd", "-listen", "127.0.0.1:"+strconv.Itoa(second), "-name", "second")
		l.describe("server", "apphost-b.json", second)
		_, stopExpose = l.start("server", "aspire-wg", "expose", "--interval", "200ms",
			"--share", relayA+"="+filepath.Join(l.root, "server", "apphost.json"),
			"--share", relayB+"="+filepath.Join(l.root, "server", "apphost-b.json"))
		at := opened(t, consumer2, "server", second)
		eventually(t, "the second AppHost", 40*time.Second, func() error { return health(at, "second") })
		if strings.Contains(consumer2.String(), "server:"+strconv.Itoa(web)+"\n") {
			t.Errorf("relay B was given relay A's AppHost:\n%s", consumer2)
		}
	})

	t.Run("stopping expose closes its ports", func(t *testing.T) {
		stopExpose()
		eventually(t, "the relay to drop the ports", 20*time.Second, func() error {
			list := l.wg("relay", "relay", "list")
			if strings.Contains(list, "ports "+strconv.Itoa(web)) {
				return fmt.Errorf("still announced:\n%s", list)
			}
			return nil
		})
	})

	t.Run("deleting a relay ends its access", func(t *testing.T) {
		_, ended := stream(t, atOther)
		l.wg("relay", "relay", "delete", relayB)
		cut(t, ended)
	})
}
