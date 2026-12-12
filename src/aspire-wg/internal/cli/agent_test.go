//go:build linux

package cli

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"aspirewg/internal/wgconf"
)

// announced is an Env.Out that says when a given text has been printed.
type announcedOut struct {
	mu   sync.Mutex
	text strings.Builder
	want string
	seen chan struct{}
	once sync.Once
}

func (w *announcedOut) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.text.Write(p)
	if strings.Contains(w.text.String(), w.want) {
		w.once.Do(func() { close(w.seen) })
	}
	return len(p), nil
}

// runAgent starts `aspire-wg agent` and returns a client for it and a function
// that stops it.
func runAgent(t *testing.T, env Env) (func(method, path, body string) (int, string), func() error) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "a.sock")
	out := &announcedOut{want: "agent listening", seen: make(chan struct{})}
	env.Out = out
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, env, []string{"agent", "--allow-user", strconv.Itoa(os.Getuid()), "--socket", sock})
	}()
	select {
	case <-out.seen:
	case err := <-done:
		t.Fatalf("agent ended: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	call := func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, "http://agent"+path, strings.NewReader(body))
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	stop := func() error {
		client.CloseIdleConnections()
		cancel()
		err := <-done
		if _, serr := os.Stat(sock); serr == nil {
			t.Error("socket left behind")
		}
		return err
	}
	t.Cleanup(cancel)
	return call, stop
}

func TestAgentChangesTheFirewallAndSessions(t *testing.T) {
	env, r, _ := newEnv(t)
	initRelay(t, env)
	r.sessions = `{"nftables": [{"set": {"name": "session", "elem": [{"elem": {"val": "10.88.0.2", "expires": 120}}]}}]}`
	call, stop := runAgent(t, env)
	r.calls = nil

	const id = "11111111-1111-4111-8111-111111111111"
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for _, c := range [][3]string{
		{"PUT", "/v1/relays/" + id, `{"label":"shop"}`},
		{"PUT", "/v1/relays/" + id + "/devices", `{"public_key":"` + key + `","name":"biz","role":"consumer"}`},
		{"PUT", "/v1/sessions", `{"public_key":"` + key + `"}`},
	} {
		if code, body := call(c[0], c[1], c[2]); code >= 300 {
			t.Fatalf("%s %s: %d %s", c[0], c[1], code, body)
		}
	}
	code, body := call("GET", "/v1/relays/"+id+"/devices", "")
	if code != 200 || !strings.Contains(body, `"session_seconds":120`) {
		t.Errorf("devices: %d %s", code, body)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	got := scripts(r)
	addr := "10.88.0.2"
	for _, want := range []string{wgconf.EndSessionScript(mustAddr(addr)), wgconf.SessionScript(mustAddr(addr))} {
		if !slices.Contains(got, want) {
			t.Errorf("never ran %q", want)
		}
	}
	conf, _ := os.ReadFile(env.path("wg0.conf"))
	if !strings.Contains(string(conf), key) {
		t.Errorf("the peer is not in wg0.conf:\n%s", conf)
	}
}

func TestAgentNeedsAUserAndARelayHost(t *testing.T) {
	env, _, _ := newEnv(t)
	sock := filepath.Join(t.TempDir(), "a.sock")
	uid := strconv.Itoa(os.Getuid())
	if _, err := run(t, env, "agent", "--allow-user", uid, "--socket", sock); err == nil || !strings.Contains(err.Error(), "not a relay") {
		t.Errorf("not a relay: %v", err)
	}
	initRelay(t, env)
	for name, args := range map[string][]string{
		"no user":      {"agent", "--socket", sock},
		"unknown user": {"agent", "--allow-user", "no-such-user-here", "--socket", sock},
		"extra":        {"agent", "--allow-user", uid, "--socket", sock, "more"},
	} {
		if _, err := run(t, env, args...); err == nil || strings.Contains(err.Error(), "unknown command") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRelayListMarksTheAgentsRelays(t *testing.T) {
	env, _, s := twoTenants(t)
	if err := s.CreateManaged("11111111-1111-4111-8111-111111111111", "shop"); err != nil {
		t.Fatal(err)
	}
	list := mustRun(t, env, "relay", "list")
	if !strings.Contains(list, "11111111-1111-4111-8111-111111111111  shop  (agent)\n") || strings.Count(list, "(agent)") != 1 {
		t.Errorf("list:\n%s", list)
	}
}
func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
