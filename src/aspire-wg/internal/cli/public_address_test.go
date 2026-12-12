package cli

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// joinAs enrols a fresh machine in a test relay. Its state directory starts out
// root-only, as join creates it, and a leftover tmp file has a tight mode, as a
// restrictive umask would give.
func joinAs(t *testing.T, role string) Env {
	t.Helper()
	relayEnv, _, relayOut := newEnv(t)
	initRelay(t, relayEnv)
	h, err := ServeHandler(relayEnv)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	env, _, out := newEnv(t)
	os.Chmod(env.Dir, 0o700)
	os.WriteFile(filepath.Join(env.Dir, "vpn-address.tmp"), nil, 0o600)
	tok, key := invite(t, relayEnv, relayOut, role)
	if err := Run(context.Background(), env, []string{"join", tok, "--relay", srv.URL, "--relay-key", key, "--name", "m", "--mode", role}); err != nil {
		t.Fatalf("join: %v\n%s", err, out)
	}
	return env
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestServerJoinPublishesOnlyTheVPNAddress(t *testing.T) {
	env := joinAs(t, "server")
	public := filepath.Join(env.Dir, "vpn-address")
	if b, err := os.ReadFile(public); err != nil || string(b) != "10.88.0.2/24\n" {
		t.Fatalf("vpn-address %q, %v", b, err)
	}
	if m := mode(t, public); m != 0o644 {
		t.Errorf("vpn-address mode %o", m)
	}
	// Others may open a file by name, but not list the directory.
	if m := mode(t, env.Dir); m != 0o711 {
		t.Errorf("state directory mode %o", m)
	}
	for _, f := range []string{"private.key", "wg0.conf"} {
		if m := mode(t, filepath.Join(env.Dir, f)); m != 0o600 {
			t.Errorf("%s mode %o", f, m)
		}
	}
}

func TestConsumerJoinPublishesNothing(t *testing.T) {
	env := joinAs(t, "consumer")
	if exists(filepath.Join(env.Dir, "vpn-address")) {
		t.Error("consumer wrote vpn-address")
	}
	if m := mode(t, env.Dir); m != 0o700 {
		t.Errorf("state directory mode %o", m)
	}
}

// unreadableConfig turns wg0.conf into a directory, which no user can read as a file.
func unreadableConfig(t *testing.T, env Env) {
	t.Helper()
	p := filepath.Join(env.Dir, "wg0.conf")
	os.Remove(p)
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestExposeUsesPublicAddressWhenConfigIsUnreadable(t *testing.T) {
	env, _, fw, _ := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	unreadableConfig(t, env)
	os.WriteFile(filepath.Join(env.Dir, "vpn-address"), []byte("10.88.0.7/24\n"), 0o644)
	var urls []string
	env.AnnouncePorts = func(_ context.Context, url, _ string, _ []int) error {
		urls = append(urls, url)
		return nil
	}
	if err := runExpose(t, env); err != nil {
		t.Fatal(err)
	}
	if fw.bind != netip.MustParseAddr("10.88.0.7") {
		t.Errorf("bind %v", fw.bind)
	}
	if !slices.Contains(urls, "http://10.88.0.1:51821") {
		t.Errorf("announced to %v", urls)
	}
}

func TestExposeRejectsMissingOrMalformedPublicAddress(t *testing.T) {
	for name, content := range map[string]string{"missing": "", "garbage": "not an address\n", "wildcard": "0.0.0.0/0\n"} {
		env, _, fw, _ := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
		unreadableConfig(t, env)
		if content != "" {
			os.WriteFile(filepath.Join(env.Dir, "vpn-address"), []byte(content), 0o644)
		}
		err := runExpose(t, env)
		if err == nil || !strings.HasPrefix(err.Error(), "expose:") {
			t.Errorf("%s: err %v", name, err)
		}
		if len(fw.syncs) != 0 {
			t.Errorf("%s: forwarded %v", name, fw.syncs)
		}
	}
}
