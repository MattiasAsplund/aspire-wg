package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

type call struct {
	stdin, name string
	args        []string
}

type fakeRunner struct {
	sessions string // what `nft -j list set` answers
	calls    []call
	n        byte
	fail     map[string]error
	hook     func(call) error // optional, runs before the fake's own behaviour
}

func (f *fakeRunner) Run(stdin, name string, args ...string) (string, error) {
	f.calls = append(f.calls, call{stdin, name, args})
	if f.hook != nil {
		if err := f.hook(call{stdin, name, args}); err != nil {
			return "", err
		}
	}
	if err := f.fail[name]; err != nil {
		return "", err
	}
	switch {
	case name == "wg" && args[0] == "genkey":
		f.n++
		return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{f.n}, 32)) + "\n", nil
	case name == "wg" && args[0] == "pubkey":
		h := sha256.Sum256([]byte(strings.TrimSpace(stdin)))
		return base64.StdEncoding.EncodeToString(h[:]) + "\n", nil
	case name == "nft" && args[0] == "-j":
		return f.sessions, nil
	case name == "wg" && args[0] == "show":
		return "dump", nil
	}
	return "", nil
}

func (f *fakeRunner) saw(name string, first string) bool {
	for _, c := range f.calls {
		if c.name == name && len(c.args) > 0 && c.args[0] == first {
			return true
		}
	}
	return false
}

type ctr struct{ n byte }

func (c *ctr) Read(p []byte) (int, error) {
	for i := range p {
		c.n++
		p[i] = c.n
	}
	return len(p), nil
}

func newEnv(t *testing.T) (Env, *fakeRunner, *bytes.Buffer) {
	t.Helper()
	r, out := &fakeRunner{}, &bytes.Buffer{}
	return Env{
		Dir: t.TempDir(), Runner: r, Out: out,
		Now:  func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) },
		Rand: &ctr{},
	}, r, out
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func initRelay(t *testing.T, env Env, extra ...string) {
	t.Helper()
	// The fixtures' addresses are in this subnet; a --subnet in extra wins.
	args := append([]string{"init", "intermediate", "--endpoint", "relay.example.com:51820", "--subnet", "10.88.0.0/24"}, extra...)
	if err := Run(context.Background(), env, args); err != nil {
		t.Fatal(err)
	}
}

func TestInitIntermediateWritesConfig(t *testing.T) {
	env, r, _ := newEnv(t)
	initRelay(t, env)
	conf := read(t, filepath.Join(env.Dir, "wg0.conf"))
	for _, want := range []string{"ListenPort = 51820", "Address = 10.88.0.1/24", "PrivateKey = "} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	for _, f := range []string{"wg0.conf", "private.key", "state.json", "network.json"} {
		fi, err := os.Stat(filepath.Join(env.Dir, f))
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s perm %v, want 0600", f, fi.Mode().Perm())
		}
	}
	if !r.saw("wg", "genkey") || !r.saw("wg", "pubkey") {
		t.Error("keys must come from wg genkey/pubkey")
	}
}

func TestInitRejectsBadInput(t *testing.T) {
	for name, args := range map[string][]string{
		"no endpoint":      {"init", "intermediate"},
		"endpoint no port": {"init", "intermediate", "--endpoint", "relay.example.com"},
		"bad subnet":       {"init", "intermediate", "--endpoint", "r:1", "--subnet", "nope"},
		"bad ports":        {"init", "intermediate", "--endpoint", "r:1", "--ports", "70000"},
		"wrong mode":       {"init", "server", "--endpoint", "r:1"},
	} {
		env, _, _ := newEnv(t)
		if err := Run(context.Background(), env, args); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestInitRefusesToOverwrite(t *testing.T) {
	env, _, _ := newEnv(t)
	initRelay(t, env)
	before := read(t, filepath.Join(env.Dir, "private.key"))
	err := Run(context.Background(), env, []string{"init", "intermediate", "--endpoint", "relay.example.com:51820"})
	if err == nil {
		t.Fatal("second init must fail")
	}
	if read(t, filepath.Join(env.Dir, "private.key")) != before {
		t.Fatal("key was overwritten")
	}
}

func TestInitRefusesFixedPortLists(t *testing.T) {
	for _, ports := range []string{"5000", "5000,17000", "auto,80"} {
		env, _, _ := newEnv(t)
		err := Run(context.Background(), env, []string{"init", "intermediate", "--endpoint", "x:1", "--ports", ports})
		if err == nil || !strings.Contains(err.Error(), "announce") {
			t.Errorf("--ports %s: %v", ports, err)
		}
		if exists(env.path("private.key")) {
			t.Errorf("--ports %s: initialised anyway", ports)
		}
	}
}

func TestInviteRequiresInitAndValidRole(t *testing.T) {
	env, _, _ := newEnv(t)
	if err := Run(context.Background(), env, []string{"invite", "--role", "server"}); err == nil {
		t.Fatal("invite before init must fail")
	}
	initRelay(t, env)
	if err := Run(context.Background(), env, []string{"invite", "--role", "admin"}); err == nil {
		t.Fatal("bad role must fail")
	}
	if err := Run(context.Background(), env, []string{"invite"}); err == nil {
		t.Fatal("missing role must fail")
	}
}

var joinLine = regexp.MustCompile(`aspire-wg join (\S+) --relay (\S+) --relay-key (\S+)`)

func invite(t *testing.T, env Env, out *bytes.Buffer, role string) (token, relayKey string) {
	t.Helper()
	out.Reset()
	if err := Run(context.Background(), env, []string{"invite", "--role", role}); err != nil {
		t.Fatal(err)
	}
	m := joinLine.FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("invite output has no join line:\n%s", out.String())
	}
	return m[1], m[3]
}

func TestJoinEndToEnd(t *testing.T) {
	relayEnv, relayRun, relayOut := newEnv(t)
	initRelay(t, relayEnv)
	h, err := ServeHandler(relayEnv)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	devEnv, _, devOut := newEnv(t)
	tok, relayKey := invite(t, relayEnv, relayOut, "server")
	if err := Run(context.Background(), devEnv, []string{"join", tok, "--relay", srv.URL, "--relay-key", relayKey, "--name", "dev", "--mode", "server"}); err != nil {
		t.Fatalf("join: %v\n%s", err, devOut)
	}
	dev := read(t, filepath.Join(devEnv.Dir, "wg0.conf"))
	for _, want := range []string{"Address = 10.88.0.2/24", "Endpoint = relay.example.com:51820", "PublicKey = " + relayKey, "PersistentKeepalive = 25"} {
		if !strings.Contains(dev, want) {
			t.Errorf("client conf missing %q:\n%s", want, dev)
		}
	}
	if fi, _ := os.Stat(filepath.Join(devEnv.Dir, "wg0.conf")); fi.Mode().Perm() != 0o600 {
		t.Error("client conf must be 0600")
	}

	relayConf := read(t, filepath.Join(relayEnv.Dir, "wg0.conf"))
	if !strings.Contains(relayConf, "AllowedIPs = 10.88.0.2/32") {
		t.Errorf("relay conf lacks new peer:\n%s", relayConf)
	}
	if !relayRun.saw("bash", "-c") {
		t.Error("relay must reload wireguard after enrolment")
	}
}

func TestJoinRejectsWrongRelayKeyAndWritesNothing(t *testing.T) {
	relayEnv, _, relayOut := newEnv(t)
	initRelay(t, relayEnv)
	h, _ := ServeHandler(relayEnv)
	srv := httptest.NewServer(h)
	defer srv.Close()
	tok, _ := invite(t, relayEnv, relayOut, "consumer")

	env, _, _ := newEnv(t)
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	if err := Run(context.Background(), env, []string{"join", tok, "--relay", srv.URL, "--relay-key", other, "--name", "biz"}); err == nil {
		t.Fatal("pin mismatch must fail")
	}
	if _, err := os.Stat(filepath.Join(env.Dir, "wg0.conf")); err == nil {
		t.Fatal("config written despite pin mismatch")
	}
}

func TestJoinRejectsRoleMismatch(t *testing.T) {
	relayEnv, _, relayOut := newEnv(t)
	initRelay(t, relayEnv)
	h, _ := ServeHandler(relayEnv)
	srv := httptest.NewServer(h)
	defer srv.Close()
	tok, key := invite(t, relayEnv, relayOut, "consumer")
	env, _, _ := newEnv(t)
	if err := Run(context.Background(), env, []string{"join", tok, "--relay", srv.URL, "--relay-key", key, "--name", "x", "--mode", "server"}); err == nil {
		t.Fatal("invite is for consumer; --mode server must fail")
	}
}

func TestJoinRefusesExistingConfigAndBadToken(t *testing.T) {
	relayEnv, _, _ := newEnv(t)
	initRelay(t, relayEnv)
	h, _ := ServeHandler(relayEnv)
	srv := httptest.NewServer(h)
	defer srv.Close()

	env, _, _ := newEnv(t)
	if err := Run(context.Background(), env, []string{"join", "bogus", "--relay", srv.URL, "--name", "x"}); err == nil {
		t.Fatal("bad token must fail")
	}
	os.WriteFile(filepath.Join(env.Dir, "wg0.conf"), []byte("keep"), 0o600)
	if err := Run(context.Background(), env, []string{"join", "whatever", "--relay", srv.URL, "--name", "x"}); err == nil {
		t.Fatal("must refuse to overwrite existing config")
	}
	if read(t, filepath.Join(env.Dir, "wg0.conf")) != "keep" {
		t.Fatal("existing config modified")
	}
}

func TestRevokeRemovesPeerFromRelayConfig(t *testing.T) {
	relayEnv, _, relayOut := newEnv(t)
	initRelay(t, relayEnv)
	h, _ := ServeHandler(relayEnv)
	srv := httptest.NewServer(h)
	defer srv.Close()
	tok, key := invite(t, relayEnv, relayOut, "consumer")
	env, _, _ := newEnv(t)
	if err := Run(context.Background(), env, []string{"join", tok, "--relay", srv.URL, "--relay-key", key, "--name", "biz"}); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), relayEnv, []string{"revoke", "biz"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, filepath.Join(relayEnv.Dir, "wg0.conf")), "[Peer]") {
		t.Fatal("peer still in relay config")
	}
	if err := Run(context.Background(), relayEnv, []string{"revoke", "biz"}); err == nil {
		t.Fatal("revoking unknown peer must fail")
	}
}

func TestUpDownStatus(t *testing.T) {
	env, r, out := newEnv(t)
	os.WriteFile(filepath.Join(env.Dir, "wg0.conf"), []byte("x"), 0o600)
	if err := Run(context.Background(), env, []string{"up"}); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), env, []string{"down"}); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(env.Dir, "wg0.conf")
	for _, verb := range []string{"up", "down"} {
		found := false
		for _, c := range r.calls {
			if c.name == "wg-quick" && len(c.args) == 2 && c.args[0] == verb && c.args[1] == want {
				found = true
			}
		}
		if !found {
			t.Errorf("wg-quick %s %s not called: %+v", verb, want, r.calls)
		}
	}
	out.Reset()
	if err := Run(context.Background(), env, []string{"status"}); err != nil || !r.saw("wg", "show") {
		t.Fatalf("status: %v", err)
	}
}

func TestUpWithoutConfigFails(t *testing.T) {
	env, _, _ := newEnv(t)
	if err := Run(context.Background(), env, []string{"up"}); err == nil {
		t.Fatal("up without config must fail")
	}
}

func TestUnknownCommandAndNoArgs(t *testing.T) {
	env, _, _ := newEnv(t)
	for _, a := range [][]string{{}, {"frobnicate"}} {
		if err := Run(context.Background(), env, a); err == nil {
			t.Errorf("%v: expected error", a)
		}
	}
}

func TestFormatStatus(t *testing.T) {
	now := time.Unix(1_000_100, 0)
	dump := "PRIV\tPUB\t51820\toff\n" + // interface line
		"PEERA=\t(none)\t1.2.3.4:5555\t10.88.0.2/32\t1000000\t2048\t4096\t25\n" +
		"PEERB=\t(none)\t(none)\t10.88.0.3/32\t0\t0\t0\t25\n"
	out := FormatStatus(dump, now)
	for _, want := range []string{"PEERA=", "handshake 1m40s ago", "rx 2.0 KiB", "tx 4.0 KiB", "PEERB=", "no handshake"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "PRIV") {
		t.Error("private key must never be printed")
	}
}

var _ = fmt.Sprint

// ---- expose ----

type fakeFwd struct {
	bind   netip.Addr
	syncs  [][]int
	closed bool
	failed map[int]error
}

func (f *fakeFwd) Sync(p []int) map[int]error {
	f.syncs = append(f.syncs, append(make([]int, 0, len(p)), p...))
	return f.failed
}
func (f *fakeFwd) Close() error { f.closed = true; return nil }

// describeRunner answers `aspire describe` from a script, one entry per poll.
type describeRunner struct {
	fakeRunner
	script []struct {
		out string
		err error
	}
	polls int
	args  []string
	name  string
}

func (d *describeRunner) Run(stdin, name string, args ...string) (string, error) {
	if filepath.Base(name) != "aspire" {
		return d.fakeRunner.Run(stdin, name, args...)
	}
	d.name, d.args = name, args
	i := d.polls
	if i >= len(d.script) {
		i = len(d.script) - 1
	}
	d.polls++
	return d.script[i].out, d.script[i].err
}

func describeJSON(secret string, ports ...int) string {
	var urls []string
	for _, p := range ports {
		urls = append(urls, fmt.Sprintf(`{"name":"http","url":"http://localhost:%d/?t=%s"}`, p, secret))
	}
	return fmt.Sprintf(`{"resources":[{"displayName":"web","state":"Running","urls":[%s],"environment":{"K":"%s"}}]}`, strings.Join(urls, ","), secret)
}

type step = struct {
	out string
	err error
}

// exposeEnv wires a client config, fakes, and a Sleep that stops the loop after n polls.
func exposeEnv(t *testing.T, polls int, script ...step) (Env, *describeRunner, *fakeFwd, *bytes.Buffer) {
	t.Helper()
	env, _, out := newEnv(t)
	os.WriteFile(filepath.Join(env.Dir, "wg0.conf"), []byte("[Interface]\nPrivateKey = x\nAddress = 10.88.0.2/24\n"), 0o600)
	dr := &describeRunner{script: script}
	env.Runner = dr
	fw := &fakeFwd{}
	env.NewForwarder = func(b netip.Addr) (Forwarder, error) { fw.bind = b; return fw, nil }
	n := 0
	env.Sleep = func(ctx context.Context, d time.Duration) error {
		if n++; n >= polls {
			return context.Canceled
		}
		return nil
	}
	return env, dr, fw, out
}

func runExpose(t *testing.T, env Env, extra ...string) error {
	t.Helper()
	return Run(context.Background(), env, append([]string{"expose"}, extra...))
}

func TestExposeForwardsDiscoveredPortsOnVPNAddress(t *testing.T) {
	env, dr, fw, out := exposeEnv(t, 2,
		step{out: describeJSON("SECRETTOKEN", 12175, 12176)},
		step{out: describeJSON("SECRETTOKEN", 12175)})
	if err := runExpose(t, env); err != nil {
		t.Fatal(err)
	}
	if fw.bind != netip.MustParseAddr("10.88.0.2") {
		t.Errorf("bind %v", fw.bind)
	}
	if want := [][]int{{12175, 12176}, {12175}}; !reflect.DeepEqual(fw.syncs, want) {
		t.Errorf("syncs %v want %v", fw.syncs, want)
	}
	if !fw.closed {
		t.Error("forwarder not closed on exit")
	}
	for _, want := range []string{"http://10.88.0.2:12175", "http://10.88.0.2:12176"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %s:\n%s", want, out)
		}
	}
	for _, want := range []string{"describe", "--format", "Json", "--non-interactive"} {
		if !slices.Contains(dr.args, want) {
			t.Errorf("aspire args %v lack %s", dr.args, want)
		}
	}
	if strings.Contains(out.String(), "SECRETTOKEN") {
		t.Errorf("secret printed:\n%s", out)
	}
}

func TestExposeApphostFlagIsPassedThrough(t *testing.T) {
	env, dr, _, _ := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	if err := runExpose(t, env, "--apphost", "/src/app/apphost.mts"); err != nil {
		t.Fatal(err)
	}
	i := slices.Index(dr.args, "--apphost")
	if i < 0 || dr.args[i+1] != "/src/app/apphost.mts" {
		t.Errorf("args %v", dr.args)
	}
}

func TestExposeKeepsForwardsWhenDescribeFails(t *testing.T) {
	env, _, fw, out := exposeEnv(t, 3,
		step{out: describeJSON("x", 12175)},
		step{err: errors.New("aspire: boom")},
		step{out: "not json"})
	if err := runExpose(t, env); err != nil {
		t.Fatal(err)
	}
	if want := [][]int{{12175}}; !reflect.DeepEqual(fw.syncs, want) {
		t.Errorf("a failed poll must not change the forwards: %v", fw.syncs)
	}
	if !strings.Contains(out.String(), "boom") {
		t.Errorf("failure not reported:\n%s", out)
	}
}

func TestExposeEmptyOutputClosesForwards(t *testing.T) {
	env, _, fw, out := exposeEnv(t, 2,
		step{out: describeJSON("x", 12175)},
		step{out: ""}) // no AppHost running
	if err := runExpose(t, env); err != nil {
		t.Fatal(err)
	}
	if want := [][]int{{12175}, {}}; !reflect.DeepEqual(fw.syncs, want) {
		t.Errorf("syncs %v want %v", fw.syncs, want)
	}
	if !strings.Contains(out.String(), "no running AppHost") {
		t.Errorf("output:\n%s", out)
	}
}

func TestExposeReportsPortsThatCouldNotBeOpened(t *testing.T) {
	env, _, fw, out := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	fw.failed = map[int]error{12175: errors.New("address in use")}
	if err := runExpose(t, env); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "12175") || !strings.Contains(out.String(), "address in use") {
		t.Errorf("output:\n%s", out)
	}
}

func TestExposeRejectsBadSetup(t *testing.T) {
	env, _, _, _ := exposeEnv(t, 1, step{out: ""})
	os.Remove(filepath.Join(env.Dir, "wg0.conf"))
	if err := runExpose(t, env); err == nil {
		t.Error("without a config and without --bind, expose must fail")
	}
	env, _, _, _ = exposeEnv(t, 1, step{out: ""})
	for _, bind := range []string{"0.0.0.0", "::", "nonsense"} {
		if err := runExpose(t, env, "--bind", bind); err == nil {
			t.Errorf("--bind %s accepted", bind)
		}
	}
	env, _, _, _ = exposeEnv(t, 1, step{out: ""})
	if err := runExpose(t, env, "--interval", "0s"); err == nil {
		t.Error("zero interval accepted")
	}
}

func TestExposeBindFlagOverridesConfig(t *testing.T) {
	env, _, fw, _ := exposeEnv(t, 1, step{out: ""})
	if err := runExpose(t, env, "--bind", "10.88.0.9"); err != nil {
		t.Fatal(err)
	}
	if fw.bind != netip.MustParseAddr("10.88.0.9") {
		t.Errorf("bind %v", fw.bind)
	}
}

// Firewall rules load from PreUp, which `wg syncconf` never re-runs, so a
// reload must re-apply them or peers enrolled after `up` are never allowed.
func TestReloadReappliesFirewallWithEnrolledPeers(t *testing.T) {
	relayEnv, relayRun, relayOut := newEnv(t)
	initRelay(t, relayEnv)
	h, _ := ServeHandler(relayEnv)
	srv := httptest.NewServer(h)
	defer srv.Close()

	for i, role := range []string{"server", "consumer"} {
		env, run, out := newEnv(t)
		run.n = byte(i * 10) // distinct key per machine
		tok, key := invite(t, relayEnv, relayOut, role)
		if err := Run(context.Background(), env, []string{"join", tok, "--relay", srv.URL, "--relay-key", key, "--name", fmt.Sprintf("m%d", i), "--mode", role}); err != nil {
			t.Fatalf("join %s: %v\n%s", role, err, out)
		}
	}
	var last string
	for _, c := range relayRun.calls {
		if c.name == "nft" && len(c.args) > 0 && c.args[0] == "-f" && strings.HasPrefix(c.stdin, "table ") { // not a session
			last = c.stdin
		}
	}
	// Enrolled but nothing announced: the table is applied and grants nothing.
	for _, want := range []string{"flush set inet aspire_wg access", "add rule inet aspire_wg peers drop"} {
		if !strings.Contains(last, want) {
			t.Errorf("firewall script lacks %q:\n%s", want, last)
		}
	}
}

// --- announcing ephemeral ports to the relay ---

type announced struct {
	url   string
	ports []int
}

// withAnnouncer records what expose tells the relay; fail makes call number i (0-based) fail.
func withAnnouncer(env *Env, fail map[int]error) *[]announced {
	var got []announced
	env.AnnouncePorts = func(ctx context.Context, url, _ string, ports []int) error {
		i := len(got)
		got = append(got, announced{url, append([]int{}, ports...)})
		return fail[i]
	}
	return &got
}

func TestExposeAnnouncesForwardedPortsToTheRelayOverTheVPN(t *testing.T) {
	env, _, fw, _ := exposeEnv(t, 1, step{out: describeJSON("SECRETTOKEN", 43121, 43122, 43123)})
	fw.failed = map[int]error{43122: errors.New("address in use")}
	got := withAnnouncer(&env, nil)
	if err := runExpose(t, env); err != nil {
		t.Fatal(err)
	}
	// 10.88.0.1 is the relay's VPN address (first host of the client's /24).
	want := []announced{{"http://10.88.0.1:51821", []int{43121, 43123}}, {"http://10.88.0.1:51821", []int{}}}
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("announced %v want %v (ports that could not be forwarded must not be announced; shutdown closes them)", *got, want)
	}
}

func TestExposeAnnouncesOnlyWhenThePortSetChanges(t *testing.T) {
	env, _, _, _ := exposeEnv(t, 4,
		step{out: describeJSON("x", 12175)},
		step{out: describeJSON("x", 12175)},
		step{err: errors.New("aspire: boom")}, // a failed poll says nothing new
		step{out: describeJSON("x", 12175, 12176)})
	got := withAnnouncer(&env, nil)
	if err := runExpose(t, env); err != nil {
		t.Fatal(err)
	}
	var ports [][]int
	for _, a := range *got {
		ports = append(ports, a.ports)
	}
	if want := [][]int{{12175}, {12175, 12176}, {}}; !reflect.DeepEqual(ports, want) {
		t.Errorf("announcements %v want %v", ports, want)
	}
}

func TestExposeAnnouncesEmptySetAtStartToClearStalePorts(t *testing.T) {
	env, _, _, _ := exposeEnv(t, 1, step{out: ""}) // no AppHost yet
	got := withAnnouncer(&env, nil)
	if err := runExpose(t, env); err != nil {
		t.Fatal(err)
	}
	if len(*got) == 0 || len((*got)[0].ports) != 0 {
		t.Errorf("a previous run's ports must be closed on the relay: %v", *got)
	}
}

func TestExposeRetriesAFailedAnnouncementAndSaysSo(t *testing.T) {
	env, _, _, out := exposeEnv(t, 3,
		step{out: describeJSON("x", 12175)},
		step{out: describeJSON("x", 12175)},
		step{out: describeJSON("x", 12175)})
	got := withAnnouncer(&env, map[int]error{0: errors.New("relay unreachable")})
	if err := runExpose(t, env); err != nil {
		t.Fatal(err)
	}
	if len(*got) < 2 || !reflect.DeepEqual((*got)[1].ports, []int{12175}) {
		t.Errorf("failed announcement not retried: %v", *got)
	}
	if !strings.Contains(out.String(), "relay unreachable") {
		t.Errorf("failure not reported:\n%s", out)
	}
	if n := strings.Count(out.String(), "relay unreachable"); n != 1 {
		t.Errorf("the same warning repeated %d times", n)
	}
}

func TestExposeAnnounceUsesRelayFlagWhenGiven(t *testing.T) {
	env, _, _, _ := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	got := withAnnouncer(&env, nil)
	if err := runExpose(t, env, "--relay", "http://10.88.0.1:9999"); err != nil {
		t.Fatal(err)
	}
	if (*got)[0].url != "http://10.88.0.1:9999" {
		t.Errorf("url %q", (*got)[0].url)
	}
}

func TestExposeWithoutVPNConfigDoesNotAnnounce(t *testing.T) {
	env, _, _, _ := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	got := withAnnouncer(&env, nil)
	if err := runExpose(t, env, "--bind", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	// the config exists here, so the relay is still derivable; remove it to check the other branch
	os.Remove(filepath.Join(env.Dir, "wg0.conf"))
	*got = nil
	if err := runExpose(t, env, "--bind", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 0 {
		t.Errorf("no relay address known, nothing to announce to: %v", *got)
	}
}

// Existing instructions pass --ports auto; it is now the only behaviour.
func TestInitStillAcceptsPortsAuto(t *testing.T) {
	env, _, _ := newEnv(t)
	initRelay(t, env, "--ports", "auto")
}

// Whole path on the relay: an announcement over the (fake) VPN reaches the firewall.
func TestAnnouncedPortsReachTheRelayFirewall(t *testing.T) {
	relayEnv, relayRun, relayOut := newEnv(t)
	initRelay(t, relayEnv)
	h, _ := ServeHandler(relayEnv)
	srv := httptest.NewServer(h)
	defer srv.Close()
	for i, role := range []string{"server", "consumer"} {
		env, run, out := newEnv(t)
		run.n = byte(i * 10)
		tok, key := invite(t, relayEnv, relayOut, role)
		if err := Run(context.Background(), env, []string{"join", tok, "--relay", srv.URL, "--relay-key", key, "--name", fmt.Sprintf("m%d", i), "--mode", role}); err != nil {
			t.Fatalf("join %s: %v\n%s", role, err, out)
		}
	}
	lastScript := func() string {
		var last string
		for _, c := range relayRun.calls {
			if c.name == "nft" && len(c.args) > 0 && c.args[0] == "-f" && strings.HasPrefix(c.stdin, "table ") { // not a session
				last = c.stdin
			}
		}
		return last
	}
	if strings.Contains(lastScript(), "add element") {
		t.Fatalf("nothing announced yet, nothing may be open:\n%s", lastScript())
	}
	// Deliver the announcement as the server's VPN address.
	body := strings.NewReader(`{"ports":[43121]}`)
	req := httptest.NewRequest("POST", "/v1/ports", body)
	req.RemoteAddr = "10.88.0.2:5555"
	h.ServeHTTP(httptest.NewRecorder(), req)
	if want := "add element inet aspire_wg access { 10.88.0.3 . 10.88.0.2 . 43121 }"; !strings.Contains(lastScript(), want) {
		t.Errorf("firewall lacks %q:\n%s", want, lastScript())
	}
}
