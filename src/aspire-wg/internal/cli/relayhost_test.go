package cli

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"aspirewg/internal/filelock"
	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
	"aspirewg/internal/wgkey"
)

func TestInitIntermediateWritesConfig(t *testing.T) {
	env, r, out := newEnv(t)
	initRelay(t, env)
	for _, f := range []string{"private.key", "state.json", "network.json"} {
		fi, err := os.Stat(filepath.Join(env.Dir, f))
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s perm %v, want 0600", f, fi.Mode().Perm())
		}
	}
	public, err := wgkey.Public(strings.TrimSpace(read(t, env.path("private.key"))))
	if err != nil {
		t.Fatal(err)
	}
	n, err := loadNetwork(env)
	if err != nil || n.RelayKey != public || n.ListenPort != 51820 || n.Subnet.String() != "10.88.0.0/24" {
		t.Errorf("network %+v %v, key %s", n, err, public)
	}
	if !strings.Contains(out.String(), public) || !strings.Contains(out.String(), "aspire-wg serve") {
		t.Errorf("output:\n%s", out)
	}
	if len(r.calls) != 0 {
		t.Errorf("init needs no other programs, ran %v", r.calls)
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

// Existing instructions pass --ports auto; it is now the only behaviour.
func TestInitStillAcceptsPortsAuto(t *testing.T) {
	env, _, _ := newEnv(t)
	initRelay(t, env, "--ports", "auto")
}

// Podman's default network is 10.88.0.0/16, and Aspire here runs on Podman.
func TestTheDefaultSubnetStaysClearOfContainerNetworks(t *testing.T) {
	env, _, _ := newEnv(t)
	mustRun(t, env, "init", "intermediate", "--endpoint", "relay.example.com:51820")
	n, err := loadNetwork(env)
	if err != nil {
		t.Fatal(err)
	}
	if n.Subnet.String() != "10.213.0.0/24" {
		t.Errorf("default subnet %s", n.Subnet)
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

func TestInitWritesCurrentStateSoNothingIsMigrated(t *testing.T) {
	env, _, _ := newEnv(t)
	initRelay(t, env)
	mustRun(t, env, "invite", "--role", "server")
	if exists(env.path("state.json.v1")) {
		t.Errorf("a new relay was migrated from an old format:\n%s", read(t, env.path("state.json.v1")))
	}
}

func TestUpgradedRelayKeepsItsPeersAndCanRevokeThem(t *testing.T) {
	env, _, _ := newEnv(t)
	initRelay(t, env)
	old := `{"peers":[{"Name":"dev","Role":"server","PublicKey":"DEVKEY=","Address":"10.88.0.2"},` +
		`{"Name":"biz","Role":"consumer","PublicKey":"BIZKEY=","Address":"10.88.0.3"}],"invites":[]}`
	if err := os.WriteFile(filepath.Join(env.Dir, "state.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRun(t, env, "revoke", "biz")
	list := mustRun(t, env, "relay", "list")
	if !strings.Contains(list, "dev (server) 10.88.0.2") || strings.Contains(list, "biz") {
		t.Errorf("after revoke:\n%s", list)
	}
}

// A re-initialised relay has a new key, so peers from a leftover state file
// must not come back.
func TestInitStartsFromAnEmptyState(t *testing.T) {
	env, _, _ := newEnv(t)
	leftover := `{"peers":[{"Name":"ghost","Role":"server","PublicKey":"GHOSTKEY=","Address":"10.88.0.2"}],"invites":[]}`
	if err := os.WriteFile(env.path("state.json"), []byte(leftover), 0o600); err != nil {
		t.Fatal(err)
	}
	initRelay(t, env)
	if state := read(t, env.path("state.json")); strings.Contains(state, "GHOSTKEY=") {
		t.Errorf("leftover peer survived init:\n%s", state)
	}
}

func TestRelayCreateAndList(t *testing.T) {
	env, _, _ := twoTenants(t)
	id := idRE.FindString(mustRun(t, env, "relay", "create", "My shop"))
	if id == "" {
		t.Fatal("create printed no relay ID")
	}
	list := mustRun(t, env, "relay", "list")
	for _, want := range []string{"default", id + "  My shop", "dev (server) 10.88.0.3  ports 5000", "biz (consumer) 10.88.0.2"} {
		if !strings.Contains(list, want) {
			t.Errorf("list lacks %q:\n%s", want, list)
		}
	}
}

func TestRelayCommandRejectsBadUse(t *testing.T) {
	env, _, _ := twoTenants(t)
	before := mustRun(t, env, "relay", "list")
	for _, args := range [][]string{
		{"relay"}, {"relay", "bogus"}, {"relay", "create"}, {"relay", "create", "two", "words"}, {"relay", "create", "a\nb"},
		{"relay", "list", "extra"}, {"relay", "delete"}, {"relay", "delete", "no-such-id"},
	} {
		if _, err := run(t, env, args...); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
	if after := mustRun(t, env, "relay", "list"); after != before {
		t.Errorf("a refused command changed something:\n%s", after)
	}
	client, _, _ := newEnv(t)
	if _, err := run(t, client, "relay", "list"); err == nil {
		t.Error("accepted on a machine that is not a relay host")
	}
}

func grants(t *testing.T, s *relay.Store) string {
	t.Helper()
	var out []string
	s.WithMembers(func(m []wgconf.Member) error {
		for _, g := range wgconf.Access(m) {
			out = append(out, g.Consumer.String()+">"+g.Server.String()+":"+strconv.Itoa(g.Port))
		}
		return nil
	})
	return strings.Join(out, " ")
}

func TestRelayDeleteWithdrawsItsAccess(t *testing.T) {
	env, _, s := twoTenants(t)
	id := s.Relays()[1].ID // relay a
	mustRun(t, env, "relay", "delete", id)
	if got := grants(t, s); got != "10.88.0.4>10.88.0.5:6000" {
		t.Errorf("after deleting relay a: %s", got)
	}
	if strings.Contains(mustRun(t, env, "relay", "list"), id) {
		t.Error("still listed")
	}
}

func TestInviteGoesToTheNamedRelay(t *testing.T) {
	env, _, s := twoTenants(t)
	b := s.Relays()[2].ID
	out := mustRun(t, env, "invite", "--relay-id", b, "--role", "consumer")
	m := joinLine.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no join line:\n%s", out)
	}
	member, err := s.Redeem(m[1], "new", testKey(1))
	if err != nil || member.RelayID != b {
		t.Fatalf("%+v %v", member, err)
	}
}

// With several relays, guessing which one is meant could hand access to the
// wrong tenant.
func TestInviteAndRevokeNeedARelayOnceThereAreSeveral(t *testing.T) {
	env, _, _ := twoTenants(t)
	before := mustRun(t, env, "relay", "list")
	for _, args := range [][]string{
		{"invite", "--role", "consumer"},
		{"revoke", "biz"},
		{"invite", "--relay-id", "no-such-id", "--role", "consumer"},
		{"revoke", "--relay-id", "no-such-id", "biz"},
	} {
		_, err := run(t, env, args...)
		if err == nil || !strings.Contains(err.Error(), "relay list") {
			t.Errorf("%q: want an error pointing at `relay list`, got %v", args, err)
		}
	}
	if after := mustRun(t, env, "relay", "list"); after != before {
		t.Errorf("a refused command changed something:\n%s", after)
	}
}

func TestRevokeReachesOnlyTheNamedRelay(t *testing.T) {
	env, _, s := twoTenants(t)
	a := s.Relays()[1].ID
	mustRun(t, env, "revoke", "--relay-id", a, "biz") // relay b has a "biz" too
	if got := grants(t, s); got != "10.88.0.4>10.88.0.5:6000" {
		t.Errorf("after revoke: %s", got)
	}
	if _, err := run(t, env, "revoke", "--relay-id", a, "biz"); err == nil {
		t.Error("revoking an unknown peer must fail")
	}
}

func TestASingleRelayNeedsNoID(t *testing.T) {
	env, _, _ := newEnv(t)
	initRelay(t, env)
	s := storeOf(t, env)
	// The only relay, but no longer the one init made.
	if err := s.DeleteRelay(s.Relays()[0].ID); err != nil {
		t.Fatal(err)
	}
	only, _ := s.CreateRelay("only")
	out := mustRun(t, env, "invite", "--role", "server")
	m := joinLine.FindStringSubmatch(out)
	member, err := s.Redeem(m[1], "dev", testKey(1))
	if err != nil || member.RelayID != only.ID {
		t.Fatalf("%+v %v", member, err)
	}
	mustRun(t, env, "revoke", "dev")
}

func sessionLeft(t *testing.T, s *relay.Store, a string) time.Duration {
	t.Helper()
	all, err := s.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	return all[netip.MustParseAddr(a)]
}

func TestActivateStartsTheConsumersSession(t *testing.T) {
	env, _, s := twoTenants(t)
	b := s.Relays()[2].ID // after "default" and "a"
	out := mustRun(t, env, "activate", "--relay-id", b, "biz")
	if !strings.Contains(out, "biz (10.88.0.4)") || !strings.Contains(out, "an hour") {
		t.Errorf("unexpected output %q", out)
	}
	if got := sessionLeft(t, s, "10.88.0.4"); got != time.Hour {
		t.Errorf("session: %v", got)
	}
	if got := sessionLeft(t, s, "10.88.0.2"); got != 0 {
		t.Errorf("the other consumer got one too: %v", got)
	}
}

func TestActivateRefuses(t *testing.T) {
	env, _, s := twoTenants(t)
	a := s.Relays()[1].ID
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no name":           {[]string{"activate"}, "usage"},
		"unnamed relay":     {[]string{"activate", "biz"}, "--relay-id"},
		"unknown member":    {[]string{"activate", "--relay-id", a, "nobody"}, "no member"},
		"a server":          {[]string{"activate", "--relay-id", a, "dev"}, "server"},
		"unknown relay":     {[]string{"activate", "--relay-id", "no-such", "biz"}, "no-such"},
		"two names at once": {[]string{"activate", "--relay-id", a, "biz", "dev"}, "usage"},
	} {
		if _, err := run(t, env, c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	if left, _ := s.Sessions(); len(left) != 0 {
		t.Errorf("a refused command started a session: %v", left)
	}
}

// ---- serve ----

// serve runs `serve` until its sleep has been called rounds times, so that it
// applies the state once at start and rounds-1 times after that. during is
// called in each sleep.
func serve(t *testing.T, env Env, rounds int, during func(round int), args ...string) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	slept := 0
	env.Sleep = func(ctx context.Context, d time.Duration) error {
		if d != reconcileEvery {
			t.Errorf("slept %v", d)
		}
		slept++
		if during != nil {
			during(slept)
		}
		if slept >= rounds {
			cancel()
		}
		return ctx.Err()
	}
	return Run(ctx, env, append([]string{"serve", "--listen", "127.0.0.1:0"}, args...))
}

const allDevices = "10.88.0.2/32 10.88.0.3/32 10.88.0.4/32 10.88.0.5/32"

func TestServeRunsTheTunnelWithEveryDevice(t *testing.T) {
	env, r, _ := twoTenants(t)
	tn := withTunnel(&env)
	var first string
	if err := serve(t, env, 1, func(int) { first = tn.allowed() }); err != nil {
		t.Fatal(err)
	}
	if first != allDevices {
		t.Errorf("peers %q", first)
	}
	if tn.config.Address != netip.MustParseAddr("10.88.0.1") || tn.config.ListenPort != 51820 ||
		tn.config.PrivateKey != strings.TrimSpace(read(t, env.path("private.key"))) {
		t.Errorf("config %+v", tn.config)
	}
	if _, ok := tn.listeners[51821]; !ok || len(tn.listeners) != 1 {
		t.Errorf("listening in the tunnel on %v", tn.listeners)
	}
	if !tn.closed {
		t.Error("tunnel left running")
	}
	if len(r.calls) != 0 {
		t.Errorf("serve needs no other programs, ran %v", r.calls)
	}
}

// Changes made by other commands take effect without restarting serve. A removed
// device stays a peer for one more round, so that it can be told that its
// connections are closed; the gateway refuses it anything meanwhile.
func TestServeFollowsTheState(t *testing.T) {
	env, _, s := twoTenants(t)
	tn := withTunnel(&env)
	var seen []string
	err := serve(t, env, 3, func(round int) {
		seen = append(seen, tn.allowed())
		if round == 1 {
			if err := s.DeleteRelay(s.Relays()[1].ID); err != nil {
				t.Fatal(err)
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{allDevices, allDevices, "10.88.0.4/32 10.88.0.5/32"}; strings.Join(seen, "|") != strings.Join(want, "|") {
		t.Errorf("peers %q, want %q", seen, want)
	}
}

func TestServeRemovesEveryPeerWhileTheStateCannotBeRead(t *testing.T) {
	env, _, _ := twoTenants(t)
	tn := withTunnel(&env)
	good := read(t, env.path("state.json"))
	var seen []string
	out := env.Out.(interface{ String() string })
	err := serve(t, env, 4, func(round int) {
		seen = append(seen, tn.allowed())
		switch round {
		case 1:
			os.WriteFile(env.path("state.json"), []byte("garbage"), 0o600)
		case 3:
			os.WriteFile(env.path("state.json"), []byte(good), 0o600)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{allDevices, "", "", allDevices}; strings.Join(seen, "|") != strings.Join(want, "|") {
		t.Errorf("peers %q, want %q", seen, want)
	}
	if n := strings.Count(out.String(), "warning:"); n != 1 {
		t.Errorf("warned %d times:\n%s", n, out.String())
	}
}

// Peers look for the relay inside the tunnel on the default port, and a second
// join on the port of the enrolment URL, so serve answers on both.
func TestServeUsesItsPortInsideTheTunnelToo(t *testing.T) {
	env, _, _ := twoTenants(t)
	tn := withTunnel(&env)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	if err := serve(t, env, 1, nil, "--listen", "127.0.0.1:"+strconv.Itoa(port)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []int{port, 51821} {
		if _, ok := tn.listeners[p]; !ok {
			t.Errorf("not listening in the tunnel on %d: %v", p, tn.listeners)
		}
	}
}

func TestServeRefusesAnUnusableListenAddress(t *testing.T) {
	env, _, _ := twoTenants(t)
	withTunnel(&env)
	for _, bad := range []string{"nonsense", "127.0.0.1:no-such-port"} {
		if err := Run(context.Background(), env, []string{"serve", "--listen", bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestServeNeedsARelayHostAndTheTunnelToItself(t *testing.T) {
	client, _, _ := newEnv(t)
	withTunnel(&client)
	if err := serve(t, client, 1, nil); err == nil || !strings.Contains(err.Error(), "not a relay") {
		t.Errorf("not a relay: %v", err)
	}
	env, _, _ := twoTenants(t)
	tn := withTunnel(&env)
	release, err := filelock.Try(env.path("tunnel.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := serve(t, env, 1, nil); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("a second serve: %v", err)
	}
	if tn.config.PrivateKey != "" {
		t.Error("started a second tunnel")
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }
func (l *lockedBuffer) Reset()         { l.mu.Lock(); defer l.mu.Unlock(); l.b.Reset() }

func TestServeEnrolsMachinesOnThePublicAddressAndNothingElse(t *testing.T) {
	env, _, _ := newEnv(t)
	initRelay(t, env)
	tn := withTunnel(&env)
	out := &lockedBuffer{}
	env.Out = out
	invited := mustRun(t, env, "invite", "--role", "consumer")
	tok := joinLine.FindStringSubmatch(invited)[1]
	err := serve(t, env, 1, func(int) {
		m := regexp.MustCompile(`enrolment endpoint on (\S+)`).FindStringSubmatch(out.String())
		if m == nil {
			t.Fatalf("no address:\n%s", out)
		}
		base := "http://" + m[1]
		client, _, _ := newEnv(t)
		if o, err := run(t, client, "join", tok, "--relay", base, "--name", "biz"); err != nil {
			t.Fatalf("%v %s", err, o)
		}
		// The new peer is in the tunnel before join returns.
		if got := tn.allowed(); got != "10.88.0.2/32" {
			t.Errorf("peers %q", got)
		}
		for _, path := range []string{"/v1/ports", "/v1/memberships"} {
			res, err := http.Post(base+path, "application/json", strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusNotFound {
				t.Errorf("%s on the public address: %d", path, res.StatusCode)
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := storeOf(t, env).Sessions(); left[netip.MustParseAddr("10.88.0.2")] != time.Hour {
		t.Errorf("a joined consumer has a session: %v", left)
	}
}

func TestStatusShowsARunningTunnel(t *testing.T) {
	env, _, _ := twoTenants(t)
	withTunnel(&env)
	viewer := env
	viewer.Out = &lockedBuffer{}
	var during string
	if err := serve(t, env, 1, func(int) { during = mustRun(t, viewer, "status") }); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(during, "PEER=") || !strings.Contains(during, "10.88.0.2/32") {
		t.Errorf("status while running:\n%s", during)
	}
	if got := mustRun(t, viewer, "status"); strings.Contains(got, "PEER=") || !strings.Contains(got, "not running") {
		t.Errorf("status afterwards:\n%s", got)
	}
}

func TestStatusWithoutConfigurationFails(t *testing.T) {
	env, _, _ := newEnv(t)
	env.Dir = filepath.Join(env.Dir, "nothing")
	if _, err := run(t, env, "status"); err == nil {
		t.Fatal("accepted")
	}
	if exists(env.Dir) {
		t.Error("status created the directory")
	}
}

// There is no interface to bring up: saying so beats silently doing nothing.
func TestUpAndDownExplainThatThereIsNothingToDo(t *testing.T) {
	env, r, _ := twoTenants(t)
	for _, c := range []string{"up", "down"} {
		if _, err := run(t, env, c); err == nil || !strings.Contains(err.Error(), "connect") {
			t.Errorf("%s: %v", c, err)
		}
	}
	if len(r.calls) != 0 {
		t.Errorf("ran %v", r.calls)
	}
}

// ---- agent ----

// announcedOut says when a given text has been printed.
type announcedOut struct {
	lockedBuffer
	want string
	seen chan struct{}
	once sync.Once
}

func (w *announcedOut) Write(p []byte) (int, error) {
	w.lockedBuffer.Write(p)
	if strings.Contains(w.String(), w.want) {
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
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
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

func TestAgentEnrolsAndStartsSessions(t *testing.T) {
	env, r, _ := newEnv(t)
	initRelay(t, env)
	call, stop := runAgent(t, env)

	const id = "11111111-1111-4111-8111-111111111111"
	key := testKey(9)
	for _, c := range [][3]string{
		{"PUT", "/v1/relays/" + id, `{"label":"shop"}`},
		{"PUT", "/v1/relays/" + id + "/devices", `{"public_key":"` + key + `","name":"biz","role":"consumer"}`},
	} {
		if code, body := call(c[0], c[1], c[2]); code >= 300 {
			t.Fatalf("%s %s: %d %s", c[0], c[1], code, body)
		}
	}
	devices := func() string {
		code, body := call("GET", "/v1/relays/"+id+"/devices", "")
		if code != 200 {
			t.Fatalf("devices: %d %s", code, body)
		}
		return body
	}
	if body := devices(); !strings.Contains(body, `"session_seconds":0`) {
		t.Errorf("enrolling gave access: %s", body)
	}
	if code, body := call("PUT", "/v1/sessions", `{"public_key":"`+key+`"}`); code >= 300 {
		t.Fatalf("session: %d %s", code, body)
	}
	if body := devices(); !strings.Contains(body, `"session_seconds":3600`) {
		t.Errorf("no session: %s", body)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 0 {
		t.Errorf("ran %v", r.calls)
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

// The default socket must be somewhere a user without privileges can make it.
func TestAgentSocketDefaultsToTheUsersOwnDirectories(t *testing.T) {
	env, _, _ := newEnv(t)
	if got := env.defaultSocket("/run/user/1000"); got != "/run/user/1000/aspire-wg/agent.sock" {
		t.Errorf("with a runtime directory: %s", got)
	}
	if got := env.defaultSocket(""); got != env.path("agent.sock") {
		t.Errorf("without: %s", got)
	}
}

func TestDefaultDirNeedsNoPrivileges(t *testing.T) {
	config := func() (string, error) { return "/home/u/.config", nil }
	if got, err := DefaultDir("/srv/x", config); got != "/srv/x" || err != nil {
		t.Errorf("ASPIRE_WG_DIR: %s %v", got, err)
	}
	if got, err := DefaultDir("", config); got != "/home/u/.config/aspire-wg" || err != nil {
		t.Errorf("default: %s %v", got, err)
	}
	if _, err := DefaultDir("", func() (string, error) { return "", os.ErrNotExist }); err == nil {
		t.Error("no home accepted")
	}
}
