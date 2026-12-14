package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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

	"aspirewg/internal/enroll"
	"aspirewg/internal/filelock"
	"aspirewg/internal/gateway"
	"aspirewg/internal/wgconf"
)

type fakeFwd struct {
	bind   netip.Addr
	listen func(port int) (net.Listener, error)
	syncs  [][]int
	closed bool
	failed map[int]error
}

func (f *fakeFwd) Sync(p []int) map[int]error {
	f.syncs = append(f.syncs, append(make([]int, 0, len(p)), p...))
	return f.failed
}
func (f *fakeFwd) Close() error { f.closed = true; return nil }

type step = struct {
	out string
	err error
}

// describeRunner answers `aspire describe` from a script, one entry per poll,
// for each AppHost ("" when none is named).
type describeRunner struct {
	fakeRunner
	script map[string][]step
	polls  map[string]int
	args   []string
	name   string
}

func (d *describeRunner) Run(stdin, name string, args ...string) (string, error) {
	if filepath.Base(name) != "aspire" {
		return d.fakeRunner.Run(stdin, name, args...)
	}
	d.name, d.args = name, args
	apphost := ""
	if i := slices.Index(args, "--apphost"); i >= 0 {
		apphost = args[i+1]
	}
	script, ok := d.script[apphost]
	if !ok {
		script = d.script[""]
	}
	i := min(d.polls[apphost], len(script)-1)
	d.polls[apphost]++
	return script[i].out, script[i].err
}

func describeJSON(secret string, ports ...int) string {
	var urls []string
	for _, p := range ports {
		urls = append(urls, fmt.Sprintf(`{"name":"http","url":"http://localhost:%d/?t=%s"}`, p, secret))
	}
	return fmt.Sprintf(`{"resources":[{"displayName":"web","state":"Running","urls":[%s],"environment":{"K":"%s"}}]}`, strings.Join(urls, ","), secret)
}

func writeClientConfig(t *testing.T, env Env) {
	t.Helper()
	n := wgconf.Network{Subnet: netip.MustParsePrefix("10.88.0.0/24"), Endpoint: "relay.example.com:51820", RelayKey: testKey(1)}
	private := testKey(2) // any 32 bytes will do
	os.WriteFile(env.path("private.key"), []byte(private+"\n"), 0o600)
	os.WriteFile(env.path("wg0.conf"), []byte(wgconf.RenderClient(private, netip.MustParseAddr("10.88.0.2"), n)), 0o600)
}

// stopAfter makes env's sleep end the command after n polls, calling during first.
func stopAfter(env *Env, n int, during func(int)) {
	i := 0
	env.Sleep = func(ctx context.Context, d time.Duration) error {
		i++
		if during != nil {
			during(i)
		}
		if i >= n {
			return context.Canceled
		}
		return nil
	}
}

type exposed struct {
	env    Env
	runner *describeRunner
	fwd    *fakeFwd
	tunnel *fakeTunnel
	out    *bytes.Buffer
}

// exposeEnv wires a client config, fakes, and a Sleep that stops after n polls.
func exposeEnv(t *testing.T, polls int, script ...step) *exposed {
	t.Helper()
	env, _, out := newEnv(t)
	writeClientConfig(t, env)
	e := &exposed{runner: &describeRunner{script: map[string][]step{"": script}, polls: map[string]int{}}, fwd: &fakeFwd{}, out: out}
	env.Runner = e.runner
	e.tunnel = withTunnel(&env)
	env.NewForwarder = func(b netip.Addr, listen func(int) (net.Listener, error)) (Forwarder, error) {
		e.fwd.bind, e.fwd.listen = b, listen
		return e.fwd, nil
	}
	stopAfter(&env, polls, nil)
	e.env = env
	return e
}

func (e *exposed) run(t *testing.T, extra ...string) error {
	t.Helper()
	return Run(context.Background(), e.env, append([]string{"expose"}, extra...))
}

func TestExposeForwardsDiscoveredPortsOnVPNAddress(t *testing.T) {
	e := exposeEnv(t, 2,
		step{out: describeJSON("SECRETTOKEN", 12175, 12176)},
		step{out: describeJSON("SECRETTOKEN", 12175)})
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if e.fwd.bind != netip.MustParseAddr("10.88.0.2") {
		t.Errorf("bind %v", e.fwd.bind)
	}
	if want := [][]int{{12175, 12176}, {12175}}; !reflect.DeepEqual(e.fwd.syncs, want) {
		t.Errorf("syncs %v want %v", e.fwd.syncs, want)
	}
	if !e.fwd.closed || !e.tunnel.closed {
		t.Error("forwarder or tunnel not closed on exit")
	}
	for _, want := range []string{"http://10.88.0.2:12175", "http://10.88.0.2:12176"} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("output lacks %s:\n%s", want, e.out)
		}
	}
	for _, want := range []string{"describe", "--format", "Json", "--non-interactive"} {
		if !slices.Contains(e.runner.args, want) {
			t.Errorf("aspire args %v lack %s", e.runner.args, want)
		}
	}
	if strings.Contains(e.out.String(), "SECRETTOKEN") {
		t.Errorf("secret printed:\n%s", e.out)
	}
}

func TestExposeStartsATunnelToTheRelayOnly(t *testing.T) {
	e := exposeEnv(t, 1, step{out: ""})
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	c := e.tunnel.config
	if c.Address != netip.MustParseAddr("10.88.0.2") || c.PrivateKey != testKey(2) || c.ListenPort != 0 || len(c.Peers) != 1 {
		t.Fatalf("config %+v", c)
	}
	p := c.Peers[0]
	if p.PublicKey != testKey(1) || p.Endpoint != "relay.example.com:51820" || p.Allowed != netip.MustParsePrefix("10.88.0.0/24") || p.Keepalive != 25*time.Second {
		t.Errorf("peer %+v", p)
	}
}

// chanListener hands out the connections it is given.
type chanListener struct {
	net.Listener
	conns chan net.Conn
}

func (l chanListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (l chanListener) Close() error { return nil }

type fromConn struct {
	net.Conn
	from   string
	closed chan struct{}
}

func (c fromConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.from))
}
func (c fromConn) Close() error { close(c.closed); return nil }

// The relay decides who may connect, so nobody else is listened to.
func TestExposedPortsAcceptOnlyTheRelay(t *testing.T) {
	e := exposeEnv(t, 1, step{out: ""})
	conns := make(chan net.Conn, 2)
	e.tunnel.listen = func(int) (net.Listener, error) { return chanListener{conns: conns}, nil }
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	l, err := e.fwd.listen(12175)
	if err != nil {
		t.Fatal(err)
	}
	other := fromConn{from: "10.88.0.3:1000", closed: make(chan struct{})}
	relay := fromConn{from: "10.88.0.1:1000", closed: make(chan struct{})}
	conns <- other
	conns <- relay
	got, err := l.Accept()
	if err != nil || got.RemoteAddr().String() != "10.88.0.1:1000" {
		t.Fatalf("%v %v", got, err)
	}
	select {
	case <-other.closed:
	default:
		t.Error("the other connection was left open")
	}
}

func TestExposeApphostFlagIsPassedThrough(t *testing.T) {
	e := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	if err := e.run(t, "--apphost", "/src/app/apphost.mts"); err != nil {
		t.Fatal(err)
	}
	i := slices.Index(e.runner.args, "--apphost")
	if i < 0 || e.runner.args[i+1] != "/src/app/apphost.mts" {
		t.Errorf("args %v", e.runner.args)
	}
}

func TestExposeKeepsForwardsWhenDescribeFails(t *testing.T) {
	e := exposeEnv(t, 3,
		step{out: describeJSON("x", 12175)},
		step{err: errors.New("aspire: boom")},
		step{out: "not json"})
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if want := [][]int{{12175}}; !reflect.DeepEqual(e.fwd.syncs, want) {
		t.Errorf("a failed poll must not change the forwards: %v", e.fwd.syncs)
	}
	if !strings.Contains(e.out.String(), "boom") {
		t.Errorf("failure not reported:\n%s", e.out)
	}
}

func TestExposeEmptyOutputClosesForwards(t *testing.T) {
	e := exposeEnv(t, 2,
		step{out: describeJSON("x", 12175)},
		step{out: ""}) // no AppHost running
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if want := [][]int{{12175}, {}}; !reflect.DeepEqual(e.fwd.syncs, want) {
		t.Errorf("syncs %v want %v", e.fwd.syncs, want)
	}
	if !strings.Contains(e.out.String(), "no running AppHost") {
		t.Errorf("output:\n%s", e.out)
	}
}

func TestExposeReportsPortsThatCouldNotBeOpened(t *testing.T) {
	e := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	e.fwd.failed = map[int]error{12175: errors.New("address in use")}
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.out.String(), "12175") || !strings.Contains(e.out.String(), "address in use") {
		t.Errorf("output:\n%s", e.out)
	}
}

func TestExposeRejectsBadSetup(t *testing.T) {
	e := exposeEnv(t, 1, step{out: ""})
	os.Remove(e.env.path("wg0.conf"))
	if err := e.run(t); err == nil {
		t.Error("without a configuration, expose must fail")
	}
	// Nothing is ever published outside the tunnel.
	e = exposeEnv(t, 1, step{out: ""})
	if err := e.run(t, "--bind", "0.0.0.0"); err == nil {
		t.Error("--bind accepted")
	}
	e = exposeEnv(t, 1, step{out: ""})
	if err := e.run(t, "--interval", "0s"); err == nil {
		t.Error("zero interval accepted")
	}
	e = exposeEnv(t, 1, step{out: ""})
	release, err := filelock.Try(e.env.path("tunnel.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := e.run(t); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("tunnel in use: %v", err)
	}
}

// --- announcing ephemeral ports to the relay ---

type announced struct {
	url, relayID string
	ports        []int
}

// withAnnouncer records what expose tells the relay; fail makes call number i (0-based) fail.
func announceAll(ctx context.Context, url, relayID string, ports []int, r []wgconf.Resource) error {
	return enroll.AnnouncePorts(ctx, url, relayID, ports, r...)
}

func withAnnouncer(env *Env, fail map[int]error) *[]announced {
	var got []announced
	env.AnnouncePorts = func(ctx context.Context, url, relayID string, ports []int, _ []wgconf.Resource) error {
		i := len(got)
		got = append(got, announced{url, relayID, append([]int{}, ports...)})
		return fail[i]
	}
	return &got
}

func TestExposeAnnouncesForwardedPortsToTheRelayOverTheVPN(t *testing.T) {
	e := exposeEnv(t, 1, step{out: describeJSON("SECRETTOKEN", 43121, 43122, 43123)})
	e.fwd.failed = map[int]error{43122: errors.New("address in use")}
	got := withAnnouncer(&e.env, nil)
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	want := []announced{{"http://10.88.0.1:51821", "", []int{43121, 43123}}, {"http://10.88.0.1:51821", "", []int{}}}
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("announced %v want %v (ports that could not be forwarded must not be announced; shutdown closes them)", *got, want)
	}
}

// The request goes through the tunnel, which is how the relay knows who asks.
func TestExposeSendsTheAnnouncementThroughTheTunnel(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
	}))
	defer srv.Close()
	e := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	e.env.AnnouncePorts = announceAll
	e.tunnel.dial = func(context.Context, netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", srv.Listener.Addr().String())
	}
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if want := []string{`{"ports":[12175],"resources":[{"name":"web","state":"Running","endpoints":[{"port":12175,"scheme":"http"}]}]}`, `{"ports":[]}`}; !reflect.DeepEqual(bodies, want) {
		t.Errorf("relay got %q\n%s", bodies, e.out)
	}
	for _, to := range e.tunnel.dialled {
		if to != netip.MustParseAddrPort("10.88.0.1:51821") {
			t.Errorf("dialled %v", to)
		}
	}
}

func TestExposeAnnouncesOnlyWhenThePortSetChanges(t *testing.T) {
	e := exposeEnv(t, 4,
		step{out: describeJSON("x", 12175)},
		step{out: describeJSON("x", 12175)},
		step{err: errors.New("aspire: boom")}, // a failed poll says nothing new
		step{out: describeJSON("x", 12175, 12176)})
	got := withAnnouncer(&e.env, nil)
	if err := e.run(t); err != nil {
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
	e := exposeEnv(t, 1, step{out: ""}) // no AppHost yet
	got := withAnnouncer(&e.env, nil)
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if len(*got) == 0 || len((*got)[0].ports) != 0 {
		t.Errorf("a previous run's ports must be closed on the relay: %v", *got)
	}
}

func TestExposeRetriesAFailedAnnouncementAndSaysSo(t *testing.T) {
	s := step{out: describeJSON("x", 12175)}
	e := exposeEnv(t, 3, s, s, s)
	got := withAnnouncer(&e.env, map[int]error{0: errors.New("relay unreachable")})
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if len(*got) < 2 || !reflect.DeepEqual((*got)[1].ports, []int{12175}) {
		t.Errorf("failed announcement not retried: %v", *got)
	}
	if n := strings.Count(e.out.String(), "relay unreachable"); n != 1 {
		t.Errorf("warned %d times:\n%s", n, e.out)
	}
}

func TestExposeAnnounceUsesRelayFlagWhenGiven(t *testing.T) {
	e := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	got := withAnnouncer(&e.env, nil)
	if err := e.run(t, "--relay", "http://10.88.0.1:9999"); err != nil {
		t.Fatal(err)
	}
	if (*got)[0].url != "http://10.88.0.1:9999" {
		t.Errorf("url %q", (*got)[0].url)
	}
}

func TestExposeAnnouncesForTheNamedRelay(t *testing.T) {
	e := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	got := withAnnouncer(&e.env, nil)
	if err := e.run(t, "--relay-id", "r1"); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 2 || (*got)[0].relayID != "r1" || (*got)[1].relayID != "r1" {
		t.Errorf("sent %+v", *got)
	}
}

func TestExposeSaysToNameTheRelayWhenTheMachineServesSeveral(t *testing.T) {
	e := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	withAnnouncer(&e.env, map[int]error{0: errors.New("relay refused the port list (409): relay: the device serves several relays; name one")})
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.out.String(), "--relay-id") {
		t.Errorf("no hint:\n%s", e.out)
	}
}

// One tunnel serves one machine, so one expose shares every AppHost.
func TestExposeSharesAnAppHostInEachOfSeveralRelays(t *testing.T) {
	e := exposeEnv(t, 3)
	e.runner.script = map[string][]step{
		"/a": {{out: describeJSON("x", 5000)}, {out: describeJSON("x", 5000)}, {out: describeJSON("x", 5000)}},
		"/b": {{out: describeJSON("x", 6000)}, {err: errors.New("aspire: boom")}, {out: ""}},
	}
	got := withAnnouncer(&e.env, nil)
	if err := e.run(t, "--share", "r1=/a", "--share", "r2=/b"); err != nil {
		t.Fatal(err)
	}
	if want := [][]int{{5000, 6000}, {5000, 6000}, {5000}}; !reflect.DeepEqual(e.fwd.syncs, want) {
		t.Errorf("forwards %v", e.fwd.syncs)
	}
	var said []string
	for _, a := range *got {
		said = append(said, fmt.Sprint(a.relayID, a.ports))
	}
	if want := []string{"r1[5000]", "r2[6000]", "r2[]", "r1[]"}; !reflect.DeepEqual(said, want) {
		t.Errorf("announced %v, want %v", said, want)
	}
}

func TestExposeRefusesConfusingShares(t *testing.T) {
	for _, args := range [][]string{
		{"--share", "r1"}, {"--share", "=/a"}, {"--share", "r1="},
		{"--share", "r1=/a", "--share", "r1=/b"},
		{"--share", "r1=/a", "--relay-id", "r2"},
		{"--share", "r1=/a", "--apphost", "/b"},
	} {
		e := exposeEnv(t, 1, step{out: ""})
		if err := e.run(t, args...); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
}

// ---- connect ----

type connected struct {
	env    Env
	tunnel *fakeTunnel
	out    *lockedBuffer
	answer func(w http.ResponseWriter)
}

func connectEnv(t *testing.T, listing gateway.Listing) *connected {
	t.Helper()
	env, _, _ := newEnv(t)
	writeClientConfig(t, env)
	c := &connected{out: &lockedBuffer{}}
	c.answer = func(w http.ResponseWriter) {
		fmt.Fprintf(w, `{"session_seconds":%d,"mappings":[`, listing.SessionSeconds)
		for i, m := range listing.Mappings {
			if i > 0 {
				io.WriteString(w, ",")
			}
			fmt.Fprintf(w, `{"relay_id":"r","server":%q,"address":%q,"port":%d}`, m.Server, m.Address, m.Port)
		}
		io.WriteString(w, "]}")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { c.answer(w) }))
	t.Cleanup(srv.Close)
	env.Out = c.out
	c.tunnel = withTunnel(&env)
	c.tunnel.dial = func(context.Context, netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", srv.Listener.Addr().String())
	}
	c.env = env
	return c
}

var oneMapping = gateway.Listing{SessionSeconds: 3600, Mappings: []gateway.Mapping{
	{Server: "dev", Address: netip.MustParseAddr("10.88.0.3"), Port: 80},
}}

var localLine = regexp.MustCompile(`(127\.0\.0\.1:\d+) +-> +dev:80`)

func TestConnectOpensALocalPortForEachMapping(t *testing.T) {
	c := connectEnv(t, oneMapping)
	local := ""
	stopAfter(&c.env, 2, func(i int) {
		m := localLine.FindStringSubmatch(c.out.String())
		if m == nil {
			t.Fatalf("output:\n%s", c.out)
		}
		local = m[1]
		conn, err := net.DialTimeout("tcp", local, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	})
	if err := Run(context.Background(), c.env, []string{"connect"}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(c.out.String(), "dev:80\n"); n != 1 {
		t.Errorf("listed %d times:\n%s", n, c.out)
	}
	if !c.tunnel.closed {
		t.Error("tunnel left running")
	}
	if conn, err := net.DialTimeout("tcp", local, time.Second); err == nil {
		conn.Close()
		t.Error("still listening after connect ended")
	}
	if to := c.tunnel.dialled[0]; to != netip.MustParseAddrPort("10.88.0.1:51821") {
		t.Errorf("asked %v", to)
	}
}

func TestConnectSaysWhenAccessHasRunOut(t *testing.T) {
	expired := oneMapping
	expired.SessionSeconds = 0
	c := connectEnv(t, expired)
	stopAfter(&c.env, 2, nil)
	if err := Run(context.Background(), c.env, []string{"connect"}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(c.out.String(), "activate"); n != 1 {
		t.Errorf("said %d times:\n%s", n, c.out)
	}
}

func TestConnectKeepsItsPortsWhenTheRelayStopsAnswering(t *testing.T) {
	c := connectEnv(t, oneMapping)
	stopAfter(&c.env, 3, func(i int) {
		if i == 1 {
			c.answer = func(w http.ResponseWriter) { http.Error(w, "boom", 500) }
		}
		if i == 3 {
			conn, err := net.DialTimeout("tcp", localLine.FindStringSubmatch(c.out.String())[1], time.Second)
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
		}
	})
	if err := Run(context.Background(), c.env, []string{"connect"}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(c.out.String(), "boom"); n != 1 {
		t.Errorf("warned %d times:\n%s", n, c.out)
	}
}

func TestConnectRefusesBadSetup(t *testing.T) {
	env, _, _ := newEnv(t)
	withTunnel(&env)
	if err := Run(context.Background(), env, []string{"connect"}); err == nil {
		t.Error("without a configuration")
	}
	relayHost, _, _ := newEnv(t)
	initRelay(t, relayHost)
	withTunnel(&relayHost)
	if err := Run(context.Background(), relayHost, []string{"connect"}); err == nil {
		t.Error("on the relay host")
	}
	c := connectEnv(t, oneMapping)
	for _, args := range [][]string{{"connect", "--interval", "0s"}, {"connect", "extra"}} {
		if err := Run(context.Background(), c.env, args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}
