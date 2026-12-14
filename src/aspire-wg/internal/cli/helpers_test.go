package cli

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aspirewg/internal/relay"
	"aspirewg/internal/tunnel"
	"aspirewg/internal/wgconf"
	"aspirewg/internal/wgkey"
)

type call struct {
	name string
	args []string
}

// fakeRunner stands in for external programs. Only the Aspire CLI is ever run.
type fakeRunner struct{ calls []call }

func (f *fakeRunner) Run(_, name string, args ...string) (string, error) {
	f.calls = append(f.calls, call{name, args})
	return "", errors.New("unexpected program: " + name)
}

type ctr struct{ n byte }

func (c *ctr) Read(p []byte) (int, error) {
	for i := range p {
		c.n++
		p[i] = c.n
	}
	return len(p), nil
}

var seeds atomic.Uint32

var testNow = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// newEnv is a machine with its own directory and its own randomness, so that
// two machines never make the same key.
func newEnv(t *testing.T) (Env, *fakeRunner, *bytes.Buffer) {
	t.Helper()
	r, out := &fakeRunner{}, &bytes.Buffer{}
	return Env{
		Dir: t.TempDir(), Runner: r, Out: out,
		Now:  func() time.Time { return testNow },
		Rand: &ctr{byte(seeds.Add(1) * 37)},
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

// run executes one command and returns what it printed.
func run(t *testing.T, env Env, args ...string) (string, error) {
	t.Helper()
	out := env.Out.(interface {
		String() string
		Reset()
	})
	out.Reset()
	err := Run(context.Background(), env, args)
	return out.String(), err
}

func mustRun(t *testing.T, env Env, args ...string) string {
	t.Helper()
	out, err := run(t, env, args...)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return out
}

var idRE = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}`)

var joinLine = regexp.MustCompile(`aspire-wg join (\S+) --relay (\S+) --relay-key (\S+)`)

func initRelay(t *testing.T, env Env, extra ...string) {
	t.Helper()
	// The fixtures' addresses are in this subnet; a --subnet in extra wins.
	args := append([]string{"init", "intermediate", "--endpoint", "relay.example.com:51820", "--subnet", "10.88.0.0/24"}, extra...)
	if err := Run(context.Background(), env, args); err != nil {
		t.Fatal(err)
	}
}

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

func storeOf(t *testing.T, env Env) *relay.Store {
	t.Helper()
	n, err := loadNetwork(env)
	if err != nil {
		t.Fatal(err)
	}
	s, err := openStore(env, n)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func testKey(b byte) string {
	_, public, _ := wgkey.Generate(bytes.NewReader(bytes.Repeat([]byte{b}, 32)))
	return public
}

// twoTenants initialises a relay host with two relays, each with a server that
// announced a port and a consumer: 10.88.0.2 -> .3:5000 and .4 -> .5:6000.
func twoTenants(t *testing.T) (Env, *fakeRunner, *relay.Store) {
	t.Helper()
	env, r, _ := newEnv(t)
	initRelay(t, env)
	s := storeOf(t, env)
	key := byte(100)
	join := func(relayID string, role wgconf.Role, name string) relay.Member {
		tok, err := s.Invite(relayID, role, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		key++
		m, err := s.Redeem(tok, name, testKey(key))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	for i, port := range []int{5000, 6000} {
		space, err := s.CreateRelay([]string{"a", "b"}[i])
		if err != nil {
			t.Fatal(err)
		}
		join(space.ID, wgconf.RoleConsumer, "biz")
		server := join(space.ID, wgconf.RoleServer, "dev")
		if _, err := s.SetPorts(server.Address, space.ID, []int{port}); err != nil {
			t.Fatal(err)
		}
	}
	return env, r, s
}

// fakeTunnel stands in for the userspace WireGuard device. What "listens" in it
// listens on loopback.
type fakeTunnel struct {
	mu        sync.Mutex
	config    tunnel.Config
	peers     []tunnel.Peer
	closed    bool
	listeners map[int]net.Listener
	listen    func(port int) (net.Listener, error)
	dialled   []netip.AddrPort
	dial      func(ctx context.Context, to netip.AddrPort) (net.Conn, error)
}

func (f *fakeTunnel) Listen(port int) (net.Listener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, err := f.listen(port)
	if err == nil {
		f.listeners[port] = l
	}
	return l, err
}

func (f *fakeTunnel) DialContext(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	f.mu.Lock()
	f.dialled = append(f.dialled, to)
	dial := f.dial
	f.mu.Unlock()
	if dial == nil {
		return nil, errors.New("no route")
	}
	return dial(ctx, to)
}

func (f *fakeTunnel) SetPeers(p []tunnel.Peer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peers = slices.Clone(p)
	return nil
}

func (f *fakeTunnel) Dump() (string, error) {
	return "(hidden)\tPUB\t51820\toff\nPEER=\t(none)\t1.2.3.4:5\t10.88.0.2/32\t0\t0\t0\toff\n", nil
}

func (f *fakeTunnel) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	for _, l := range f.listeners {
		l.Close()
	}
	return nil
}

// allowed returns the peers' allowed addresses, sorted.
func (f *fakeTunnel) allowed() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, p := range f.peers {
		out = append(out, p.Allowed.String())
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// withTunnel makes env start fake tunnels, which are also returned.
func withTunnel(env *Env) *fakeTunnel {
	f := &fakeTunnel{listeners: map[int]net.Listener{}, listen: func(int) (net.Listener, error) {
		return net.Listen("tcp", "127.0.0.1:0")
	}}
	env.StartTunnel = func(c tunnel.Config) (Tunnel, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.config, f.peers, f.closed = c, c.Peers, false
		return f, nil
	}
	return f
}
