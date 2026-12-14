package tunnel

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/wgkey"
)

var (
	subnet = netip.MustParsePrefix("10.99.0.0/24")
	hubIP  = netip.MustParseAddr("10.99.0.1")
	aIP    = netip.MustParseAddr("10.99.0.2")
	bIP    = netip.MustParseAddr("10.99.0.3")
)

type keys struct{ private, public string }

func newKeys(t *testing.T) keys {
	t.Helper()
	private, public, err := wgkey.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keys{private, public}
}

func start(t *testing.T, c Config) *Tunnel {
	t.Helper()
	tn, err := Start(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tn.Close() })
	return tn
}

// hub is a relay that knows the given clients.
func hub(t *testing.T, peers ...Peer) (*Tunnel, keys) {
	k := newKeys(t)
	return start(t, Config{PrivateKey: k.private, Address: hubIP, Peers: peers}), k
}

func client(t *testing.T, k keys, addr netip.Addr, relay *Tunnel, relayKey string) *Tunnel {
	return start(t, Config{PrivateKey: k.private, Address: addr, Peers: []Peer{{
		PublicKey: relayKey, Allowed: subnet, Endpoint: "127.0.0.1:" + strconv.Itoa(relay.ListenPort()),
		Keepalive: time.Second,
	}}})
}

func peer(k keys, addr netip.Addr) Peer {
	return Peer{PublicKey: k.public, Allowed: netip.PrefixFrom(addr, 32)}
}

// web serves name, and the caller's address, on port 80 of the tunnel.
func web(t *testing.T, tn *Tunnel, name string) {
	t.Helper()
	l, err := tn.Listen(80)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		io.WriteString(w, name+" "+host)
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
}

func get(tn *Tunnel, to netip.Addr, within time.Duration) (string, error) {
	c := &http.Client{Timeout: within, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return tn.DialContext(ctx, netip.MustParseAddrPort(addr))
		}}}
	res, err := c.Get("http://" + to.String() + ":80/")
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return string(b), err
}

const (
	long  = 10 * time.Second
	short = 1500 * time.Millisecond // for what must not happen
)

func TestAClientAndTheRelayTalkBothWays(t *testing.T) {
	a := newKeys(t)
	r, rk := hub(t, peer(a, aIP))
	ta := client(t, a, aIP, r, rk.public)
	web(t, r, "relay")
	web(t, ta, "a")
	if got, err := get(ta, hubIP, long); err != nil || got != "relay "+aIP.String() {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := get(r, aIP, long); err != nil || got != "a "+hubIP.String() {
		t.Fatalf("%q %v", got, err)
	}
}

func TestAnUnknownKeyGetsNothing(t *testing.T) {
	a, stranger := newKeys(t), newKeys(t)
	r, rk := hub(t, peer(a, aIP))
	web(t, r, "relay")
	ts := client(t, stranger, bIP, r, rk.public)
	if got, err := get(ts, hubIP, short); err == nil {
		t.Fatalf("answered a stranger: %q", got)
	}
}

func TestAClientCannotUseAnotherAddress(t *testing.T) {
	a := newKeys(t)
	r, rk := hub(t, peer(a, aIP))
	web(t, r, "relay")
	spoof := client(t, a, bIP, r, rk.public)
	if got, err := get(spoof, hubIP, short); err == nil {
		t.Fatalf("accepted a spoofed source: %q", got)
	}
}

// The relay has no routing: peers cannot reach each other through it.
func TestTheRelayDoesNotForwardBetweenPeers(t *testing.T) {
	a, b := newKeys(t), newKeys(t)
	r, rk := hub(t, peer(a, aIP), peer(b, bIP))
	ta, tb := client(t, a, aIP, r, rk.public), client(t, b, bIP, r, rk.public)
	web(t, r, "relay")
	web(t, tb, "b")
	// Both are connected.
	if _, err := get(r, bIP, long); err != nil {
		t.Fatal(err)
	}
	if _, err := get(ta, hubIP, long); err != nil {
		t.Fatal(err)
	}
	if got, err := get(ta, bIP, short); err == nil {
		t.Fatalf("a reached b: %q", got)
	}
}

func TestSetPeersAddsAndRemoves(t *testing.T) {
	a := newKeys(t)
	r, rk := hub(t)
	web(t, r, "relay")
	if err := r.SetPeers([]Peer{peer(a, aIP)}); err != nil {
		t.Fatal(err)
	}
	ta := client(t, a, aIP, r, rk.public)
	if _, err := get(ta, hubIP, long); err != nil {
		t.Fatalf("added peer: %v", err)
	}
	if err := r.SetPeers(nil); err != nil {
		t.Fatal(err)
	}
	if got, err := get(ta, hubIP, short); err == nil {
		t.Fatalf("removed peer still served: %q", got)
	}
}

func TestDumpIsLikeWgShowDumpAndHidesThePrivateKey(t *testing.T) {
	a := newKeys(t)
	r, rk := hub(t, peer(a, aIP))
	ta := client(t, a, aIP, r, rk.public)
	web(t, r, "relay")
	if _, err := get(ta, hubIP, long); err != nil {
		t.Fatal(err)
	}
	dump, err := r.Dump()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, rk.private) {
		t.Fatal("private key in the dump")
	}
	lines := strings.Split(strings.TrimSpace(dump), "\n")
	if len(lines) != 2 {
		t.Fatalf("dump:\n%s", dump)
	}
	f := strings.Split(lines[1], "\t")
	if len(f) != 8 || f[0] != a.public || !strings.HasPrefix(f[2], "127.0.0.1:") || f[3] != aIP.String()+"/32" || f[4] == "0" || f[5] == "0" {
		t.Fatalf("peer line %q", f)
	}
}

func TestBadConfigurationIsRefused(t *testing.T) {
	k := newKeys(t)
	for name, c := range map[string]Config{
		"no key":       {Address: hubIP},
		"no address":   {PrivateKey: k.private},
		"bad peer":     {PrivateKey: k.private, Address: hubIP, Peers: []Peer{{PublicKey: "x", Allowed: subnet}}},
		"no allowed":   {PrivateKey: k.private, Address: hubIP, Peers: []Peer{{PublicKey: k.public}}},
		"bad endpoint": {PrivateKey: k.private, Address: hubIP, Peers: []Peer{{PublicKey: k.public, Allowed: subnet, Endpoint: "nowhere\nlisten_port=1"}}},
	} {
		if tn, err := Start(c); err == nil {
			tn.Close()
			t.Errorf("%s: accepted", name)
		}
	}
}

// An AppHost that restarts gets its old port back at once, even though its
// earlier connections are still winding down.
func TestAPortCanBeClosedAndOpenedAgain(t *testing.T) {
	a := newKeys(t)
	r, rk := hub(t, peer(a, aIP))
	ta := client(t, a, aIP, r, rk.public)
	for round := range 3 {
		l, err := ta.Listen(80)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		accepted := make(chan net.Conn, 1)
		go func() {
			c, err := l.Accept()
			if err == nil {
				accepted <- c
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), long)
		c, err := r.DialContext(ctx, netip.AddrPortFrom(aIP, 80))
		cancel()
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		var server net.Conn
		select {
		case server = <-accepted:
		case <-time.After(long):
			t.Fatalf("round %d: not accepted", round)
		}
		// The server closes first, which leaves its end lingering.
		server.Close()
		c.Close()
		if _, err := ta.Listen(80); err == nil {
			t.Fatalf("round %d: listened twice", round)
		}
		l.Close()
		if _, err := l.Accept(); err == nil {
			t.Fatalf("round %d: accepted after closing", round)
		}
	}
	// A closed port gives nothing away.
	ctx, cancel := context.WithTimeout(context.Background(), short)
	defer cancel()
	if c, err := r.DialContext(ctx, netip.AddrPortFrom(aIP, 80)); err == nil {
		c.SetReadDeadline(time.Now().Add(short))
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a closed port kept the connection: %v", err)
		}
	}
}
