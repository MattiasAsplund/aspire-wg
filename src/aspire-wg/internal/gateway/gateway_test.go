package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

var (
	subnet  = netip.MustParsePrefix("10.88.0.0/24")
	relayIP = netip.MustParseAddr("10.88.0.1")
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type ctr struct{ n byte }

func (c *ctr) Read(p []byte) (int, error) {
	for i := range p {
		c.n++
		p[i] = c.n
	}
	return len(p), nil
}

// addressed gives a loopback connection the addresses the tunnel would.
type addressed struct {
	net.Conn
	local, remote net.Addr
}

func (a addressed) LocalAddr() net.Addr  { return a.local }
func (a addressed) RemoteAddr() net.Addr { return a.remote }
func (a addressed) CloseWrite() error    { return a.Conn.(*net.TCPConn).CloseWrite() }

// fakeVPN accepts on loopback; the source of each connection is queued by dial.
type fakeVPN struct {
	net.Listener
	mu      sync.Mutex
	sources map[string]netip.Addr // by the dialler's loopback address
	local   netip.Addr
}

func (f *fakeVPN) Accept() (net.Conn, error) {
	c, err := f.Listener.Accept()
	if err != nil {
		return nil, err
	}
	for range 1000 {
		f.mu.Lock()
		src, ok := f.sources[c.RemoteAddr().String()]
		f.mu.Unlock()
		if ok {
			return addressed{c, net.TCPAddrFromAddrPort(netip.AddrPortFrom(f.local, 51821)),
				net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, 40000))}, nil
		}
		time.Sleep(time.Millisecond)
	}
	c.Close()
	return nil, errors.New("unknown dialler")
}

type lab struct {
	t       *testing.T
	store   *relay.Store
	clock   *clock
	gw      *Gateway
	vpn     *fakeVPN
	state   string
	echo    net.Listener
	mu      sync.Mutex
	dials   []netip.AddrPort
	dialErr error
	// relay IDs and member addresses
	a, b                      string
	dev, biz, other, otherDev netip.Addr
}

func newLab(t *testing.T, limits ...int) *lab {
	t.Helper()
	l := &lab{t: t, clock: &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}, state: filepath.Join(t.TempDir(), "state.json")}
	var err error
	if l.store, err = relay.New(l.state, subnet, l.clock.now, &ctr{}); err != nil {
		t.Fatal(err)
	}
	l.a, _ = l.store.DefaultRelay()
	second, _ := l.store.CreateRelay("second")
	l.b = second.ID
	n := byte(0)
	join := func(relayID, name string, role wgconf.Role) netip.Addr {
		n++
		tok, _ := l.store.Invite(relayID, role, time.Hour)
		m, err := l.store.Redeem(tok, name, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		return m.Address
	}
	l.dev, l.biz = join(l.a, "dev", wgconf.RoleServer), join(l.a, "biz", wgconf.RoleConsumer)
	l.otherDev, l.other = join(l.b, "dev2", wgconf.RoleServer), join(l.b, "biz2", wgconf.RoleConsumer)
	l.announce(l.dev, l.a, 5000, 5001)
	l.announce(l.otherDev, l.b, 6000)
	for _, c := range []netip.Addr{l.biz, l.other} {
		if err := l.store.StartSession(c); err != nil {
			t.Fatal(err)
		}
	}

	// Every server is an echo service here.
	l.echo = listen(t)
	go func() {
		for {
			c, err := l.echo.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	cfg := Config{Store: l.store, Subnet: subnet, Now: l.clock.now,
		Dial: func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.dials = append(l.dials, to)
			if l.dialErr != nil {
				return nil, l.dialErr
			}
			return net.Dial("tcp", l.echo.Addr().String())
		}}
	if len(limits) == 2 {
		cfg.MaxPerClient, cfg.MaxTotal = limits[0], limits[1]
	}
	l.gw = New(cfg)
	l.vpn = &fakeVPN{Listener: listen(t), sources: map[string]netip.Addr{}, local: relayIP}
	srv := &http.Server{Handler: l.gw}
	go srv.Serve(l.vpn)
	t.Cleanup(func() { srv.Close(); l.gw.Close() })
	return l
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func (l *lab) announce(server netip.Addr, relayID string, ports ...int) {
	l.t.Helper()
	if _, err := l.store.SetPorts(server, relayID, ports); err != nil {
		l.t.Fatal(err)
	}
}

// from is a dialler whose connections the gateway sees as coming from src.
func (l *lab) from(src netip.Addr) func(context.Context) (net.Conn, error) {
	return func(context.Context) (net.Conn, error) {
		c, err := net.Dial("tcp", l.vpn.Addr().String())
		if err != nil {
			return nil, err
		}
		l.vpn.mu.Lock()
		l.vpn.sources[c.LocalAddr().String()] = src
		l.vpn.mu.Unlock()
		l.t.Cleanup(func() { c.Close() })
		return c, nil
	}
}

func (l *lab) connect(src, server netip.Addr, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return Connect(ctx, l.from(src), netip.AddrPortFrom(server, port))
}

func (l *lab) open(src, server netip.Addr, port uint16) net.Conn {
	l.t.Helper()
	c, err := l.connect(src, server, port)
	if err != nil {
		l.t.Fatalf("connect %v:%d: %v", server, port, err)
	}
	return c
}

func echoes(c net.Conn, msg string) error {
	c.SetDeadline(time.Now().Add(2 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := io.WriteString(c, msg+"\n"); err != nil {
		return err
	}
	got, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err
	}
	if got != msg+"\n" {
		return errors.New("got " + got)
	}
	return nil
}

func wantEcho(t *testing.T, c net.Conn) {
	t.Helper()
	if err := echoes(c, "hello"); err != nil {
		t.Fatalf("connection is not usable: %v", err)
	}
}

// wantCut fails unless the gateway closed the connection.
func wantCut(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.Read(make([]byte, 1))
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("still open: %v", err)
	}
}

func TestAGrantedPortIsMappedBothWays(t *testing.T) {
	l := newLab(t)
	c := l.open(l.biz, l.dev, 5000)
	wantEcho(t, c)
	if want := []netip.AddrPort{netip.AddrPortFrom(l.dev, 5000)}; !reflect.DeepEqual(l.dials, want) {
		t.Errorf("dialled %v", l.dials)
	}
}

func TestClosingOneDirectionLetsTheOtherFinish(t *testing.T) {
	l := newLab(t)
	c := l.open(l.biz, l.dev, 5000)
	io.WriteString(c, "last words")
	c.(interface{ CloseWrite() error }).CloseWrite()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if b, err := io.ReadAll(c); err != nil || string(b) != "last words" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestEverythingElseIsRefusedWithoutADial(t *testing.T) {
	l := newLab(t)
	for name, c := range map[string]struct {
		src, dst netip.Addr
		port     uint16
	}{
		"a port nobody announced":   {l.biz, l.dev, 5002},
		"another relay's server":    {l.biz, l.otherDev, 6000},
		"another relay's consumer":  {l.other, l.dev, 5000},
		"a consumer as target":      {l.biz, l.other, 5000},
		"the relay itself":          {l.biz, relayIP, 51821},
		"the relay's loopback":      {l.biz, netip.MustParseAddr("127.0.0.1"), 5000},
		"an outside address":        {l.biz, netip.MustParseAddr("192.0.2.7"), 5000},
		"a server as client":        {l.otherDev, l.dev, 5000},
		"an address that is nobody": {netip.MustParseAddr("10.88.0.99"), l.dev, 5000},
	} {
		if conn, err := l.connect(c.src, c.dst, c.port); err == nil {
			conn.Close()
			t.Errorf("%s: allowed", name)
		} else if !strings.Contains(err.Error(), "403") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(l.dials) != 0 {
		t.Errorf("dialled %v", l.dials)
	}
}

// Only literal addresses: names would make the relay resolve what a client says.
func TestNamesAreRefused(t *testing.T) {
	l := newLab(t)
	for _, target := range []string{"localhost:5000", "dev:5000", "10.88.0.2", "[::ffff:10.88.0.2]:5000", "10.88.0.2:http"} {
		c, _ := l.from(l.biz)(context.Background())
		io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		status, _ := bufio.NewReader(c).ReadString('\n')
		if strings.Contains(status, " 200 ") {
			t.Errorf("%s: allowed", target)
		}
	}
	if len(l.dials) != 0 {
		t.Errorf("dialled %v", l.dials)
	}
}

func TestRequestsThatDidNotArriveOnTheVPNAddressAreRefused(t *testing.T) {
	l := newLab(t)
	l.vpn.local = netip.MustParseAddr("203.0.113.1")
	if c, err := l.connect(l.biz, l.dev, 5000); err == nil {
		c.Close()
		t.Fatal("allowed")
	}
	if len(l.dials) != 0 {
		t.Errorf("dialled %v", l.dials)
	}
}

func TestWithoutASessionNothingOpensAndRefusalStartsNone(t *testing.T) {
	l := newLab(t)
	l.clock.add(relay.SessionTimeout)
	if c, err := l.connect(l.biz, l.dev, 5000); err == nil {
		c.Close()
		t.Fatal("allowed after the hour")
	}
	if left, _ := l.store.Sessions(); left[l.biz] != 0 {
		t.Errorf("a refused connection started a session: %v", left[l.biz])
	}
}

func TestUseKeepsTheSessionAlive(t *testing.T) {
	l := newLab(t)
	sessionLeft := func() time.Duration { s, _ := l.store.Sessions(); return s[l.biz] }
	l.clock.add(50 * time.Minute)
	c := l.open(l.biz, l.dev, 5000)
	if got := sessionLeft(); got != relay.SessionTimeout {
		t.Errorf("opening did not renew: %v", got)
	}
	l.clock.add(50 * time.Minute)
	wantEcho(t, c)
	deadline := time.Now().Add(2 * time.Second)
	for sessionLeft() != relay.SessionTimeout {
		if time.Now().After(deadline) {
			t.Fatalf("traffic did not renew: %v", sessionLeft())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSweepCutsOpenConnectionsThatAreNoLongerAllowed(t *testing.T) {
	for name, withdraw := range map[string]func(l *lab){
		"port no longer announced": func(l *lab) { l.announce(l.dev, l.a, 5001) },
		"consumer revoked":         func(l *lab) { l.store.Revoke(l.a, "biz") },
		"server revoked":           func(l *lab) { l.store.Revoke(l.a, "dev") },
		"relay deleted":            func(l *lab) { l.store.DeleteRelay(l.a) },
		"session ended":            func(l *lab) { l.store.EndSession(l.biz) },
		"state unreadable":         func(l *lab) { os.WriteFile(l.state, []byte("{"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			c := l.open(l.biz, l.dev, 5000)
			other := l.open(l.other, l.otherDev, 6000)
			wantEcho(t, c)
			l.gw.Sweep()
			wantEcho(t, c)
			withdraw(l)
			l.gw.Sweep()
			wantCut(t, c)
			if name != "state unreadable" {
				wantEcho(t, other)
			}
		})
	}
}

func TestIdleSessionsEndOpenConnections(t *testing.T) {
	l := newLab(t)
	c := l.open(l.biz, l.dev, 5000)
	l.clock.add(relay.SessionTimeout)
	l.gw.Sweep()
	wantCut(t, c)
}

func TestConnectionsAreLimited(t *testing.T) {
	l := newLab(t, 2, 3)
	first := l.open(l.biz, l.dev, 5000)
	l.open(l.biz, l.dev, 5000)
	if _, err := l.connect(l.biz, l.dev, 5000); err == nil || !strings.Contains(err.Error(), "429") {
		t.Errorf("over the per-client limit: %v", err)
	}
	l.open(l.other, l.otherDev, 6000)
	if _, err := l.connect(l.other, l.otherDev, 6000); err == nil || !strings.Contains(err.Error(), "429") {
		t.Errorf("over the total limit: %v", err)
	}
	// Closing one makes room again.
	first.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		c, err := l.connect(l.biz, l.dev, 5000)
		if err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no room after closing: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAServerThatCannotBeReachedIsABadGateway(t *testing.T) {
	l := newLab(t, 1, 1)
	l.dialErr = errors.New("refused")
	for range 3 { // a failure takes no slot
		if _, err := l.connect(l.biz, l.dev, 5000); err == nil || !strings.Contains(err.Error(), "502") {
			t.Fatalf("%v", err)
		}
	}
}

func (l *lab) client(src netip.Addr) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return l.from(src)(ctx) }}}
}

func TestMappingsListWhatThisConsumerMayOpen(t *testing.T) {
	l := newLab(t)
	l.clock.add(20 * time.Minute)
	got, err := Fetch(context.Background(), l.client(l.biz), "http://relay")
	if err != nil {
		t.Fatal(err)
	}
	want := Listing{SessionSeconds: 2400, Mappings: []Mapping{
		{RelayID: l.a, Server: "dev", Address: l.dev, Port: 5000},
		{RelayID: l.a, Server: "dev", Address: l.dev, Port: 5001},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	// Looking is not using.
	if left, _ := l.store.Sessions(); left[l.biz] != 40*time.Minute {
		t.Errorf("listing changed the session: %v", left[l.biz])
	}
}

func TestOnlyConsumersGetAListing(t *testing.T) {
	l := newLab(t)
	for name, src := range map[string]netip.Addr{"a server": l.dev, "a stranger": netip.MustParseAddr("10.88.0.99")} {
		if got, err := Fetch(context.Background(), l.client(src), "http://relay"); err == nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestOtherRequestsAreNotFound(t *testing.T) {
	l := newLab(t)
	for _, path := range []string{"/", "/v1/state", "http://example.com/"} {
		req, _ := http.NewRequest("GET", "http://relay/", nil)
		req.URL.Path = path
		res, err := l.client(l.biz).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 404 {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
}
