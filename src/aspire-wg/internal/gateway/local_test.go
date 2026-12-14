package gateway

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func local(t *testing.T, l *lab) *Local {
	t.Helper()
	lo := NewLocal(l.from(l.biz))
	t.Cleanup(lo.Close)
	return lo
}

func (l *lab) mapping(port int) Mapping {
	return Mapping{RelayID: l.a, Server: "dev", Address: l.dev, Port: port}
}

func dialLocal(t *testing.T, a netip.AddrPort) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", a.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// freePort is a port that was free a moment ago.
func freePort(t *testing.T) int {
	t.Helper()
	ln := listen(t)
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func TestALocalPortLeadsToTheServersPort(t *testing.T) {
	l := newLab(t)
	port := freePort(t)
	l.announce(l.dev, l.a, port)
	got := local(t, l).Sync([]Mapping{l.mapping(port)})
	if len(got) != 1 || got[0].Err != nil {
		t.Fatalf("%+v", got)
	}
	if want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)); got[0].Local != want {
		t.Errorf("listening on %v, want %v", got[0].Local, want)
	}
	wantEcho(t, dialLocal(t, got[0].Local))
}

// A consumer has no privileges, and must not let the relay claim well-known
// ports of its machine.
func TestPrivilegedAndBusyPortsGetAnotherLocalPort(t *testing.T) {
	l := newLab(t)
	busy := listen(t)
	taken := busy.Addr().(*net.TCPAddr).Port
	l.announce(l.dev, l.a, 80, taken)
	got := local(t, l).Sync([]Mapping{l.mapping(80), l.mapping(taken)})
	for _, f := range got {
		if f.Err != nil || f.Local.Addr() != netip.MustParseAddr("127.0.0.1") || int(f.Local.Port()) == f.Port || f.Local.Port() < 1024 {
			t.Fatalf("%+v", f)
		}
		wantEcho(t, dialLocal(t, f.Local))
	}
}

func TestLocalPortsStayPutAndFollowTheListing(t *testing.T) {
	l := newLab(t)
	lo := local(t, l)
	first := lo.Sync([]Mapping{l.mapping(80), l.mapping(81)})
	l.announce(l.dev, l.a, 80, 81)
	open := dialLocal(t, first[0].Local)
	wantEcho(t, open)
	again := lo.Sync([]Mapping{l.mapping(81), l.mapping(80)})
	if again[0].Local != first[1].Local || again[1].Local != first[0].Local {
		t.Errorf("moved: %v then %v", first, again)
	}
	wantEcho(t, open)
	lo.Sync([]Mapping{l.mapping(81)})
	wantCut(t, open)
	if c, err := net.DialTimeout("tcp", first[0].Local.String(), time.Second); err == nil {
		c.Close()
		t.Error("still listening")
	}
}

func TestClosingEndsEverything(t *testing.T) {
	l := newLab(t)
	lo := local(t, l)
	got := lo.Sync([]Mapping{l.mapping(80)})
	l.announce(l.dev, l.a, 80)
	open := dialLocal(t, got[0].Local)
	wantEcho(t, open)
	lo.Close()
	wantCut(t, open)
	if after := lo.Sync([]Mapping{l.mapping(80)}); len(after) != 1 || after[0].Err == nil {
		t.Errorf("listened after Close: %+v", after)
	}
}

func TestARefusedConnectionIsClosed(t *testing.T) {
	l := newLab(t)
	got := local(t, l).Sync([]Mapping{l.mapping(9)}) // never announced
	wantCut(t, dialLocal(t, got[0].Local))
}

func TestTheNumberOfLocalPortsIsBounded(t *testing.T) {
	l := newLab(t)
	var all []Mapping
	for p := range maxLocal + 3 {
		all = append(all, l.mapping(p+1))
	}
	listening := 0
	for _, f := range local(t, l).Sync(all) {
		if f.Err == nil {
			listening++
		}
	}
	if listening != maxLocal {
		t.Errorf("%d listeners", listening)
	}
}
