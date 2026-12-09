package forward

import (
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"
)

var bind = netip.MustParseAddr("127.0.0.2")

// echoServer plays the part of Aspire's loopback listener.
func echoServer(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func dial(port int) (net.Conn, error) {
	return net.DialTimeout("tcp", net.JoinHostPort(bind.String(), strconv.Itoa(port)), time.Second)
}

func roundTrip(t *testing.T, port int) {
	t.Helper()
	c, err := dial(port)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo: %q %v", buf, err)
	}
}

func TestNewRejectsUnusableBindAddresses(t *testing.T) {
	for _, a := range []netip.Addr{{}, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("::")} {
		if _, err := New(a); err == nil {
			t.Errorf("%v accepted: a wildcard bind would expose the ports on every interface", a)
		}
	}
}

func TestForwardsBothDirections(t *testing.T) {
	port := echoServer(t)
	f, err := New(bind)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if failed := f.Sync([]int{port}); len(failed) != 0 {
		t.Fatalf("failed: %v", failed)
	}
	roundTrip(t, port)
	roundTrip(t, port) // several connections
}

func TestSyncIsIdempotentAndListsPorts(t *testing.T) {
	p1, p2 := echoServer(t), echoServer(t)
	f, _ := New(bind)
	defer f.Close()
	f.Sync([]int{p2, p1})
	if failed := f.Sync([]int{p1, p2}); len(failed) != 0 {
		t.Fatalf("second sync: %v", failed)
	}
	want := []int{p1, p2}
	if p1 > p2 {
		want = []int{p2, p1}
	}
	if got := f.Ports(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ports %v want %v", got, want)
	}
}

func TestSyncClosesRemovedPorts(t *testing.T) {
	p1, p2 := echoServer(t), echoServer(t)
	f, _ := New(bind)
	defer f.Close()
	f.Sync([]int{p1, p2})
	f.Sync([]int{p2})
	if c, err := dial(p1); err == nil {
		c.Close()
		t.Fatal("removed port still accepts connections")
	}
	roundTrip(t, p2)
}

func TestSyncReportsPortsItCannotBindAndServesTheRest(t *testing.T) {
	good := echoServer(t)
	busy, err := net.Listen("tcp", net.JoinHostPort(bind.String(), "0"))
	if err != nil {
		t.Skip("cannot bind", bind, err)
	}
	defer busy.Close()
	busyPort := busy.Addr().(*net.TCPAddr).Port

	f, _ := New(bind)
	defer f.Close()
	failed := f.Sync([]int{busyPort, good})
	if _, ok := failed[busyPort]; !ok || len(failed) != 1 {
		t.Fatalf("failed = %v", failed)
	}
	roundTrip(t, good)
}

func TestUnreachableTargetClosesTheClient(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close() // nothing listens on the target any more
	f, _ := New(bind)
	defer f.Close()
	f.Sync([]int{port})
	c, err := dial(port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected the connection to be closed")
	}
}

func TestCloseStopsListenersAndLiveConnections(t *testing.T) {
	port := echoServer(t)
	f, _ := New(bind)
	f.Sync([]int{port})
	c, err := dial(port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("live connection survived Close")
	}
	if c2, err := dial(port); err == nil {
		c2.Close()
		t.Fatal("listener survived Close")
	}
}

func TestInvalidPortsAreReported(t *testing.T) {
	f, _ := New(bind)
	defer f.Close()
	failed := f.Sync([]int{0, 70000})
	if len(failed) != 2 {
		t.Fatalf("failed = %v", failed)
	}
}
