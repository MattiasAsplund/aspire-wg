package forward

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

// halfListener hands out connections that are not *net.TCPConn, as a userspace
// TCP stack does.
type wrapped struct{ net.Listener }
type wrappedConn struct{ net.Conn }

func (c wrappedConn) CloseWrite() error { return c.Conn.(*net.TCPConn).CloseWrite() }
func (l wrapped) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return wrappedConn{c}, nil
}

func TestForwardsCanListenSomewhereElseThanOnTheHost(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	port := target.Addr().(*net.TCPAddr).Port
	go func() {
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c) // answers only once the client is done writing
		c.Write(append([]byte("got "), b...))
	}()

	var asked []int
	var inside net.Listener
	f, err := NewOn(netip.MustParseAddr("10.88.0.2"), func(p int) (net.Listener, error) {
		asked = append(asked, p)
		if p == 1 {
			return nil, errors.New("no")
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		inside = wrapped{l}
		return inside, err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if failed := f.Sync([]int{port}); len(failed) != 0 {
		t.Fatal(failed)
	}
	if len(asked) != 1 || asked[0] != port {
		t.Fatalf("asked for %v", asked)
	}
	c, err := net.Dial("tcp", inside.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c, "all of it")
	c.(*net.TCPConn).CloseWrite()
	if b, err := io.ReadAll(c); err != nil || string(b) != "got all of it" {
		t.Fatalf("%q %v", b, err)
	}
	if failed := f.Sync([]int{port, 1}); failed[1] == nil {
		t.Errorf("failures: %s", strconv.Itoa(len(failed)))
	}
}

func TestNewOnRefusesAWildcard(t *testing.T) {
	if _, err := NewOn(netip.IPv4Unspecified(), nil); err == nil {
		t.Fatal("accepted")
	}
}
