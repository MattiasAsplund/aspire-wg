// Package forward exposes loopback TCP ports on one specific address (the
// VPN address). Aspire binds its endpoints to 127.0.0.1/::1 only, so peers on
// the VPN reach them through these forwards.
//
// The target is always 127.0.0.1:<port>: a Forwarder cannot be pointed at any
// other host, and it refuses to listen on a wildcard address.
package forward

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

type Forwarder struct {
	bind   netip.Addr
	listen func(port int) (net.Listener, error)

	mu        sync.Mutex
	closed    bool
	listeners map[int]net.Listener
	conns     map[net.Conn]struct{}
}

// New forwards from ports of the host's address bind.
func New(bind netip.Addr) (*Forwarder, error) {
	return NewOn(bind, func(port int) (net.Listener, error) {
		return net.Listen("tcp", net.JoinHostPort(bind.String(), strconv.Itoa(port)))
	})
}

// NewOn is New with another way to listen, such as on a userspace tunnel whose
// address is bind.
func NewOn(bind netip.Addr, listen func(port int) (net.Listener, error)) (*Forwarder, error) {
	if !bind.IsValid() || bind.IsUnspecified() {
		return nil, errors.New("forward: bind address must be a specific address, not a wildcard")
	}
	return &Forwarder{bind: bind, listen: listen, listeners: map[int]net.Listener{}, conns: map[net.Conn]struct{}{}}, nil
}

// Sync makes the set of forwarded ports equal to ports. Ports that could not
// be opened are returned with the reason; the others are still served.
func (f *Forwarder) Sync(ports []int) map[int]error {
	f.mu.Lock()
	defer f.mu.Unlock()
	failed := map[int]error{}
	if f.closed {
		return map[int]error{0: errors.New("forward: closed")}
	}
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	for p, l := range f.listeners {
		if !want[p] {
			l.Close()
			delete(f.listeners, p)
		}
	}
	for p := range want {
		if _, ok := f.listeners[p]; ok {
			continue
		}
		if p < 1 || p > 65535 {
			failed[p] = fmt.Errorf("forward: invalid port %d", p)
			continue
		}
		l, err := f.listen(p)
		if err != nil {
			failed[p] = err
			continue
		}
		f.listeners[p] = l
		go f.accept(l, p)
	}
	return failed
}

func (f *Forwarder) Ports() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	ports := make([]int, 0, len(f.listeners))
	for p := range f.listeners {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	return ports
}

// Close stops all listeners and drops live connections.
func (f *Forwarder) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	for p, l := range f.listeners {
		l.Close()
		delete(f.listeners, p)
	}
	for c := range f.conns {
		c.Close()
	}
	return nil
}

func (f *Forwarder) track(c net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false
	}
	f.conns[c] = struct{}{}
	return true
}

func (f *Forwarder) untrack(c net.Conn) {
	f.mu.Lock()
	delete(f.conns, c)
	f.mu.Unlock()
	c.Close()
}

func (f *Forwarder) accept(l net.Listener, port int) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go f.handle(c, port)
	}
}

func (f *Forwarder) handle(client net.Conn, port int) {
	target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		client.Close()
		return
	}
	if !f.track(client) || !f.track(target) {
		client.Close()
		target.Close()
		return
	}
	defer f.untrack(client)
	defer f.untrack(target)
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(target, client)
	go pipe(client, target)
	<-done
	<-done
}
