package gateway

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// maxLocal bounds how many ports of the consumer's machine a relay's listing
// can make it listen on.
const maxLocal = 256

var loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// Forwarded is where a mapping can be reached on the consumer's machine.
type Forwarded struct {
	Mapping
	Local netip.AddrPort
	Err   error
}

type localPort struct {
	listener net.Listener
	conns    map[net.Conn]struct{}
}

// Local is the consumer's end: a loopback port for each mapping, whose
// connections are carried to the relay.
type Local struct {
	dial func(context.Context) (net.Conn, error)

	mu     sync.Mutex
	closed bool
	ports  map[netip.AddrPort]*localPort // by the server's address and port
}

// NewLocal carries connections to the relay reached by dial.
func NewLocal(dial func(context.Context) (net.Conn, error)) *Local {
	return &Local{dial: dial, ports: map[netip.AddrPort]*localPort{}}
}

func (m Mapping) target() netip.AddrPort { return netip.AddrPortFrom(m.Address, uint16(m.Port)) }

// listenLoopback prefers the server's own port number, so that addresses look
// as they do on the server. It never takes a privileged one.
func listenLoopback(port int) (net.Listener, error) {
	if port >= 1024 {
		if l, err := net.Listen("tcp4", netip.AddrPortFrom(loopback, uint16(port)).String()); err == nil {
			return l, nil
		}
	}
	return net.Listen("tcp4", netip.AddrPortFrom(loopback, 0).String())
}

// Sync makes the listeners match the mappings and returns where each one is.
func (l *Local) Sync(mappings []Mapping) []Forwarded {
	l.mu.Lock()
	defer l.mu.Unlock()
	want := map[netip.AddrPort]bool{}
	for _, m := range mappings {
		want[m.target()] = true
	}
	for target, p := range l.ports {
		if !want[target] {
			l.drop(target, p)
		}
	}
	out := make([]Forwarded, 0, len(mappings))
	for _, m := range mappings {
		f := Forwarded{Mapping: m}
		p := l.ports[m.target()]
		switch {
		case l.closed:
			f.Err = errors.New("closed")
		case p == nil && len(l.ports) >= maxLocal:
			f.Err = errors.New("too many ports")
		case p == nil:
			listener, err := listenLoopback(m.Port)
			if err != nil {
				f.Err = err
				break
			}
			p = &localPort{listener: listener, conns: map[net.Conn]struct{}{}}
			l.ports[m.target()] = p
			go l.accept(p, m.target())
		}
		if f.Err == nil {
			f.Local = p.listener.Addr().(*net.TCPAddr).AddrPort()
		}
		out = append(out, f)
	}
	return out
}

// drop closes a port and its connections. The caller holds the lock.
func (l *Local) drop(target netip.AddrPort, p *localPort) {
	p.listener.Close()
	for c := range p.conns {
		c.Close()
	}
	delete(l.ports, target)
}

func (l *Local) accept(p *localPort, target netip.AddrPort) {
	for {
		c, err := p.listener.Accept()
		if err != nil {
			return
		}
		go l.carry(p, target, c)
	}
}

func (l *Local) carry(p *localPort, target netip.AddrPort, c net.Conn) {
	defer c.Close()
	l.mu.Lock()
	live := l.ports[target] == p
	if live {
		p.conns[c] = struct{}{}
	}
	l.mu.Unlock()
	if !live {
		return
	}
	defer func() {
		l.mu.Lock()
		delete(p.conns, c)
		l.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*dialTimeout+time.Second)
	defer cancel()
	remote, err := Connect(ctx, l.dial, target)
	if err != nil {
		return
	}
	Splice(c, remote, nil)
}

// Close stops listening and cuts the open connections.
func (l *Local) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for target, p := range l.ports {
		l.drop(target, p)
	}
}
