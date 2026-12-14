package tunnel

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
)

// The userspace stack refuses to bind a port again while earlier connections of
// it are winding down, and offers no way to say that this is fine. So a port,
// once bound, stays bound for the life of the tunnel, and listeners on it come
// and go. While it has none, connections are closed at once.
type boundPort struct {
	inner net.Listener

	mu   sync.Mutex
	open *listener // nil while nobody listens
}

type listener struct {
	port  *boundPort
	conns chan net.Conn
	done  chan struct{}
}

func (p *boundPort) run() {
	for {
		c, err := p.inner.Accept()
		if err != nil {
			p.mu.Lock()
			if p.open != nil {
				p.open.close()
			}
			p.mu.Unlock()
			return
		}
		p.mu.Lock()
		l := p.open
		p.mu.Unlock()
		if l == nil {
			c.Close()
			continue
		}
		select {
		case l.conns <- c:
		case <-l.done:
			c.Close()
		}
	}
}

// close ends the listener. The caller holds the port's lock.
func (l *listener) close() {
	if l.port.open == l {
		l.port.open = nil
		close(l.done)
	}
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error {
	l.port.mu.Lock()
	defer l.port.mu.Unlock()
	l.close()
	return nil
}

func (l *listener) Addr() net.Addr { return l.port.inner.Addr() }

// Listen accepts TCP connections on our VPN address.
func (t *Tunnel) Listen(port int) (net.Listener, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("tunnel: invalid port %d", port)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.ports[port]
	if p == nil {
		inner, err := t.net.ListenTCPAddrPort(netip.AddrPortFrom(t.address, uint16(port)))
		if err != nil {
			return nil, err
		}
		p = &boundPort{inner: inner}
		t.ports[port] = p
		go p.run()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.open != nil {
		return nil, fmt.Errorf("tunnel: port %d is in use", port)
	}
	p.open = &listener{port: p, conns: make(chan net.Conn), done: make(chan struct{})}
	return p.open, nil
}
