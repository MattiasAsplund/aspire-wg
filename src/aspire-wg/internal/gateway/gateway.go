// Package gateway maps single TCP ports from consumers to servers on the relay.
// It is the whole of what one peer can do to another: the relay forwards no
// packets, it only opens, on a consumer's behalf, a connection to a port that
// wgconf.Access grants that consumer.
//
// It serves, on the relay's VPN address only:
//
//	CONNECT <server VPN address>:<port>   one TCP connection to that port
//	GET /v1/mappings                      what the caller may connect to
//
// The caller is identified by its source address, which only its key can use.
package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"aspirewg/internal/enroll"
	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

const (
	defaultMaxPerClient = 128
	defaultMaxTotal     = 1024
	dialTimeout         = 5 * time.Second
	// renewEvery is how often traffic on a connection renews the session.
	renewEvery = 10 * time.Second
)

type Config struct {
	Store  *relay.Store
	Subnet netip.Prefix
	// Dial opens a connection to a server, through the tunnel.
	Dial func(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	Now  func() time.Time
	// Limits on open connections; 0 means the default.
	MaxPerClient int
	MaxTotal     int
}

type connection struct {
	grant          wgconf.Grant
	client, server net.Conn // nil until established
}

type Gateway struct {
	c Config

	mu     sync.Mutex
	closed bool
	open   map[*connection]struct{}
}

func New(c Config) *Gateway {
	if c.MaxPerClient <= 0 {
		c.MaxPerClient = defaultMaxPerClient
	}
	if c.MaxTotal <= 0 {
		c.MaxTotal = defaultMaxTotal
	}
	return &Gateway{c: c, open: map[*connection]struct{}{}}
}

// Mapping is one port a consumer may connect to.
type Mapping struct {
	RelayID string     `json:"relay_id"`
	Server  string     `json:"server"`
	Address netip.Addr `json:"address"`
	Port    int        `json:"port"`
}

// Shared is one resource of a server in the consumer's relay. Its endpoints
// are only those the consumer may open.
type Shared struct {
	Server  string     `json:"server"`
	Address netip.Addr `json:"address"`
	wgconf.Resource
}

type Listing struct {
	// SessionSeconds is what is left of the consumer's access; 0 means that
	// connections are refused.
	SessionSeconds int       `json:"session_seconds"`
	Mappings       []Mapping `json:"mappings"`
	Resources      []Shared  `json:"resources,omitempty"`
}

// policy is what the state allows at one moment.
type policy struct {
	members  []wgconf.Member
	grants   map[wgconf.Grant]bool
	sessions map[netip.Addr]time.Duration
}

func (p policy) allows(g wgconf.Grant) bool { return p.grants[g] && p.sessions[g.Consumer] > 0 }

// policy reads the state. On failure nothing is allowed.
func (g *Gateway) policy() (policy, error) {
	p := policy{grants: map[wgconf.Grant]bool{}}
	err := g.c.Store.WithMembers(func(m []wgconf.Member) error {
		p.members = m
		return nil
	})
	if err != nil {
		return policy{}, err
	}
	if p.sessions, err = g.c.Store.Sessions(); err != nil {
		return policy{}, err
	}
	for _, grant := range wgconf.Access(p.members) {
		p.grants[grant] = true
	}
	return p, nil
}

const refused = "not available to you"

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	listing := r.Method == http.MethodGet && r.URL.Path == "/v1/mappings"
	if r.Method != http.MethodConnect && !listing {
		http.NotFound(w, r)
		return
	}
	source, ok := enroll.VPNPeer(w, r, wgconf.Network{Subnet: g.c.Subnet})
	if !ok {
		return
	}
	p, err := g.policy()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if listing {
		g.list(w, p, source)
		return
	}
	g.connect(w, r, p, source)
}

func (g *Gateway) list(w http.ResponseWriter, p policy, source netip.Addr) {
	consumer := false
	out := Listing{SessionSeconds: int(p.sessions[source] / time.Second), Mappings: []Mapping{}}
	type target struct {
		a    netip.Addr
		port int
	}
	seen := map[target]bool{}
	described := map[string]bool{}
	for _, me := range p.members {
		if me.Address != source || me.Role != wgconf.RoleConsumer {
			continue
		}
		consumer = true
		var here []wgconf.Member
		names := map[netip.Addr]string{}
		for _, m := range p.members {
			if m.RelayID == me.RelayID {
				here = append(here, m)
				names[m.Address] = m.Name
			}
		}
		for _, grant := range wgconf.Access(here) {
			t := target{grant.Server, grant.Port}
			if grant.Consumer != source || seen[t] {
				continue
			}
			seen[t] = true
			out.Mappings = append(out.Mappings, Mapping{RelayID: me.RelayID, Server: names[grant.Server], Address: grant.Server, Port: grant.Port})
		}
		for _, m := range here {
			if m.Role != wgconf.RoleServer {
				continue
			}
			for _, r := range m.Resources {
				key := m.Address.String() + "/" + r.Name
				if described[key] {
					continue
				}
				described[key] = true
				var open []wgconf.Endpoint
				for _, e := range r.Endpoints {
					if p.grants[wgconf.Grant{Consumer: source, Server: m.Address, Port: e.Port}] {
						open = append(open, e)
					}
				}
				r.Endpoints = open
				out.Resources = append(out.Resources, Shared{Server: m.Name, Address: m.Address, Resource: r})
			}
		}
	}
	if !consumer {
		http.Error(w, refused, http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// reserve takes a slot for a connection of this grant, or refuses.
func (g *Gateway) reserve(grant wgconf.Grant) *connection {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || len(g.open) >= g.c.MaxTotal {
		return nil
	}
	mine := 0
	for c := range g.open {
		if c.grant.Consumer == grant.Consumer {
			mine++
		}
	}
	if mine >= g.c.MaxPerClient {
		return nil
	}
	c := &connection{grant: grant}
	g.open[c] = struct{}{}
	return c
}

func (g *Gateway) release(c *connection) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.open, c)
}

// attach records the two ends, unless the connection was cut meanwhile.
func (g *Gateway) attach(c *connection, client, server net.Conn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.open[c]; !ok || g.closed {
		return false
	}
	c.client, c.server = client, server
	return true
}

func (g *Gateway) connect(w http.ResponseWriter, r *http.Request, p policy, source netip.Addr) {
	// Only a literal address and port: the relay resolves nothing.
	to, err := netip.ParseAddrPort(r.Host)
	grant := wgconf.Grant{Consumer: source, Server: to.Addr(), Port: int(to.Port())}
	if err != nil || !p.allows(grant) {
		http.Error(w, refused, http.StatusForbidden)
		return
	}
	c := g.reserve(grant)
	if c == nil {
		http.Error(w, "too many open connections", http.StatusTooManyRequests)
		return
	}
	defer g.release(c)
	ctx, cancel := context.WithTimeout(r.Context(), dialTimeout)
	defer cancel()
	server, err := g.c.Dial(ctx, to)
	if err != nil {
		http.Error(w, "the server did not answer", http.StatusBadGateway)
		return
	}
	defer server.Close()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	client, buf, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	client.SetDeadline(time.Time{})
	if !g.attach(c, client, server) {
		return
	}
	if live, err := g.c.Store.TouchSession(source); err != nil || !live {
		return
	}
	// Started before the client learns it is connected, so that everything it
	// does afterwards counts.
	renew := g.renewer(source)
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	// What arrived together with the request belongs to the server.
	if n := buf.Reader.Buffered(); n > 0 {
		early, err := buf.Reader.Peek(n)
		if err == nil {
			_, err = server.Write(early)
		}
		if err != nil {
			return
		}
	}
	Splice(client, server, renew)
}

// renewer keeps the session alive while data flows, without writing the state
// for every packet.
func (g *Gateway) renewer(source netip.Addr) func() {
	var mu sync.Mutex
	last := g.c.Now()
	return func() {
		mu.Lock()
		defer mu.Unlock()
		if now := g.c.Now(); now.Sub(last) >= renewEvery {
			last = now
			g.c.Store.TouchSession(source)
		}
	}
}

func (g *Gateway) cut(keep func(wgconf.Grant) bool) {
	g.mu.Lock()
	var ends []net.Conn
	for c := range g.open {
		if keep(c.grant) {
			continue
		}
		delete(g.open, c)
		if c.client != nil {
			ends = append(ends, c.client, c.server)
		}
	}
	g.mu.Unlock()
	for _, e := range slices.Compact(ends) {
		e.Close()
	}
}

// Sweep closes the open connections that the state no longer allows, all of
// them if it cannot be read.
func (g *Gateway) Sweep() {
	p, _ := g.policy() // the zero policy allows nothing
	g.cut(p.allows)
}

// Close cuts every connection and refuses new ones.
func (g *Gateway) Close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.cut(func(wgconf.Grant) bool { return false })
}
