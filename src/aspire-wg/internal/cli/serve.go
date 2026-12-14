package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"aspirewg/internal/enroll"
	"aspirewg/internal/gateway"
	"aspirewg/internal/tunnel"
	"aspirewg/internal/wgconf"
)

// reconcileEvery is how soon serve notices what other commands changed.
const reconcileEvery = time.Second

// devicePeers lists each device of any relay once.
func devicePeers(members []wgconf.Member) []tunnel.Peer {
	var peers []tunnel.Peer
	seen := map[netip.Addr]bool{}
	for _, m := range members {
		if !seen[m.Address] {
			seen[m.Address] = true
			peers = append(peers, tunnel.Peer{PublicKey: m.PublicKey, Allowed: netip.PrefixFrom(m.Address, 32)})
		}
	}
	return peers
}

// syncWriter keeps the messages of concurrent requests apart.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
}

// cmdServe is the whole relay: the hub of the VPN, the port mappings between
// its peers, and enrolment.
func cmdServe(ctx context.Context, env Env, args []string) error {
	fs := newFlags("serve")
	listen := fs.String("listen", ":"+strconv.Itoa(enrolPort), "enrolment listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	n, err := loadNetwork(env)
	if err != nil {
		return err
	}
	s, err := openStore(env, n)
	if err != nil {
		return err
	}
	private, err := os.ReadFile(env.path("private.key"))
	if err != nil {
		return err
	}
	release, err := env.claimTunnel()
	if err != nil {
		return err
	}
	defer release()
	env.Out = &syncWriter{w: env.Out}

	public, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	defer public.Close()
	// In the tunnel, clients look for the relay on the default port, and a
	// second join on the port of the enrolment URL.
	ports := []int{enrolPort}
	if p := public.Addr().(*net.TCPAddr).Port; p != enrolPort && !strings.HasSuffix(*listen, ":0") {
		ports = append(ports, p)
	}
	tn, err := env.StartTunnel(tunnel.Config{
		PrivateKey: strings.TrimSpace(string(private)), Address: wgconf.RelayAddr(n.Subnet), ListenPort: n.ListenPort,
	})
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	defer tn.Close()
	var listeners []net.Listener
	for _, p := range ports {
		l, err := tn.Listen(p)
		if err != nil {
			return fmt.Errorf("serve: %w", err)
		}
		listeners = append(listeners, l)
	}
	// apply makes the tunnel's peers match the state. It holds the state lock
	// while doing so, so that an older state is never applied after a newer
	// one. If the state cannot be read, nobody is a peer.
	//
	// A removed device stays a peer until the next round: without that it could
	// not be told that its connections are closed. It can do nothing meanwhile,
	// as the gateway and enrolment read the state for every request.
	var lastRound, current []tunnel.Peer // guarded by the state lock
	apply := func() error {
		err := s.WithMembers(func(members []wgconf.Member) error {
			current = devicePeers(members)
			return tn.SetPeers(withLingering(current, lastRound))
		})
		if err != nil {
			return errors.Join(err, tn.SetPeers(nil))
		}
		return nil
	}
	endRound := func() {
		s.WithMembers(func([]wgconf.Member) error {
			lastRound = current
			return nil
		})
	}
	gw := gateway.New(gateway.Config{Store: s, Subnet: n.Subnet, Now: env.Now, Dial: tn.DialContext})
	defer gw.Close()
	enrolment := env.enrolHandler(s, n, apply)
	vpn := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect || r.URL.Path == "/v1/mappings" {
			gw.ServeHTTP(w, r)
			return
		}
		enrolment.ServeHTTP(w, r)
	}))
	outside := newServer(enroll.Public(enrolment))

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var wg sync.WaitGroup
	failed := make(chan error, len(listeners)+1)
	run := func(srv *http.Server, l net.Listener) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				failed <- err
				stop()
			}
		}()
	}
	run(outside, public)
	for _, l := range listeners {
		run(vpn, l)
	}
	defer func() {
		vpn.Close()
		outside.Close()
		wg.Wait()
	}()

	fmt.Fprintf(env.Out, "enrolment endpoint on %s (plain HTTP; tokens are single-use, pin the relay key with --relay-key)\n", public.Addr())
	warning := ""
	for {
		if err := apply(); err != nil {
			if w := err.Error(); w != warning {
				fmt.Fprintf(env.Out, "warning: could not apply the state; access is closed, will retry: %v\n", err)
				warning = w
			}
		} else {
			warning = ""
		}
		gw.Sweep()
		endRound()
		env.writeStatus(tn)
		if env.Sleep(ctx, reconcileEvery) != nil {
			break
		}
	}
	select {
	case err := <-failed:
		return err
	default:
		return nil
	}
}

// withLingering adds to peers those of the previous round that are gone, unless
// their address has a new owner.
func withLingering(peers, previous []tunnel.Peer) []tunnel.Peer {
	taken := map[netip.Prefix]bool{}
	for _, p := range peers {
		taken[p.Allowed] = true
	}
	out := slices.Clone(peers)
	for _, p := range previous {
		if !taken[p.Allowed] {
			out = append(out, p)
		}
	}
	return out
}
