package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"aspirewg/internal/discover"
	"aspirewg/internal/enroll"
	"aspirewg/internal/wgconf"
)

// share is one AppHost and the relay it is shared in.
type share struct {
	relayID, apphost string

	endpoints []discover.Endpoint // as of the last successful poll
	resources []wgconf.Resource   // as of the last successful poll
	announced []int
	described []wgconf.Resource
	told      bool // the relay has accepted announced and described
	warning   string
	refusal   string
}

type shareFlags []*share

func (s *shareFlags) String() string { return "" }

func (s *shareFlags) Set(v string) error {
	id, apphost, ok := strings.Cut(v, "=")
	if !ok || id == "" || apphost == "" {
		return errors.New("want RELAY-ID=APPHOST")
	}
	if slices.ContainsFunc(*s, func(o *share) bool { return o.relayID == id }) {
		return errors.New("one AppHost per relay")
	}
	*s = append(*s, &share{relayID: id, apphost: apphost})
	return nil
}

// relayOnly listens in the tunnel and serves only the relay, which decides who
// may use a port.
type relayOnly struct {
	net.Listener
	relay netip.Addr
}

func (l relayOnly) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if from, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil && from.Addr().Unmap() == l.relay {
			return c, nil
		}
		c.Close()
	}
}

// cmdExpose polls the running AppHost (`aspire describe`), forwards its
// loopback HTTP endpoints from the VPN address and announces them to the relay,
// until ctx is cancelled. A failed poll leaves things as they are.
func cmdExpose(ctx context.Context, env Env, args []string) error {
	var shares shareFlags
	fs := newFlags("expose")
	apphost := fs.String("apphost", "", "AppHost file or directory (default: let aspire find it)")
	interval := fs.Duration("interval", 5*time.Second, "how often to look for changed endpoints")
	relayFlag := fs.String("relay", "", "relay URL inside the VPN (default: http://<relay VPN address>:51821)")
	relayID := fs.String("relay-id", "", "relay to share the AppHost in (needed if this machine serves several)")
	fs.Var(&shares, "share", "RELAY-ID=APPHOST, repeated to share an AppHost in each of several relays")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return fmt.Errorf("expose: %w", errors.Join(err, errors.New("usage: expose [--relay-id ID] [--apphost PATH] [--share ID=APPHOST]... [--interval 5s]")))
	}
	if *interval <= 0 {
		return errors.New("expose: --interval must be positive")
	}
	if len(shares) == 0 {
		shares = shareFlags{{relayID: *relayID, apphost: *apphost}}
	} else if *relayID != "" || *apphost != "" {
		return errors.New("expose: --share names the relay and AppHost itself; leave out --relay-id and --apphost")
	}
	client, err := env.readClient()
	if err != nil {
		return fmt.Errorf("expose: %w", err)
	}
	tn, stop, err := env.startClient(client)
	if err != nil {
		return fmt.Errorf("expose: %w", err)
	}
	defer stop()
	bind := client.address.Addr()
	fw, err := env.NewForwarder(bind, func(port int) (net.Listener, error) {
		l, err := tn.Listen(port)
		if err != nil {
			return nil, err
		}
		return relayOnly{l, client.relayAt().Addr()}, nil
	})
	if err != nil {
		return err
	}
	defer fw.Close()
	relayURL := *relayFlag
	if relayURL == "" {
		relayURL = "http://" + client.relayAt().String()
	}
	httpClient := through(tn)

	// announce tells the relay which ports are open for a share; it is retried
	// on the next poll if it fails, and only repeated when the set changes.
	announce := func(ctx context.Context, s *share, ports []int, resources []wgconf.Resource) {
		if env.AnnouncePorts == nil || (s.told && slices.Equal(ports, s.announced) && reflect.DeepEqual(resources, s.described)) {
			return
		}
		if err := env.AnnouncePorts(enroll.Via(ctx, httpClient), relayURL, s.relayID, ports, resources); err != nil {
			if w := err.Error(); w != s.refusal {
				fmt.Fprintf(env.Out, "warning: could not announce ports to the relay (will retry): %v\n", err)
				if s.relayID == "" && strings.Contains(w, "(409)") {
					fmt.Fprintln(env.Out, "this machine is a server in several relays: restart expose with --relay-id (printed by join), or one --share for each")
				}
				if strings.Contains(w, "(400)") {
					fmt.Fprintln(env.Out, "the relay may be older than this program: update aspire-wg on the relay and restart serve")
				}
				s.refusal = w
			}
			return
		}
		s.refusal = ""
		s.told, s.announced, s.described = true, slices.Clone(ports), resources
	}
	// Close the ports on the relay when we stop: they belong to this run.
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		for _, s := range slices.Backward(shares) {
			announce(ctx, s, nil, nil)
		}
	}()

	aspire := env.Aspire
	if aspire == "" {
		aspire = "aspire"
	}
	poll := func(s *share) (ok bool) {
		cmd := []string{"describe", "--format", "Json", "--non-interactive", "--nologo"}
		if s.apphost != "" {
			cmd = append(cmd, "--apphost", s.apphost)
		}
		out, err := env.Runner.Run("", aspire, cmd...)
		var eps []discover.Endpoint
		var resources []wgconf.Resource
		if err == nil {
			eps, err = discover.Parse([]byte(out))
		}
		if err == nil {
			resources, err = discover.Resources([]byte(out))
		}
		if err != nil {
			if w := err.Error(); w != s.warning {
				fmt.Fprintf(env.Out, "warning: could not read AppHost state (keeping current forwards): %v\n", err)
				s.warning = w
			}
			return false
		}
		s.warning, s.endpoints, s.resources = "", eps, resources
		return true
	}
	var lastReport string
	for {
		var fresh []*share
		for _, s := range shares {
			if poll(s) {
				fresh = append(fresh, s)
			}
		}
		if len(fresh) > 0 {
			var eps []discover.Endpoint
			ports := []int{}
			for _, s := range shares {
				for _, e := range s.endpoints {
					if !slices.Contains(ports, e.Port) {
						ports, eps = append(ports, e.Port), append(eps, e)
					}
				}
			}
			failed := fw.Sync(ports)
			for _, s := range fresh {
				open := []int{}
				for _, e := range s.endpoints {
					if failed[e.Port] == nil {
						open = append(open, e.Port)
					}
				}
				announce(ctx, s, open, onlyOpen(s.resources, open))
			}
			if r := report(bind, eps, failed); r != lastReport {
				fmt.Fprint(env.Out, r)
				lastReport = r
			}
		}
		env.writeStatus(tn)
		if env.Sleep(ctx, *interval) != nil {
			return nil
		}
	}
}

// onlyOpen leaves out the endpoints whose port is not forwarded.
func onlyOpen(resources []wgconf.Resource, open []int) []wgconf.Resource {
	var out []wgconf.Resource
	for _, r := range resources {
		var eps []wgconf.Endpoint
		for _, e := range r.Endpoints {
			if slices.Contains(open, e.Port) {
				eps = append(eps, e)
			}
		}
		r.Endpoints = eps
		out = append(out, r)
	}
	return out
}

func report(bind netip.Addr, eps []discover.Endpoint, failed map[int]error) string {
	if len(eps) == 0 {
		return "no running AppHost endpoints to expose\n"
	}
	var b strings.Builder
	b.WriteString("shared through the VPN:\n")
	for _, e := range eps {
		if err := failed[e.Port]; err != nil {
			fmt.Fprintf(&b, "  port %d (%s) NOT exposed: %v\n", e.Port, e.Resource, err)
			continue
		}
		note := ""
		if e.Scheme == "https" {
			note = " (certificate is issued for localhost)"
		}
		fmt.Fprintf(&b, "  %s://%s  %s/%s%s\n", e.Scheme, net.JoinHostPort(bind.String(), strconv.Itoa(e.Port)), e.Resource, e.Name, note)
	}
	return b.String()
}
