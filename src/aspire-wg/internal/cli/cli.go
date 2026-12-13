// Package cli implements the aspire-wg commands. All side effects go through
// Env (directory, command runner, output, clock, randomness) so it can be
// tested without root or a real WireGuard.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"aspirewg/internal/discover"
	"aspirewg/internal/enroll"
	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

const (
	iface = wgconf.Interface
	// Clear of the usual container networks; Podman takes 10.88.0.0/16.
	defaultNet  = "10.213.0.0/24"
	defaultPort = 51820
	enrolPort   = wgconf.DefaultEnrolPort

	reconcileEvery = 30 * time.Second
)

type Runner interface {
	Run(stdin, name string, args ...string) (string, error)
}

// Forwarder exposes loopback ports on the VPN address (see package forward).
type Forwarder interface {
	Sync(ports []int) map[int]error
	Close() error
}

type Env struct {
	Dir    string
	Runner Runner
	// Aspire is the command that runs the Aspire CLI (empty: "aspire").
	Aspire string
	// GOOS is the operating system, as in runtime.GOOS.
	GOOS string
	// WireGuardDir is where wg-quick has to find its configuration, if it may
	// not read it from Dir (see WireGuardDir). Empty: it is used from Dir.
	WireGuardDir string
	// Sudo says that we are not root, so what needs root in WireGuardDir is run
	// with sudo.
	Sudo bool
	Out  io.Writer
	Now  func() time.Time
	Rand io.Reader

	NewForwarder func(bind netip.Addr) (Forwarder, error)
	Sleep        func(ctx context.Context, d time.Duration) error // returns ctx.Err() if cancelled

	// AnnouncePorts tells the relay (at the given enrolment URL) which TCP
	// ports this server publishes. nil disables announcing.
	AnnouncePorts func(ctx context.Context, relayURL, relayID string, ports []int) error

	// AddMembership asks the relay (over the VPN) to add this machine to
	// another relay. nil means enroll.AddMembership.
	AddMembership func(ctx context.Context, relayURL string, req enroll.MembershipRequest) (enroll.MembershipResponse, error)

	// LocalNetworks lists the networks this machine is already on, so that join
	// can refuse a VPN subnet that collides with one. nil disables the check.
	LocalNetworks func() ([]LocalNetwork, error)

	// OpenBrowser is given the sign-in page, which is also printed. nil: only printed.
	OpenBrowser func(page string)
}

const usage = `usage: aspire-wg <command>

  init intermediate --endpoint host:port [--subnet CIDR]
  relay create <label> | list | delete <id>                     (relay)
  invite [--relay-id ID] --role server|consumer [--ttl 15m] [--url http://host:51821]
  serve [--listen :51821]            (relay: enrolment endpoint)
  agent --allow-user NAME|UID [--socket PATH]
                                     (relay: let one local user manage relays of its own)
  join <token> --relay URL --name NAME [--relay-key KEY] [--mode server|consumer]
  join LINK-OR-CODE --relay-api URL [--name NAME]
  join --relay-api URL --relay ID --mode server|consumer [--name NAME]
  login --relay-api URL
  renew --relay-api URL              (consumer: start this machine's hour of access again)
                                     (on an enrolled machine, adds the invite's relay; tunnel up)
  expose [--relay-id ID] [--apphost PATH] [--interval 5s] [--bind ADDR]
                                     (server: publish the running AppHost's endpoints on the VPN address)
  revoke [--relay-id ID] <name>      (relay)
  activate [--relay-id ID] <name>    (relay: renew a consumer's access)
  up | down | status
  --reset                            (take the tunnel down and delete this machine's configuration)`

func (e Env) path(f string) string { return filepath.Join(e.Dir, f) }

func Run(ctx context.Context, env Env, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "--reset":
		return cmdReset(env, args[1:])
	case "init":
		return cmdInit(env, args[1:])
	case "relay":
		return cmdRelay(env, args[1:])
	case "invite":
		return cmdInvite(env, args[1:])
	case "serve":
		return cmdServe(ctx, env, args[1:])
	case "agent":
		return cmdAgent(ctx, env, args[1:])
	case "join":
		if usesRelayAPI(args[1:]) {
			return joinAPI(ctx, env, args[1:])
		}
		return cmdJoin(ctx, env, args[1:])
	case "login":
		return cmdLogin(ctx, env, args[1:])
	case "renew":
		return cmdRenew(ctx, env, args[1:])
	case "revoke":
		return cmdRevoke(env, args[1:])
	case "activate":
		return cmdActivate(env, args[1:])
	case "expose":
		return cmdExpose(ctx, env, args[1:])
	case "up", "down":
		return env.tunnel(args[0])
	case "status":
		out, err := env.Runner.Run("", "wg", "show", iface, "dump")
		if err != nil {
			return explainStatus(err)
		}
		fmt.Fprint(env.Out, FormatStatus(out, env.Now()))
		return nil
	}
	return fmt.Errorf("unknown command %q\n%s", args[0], usage)
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func (e Env) genKeys() (priv, pub string, err error) {
	out, err := e.Runner.Run("", "wg", "genkey")
	if err != nil {
		return "", "", err
	}
	priv = strings.TrimSpace(out)
	out, err = e.Runner.Run(priv, "wg", "pubkey")
	if err != nil {
		return "", "", err
	}
	return priv, strings.TrimSpace(out), nil
}

func cmdInit(env Env, args []string) error {
	if len(args) == 0 || args[0] != "intermediate" {
		return errors.New("init: only `init intermediate` is supported; clients use `join`")
	}
	fs := newFlags("init")
	endpoint := fs.String("endpoint", "", "relay host:port")
	subnet := fs.String("subnet", defaultNet, "VPN subnet")
	// Kept so that existing instructions passing --ports auto still work.
	ports := fs.String("ports", "", "only \"auto\": consumers reach the ports servers announce")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	host, portStr, err := net.SplitHostPort(*endpoint)
	if err != nil || host == "" {
		return errors.New("init: --endpoint must be host:port")
	}
	listen, err := strconv.Atoi(portStr)
	if err != nil || listen < 1 || listen > 65535 {
		return errors.New("init: invalid endpoint port")
	}
	prefix, err := netip.ParsePrefix(*subnet)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() > 29 {
		return errors.New("init: --subnet must be an IPv4 CIDR no smaller than /29")
	}
	if *ports != "" && *ports != "auto" {
		return errors.New("init: fixed port lists are no longer supported; consumers reach only the ports each server's expose announces")
	}
	if err := os.MkdirAll(env.Dir, 0o700); err != nil {
		return err
	}
	if exists(env.path("private.key")) || exists(env.path(iface+".conf")) {
		return fmt.Errorf("init: %s already initialised; refusing to overwrite keys", env.Dir)
	}
	priv, pub, err := env.genKeys()
	if err != nil {
		return err
	}
	n := wgconf.Network{Subnet: prefix.Masked(), Endpoint: *endpoint, ListenPort: listen, RelayKey: pub}
	nb, _ := json.MarshalIndent(n, "", "  ")
	for f, data := range map[string][]byte{
		"private.key":   []byte(priv + "\n"),
		"network.json":  nb,
		iface + ".conf": []byte(wgconf.RenderRelay(priv, n, nil)),
	} {
		if err := writeFile(env.path(f), data); err != nil {
			return err
		}
	}
	// A leftover state file belongs to an earlier relay key: start empty.
	if err := os.Remove(env.path("state.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s, err := openStore(env, n)
	if err != nil {
		return err
	}
	if _, err := s.DefaultRelay(); err != nil { // writes state.json
		return err
	}
	fmt.Fprintf(env.Out, "relay initialised; public key %s\nstart it with: aspire-wg up\n", pub)
	return nil
}

func loadNetwork(env Env) (wgconf.Network, error) {
	var n wgconf.Network
	b, err := os.ReadFile(env.path("network.json"))
	if err != nil {
		return n, fmt.Errorf("not a relay (run `aspire-wg init intermediate` first): %w", err)
	}
	return n, json.Unmarshal(b, &n)
}

func openStore(env Env, n wgconf.Network) (*relay.Store, error) {
	return relay.New(env.path("state.json"), n.Subnet, env.Now, env.Rand)
}

func cmdInvite(env Env, args []string) error {
	fs := newFlags("invite")
	role := fs.String("role", "", "server or consumer")
	ttl := fs.Duration("ttl", 15*time.Minute, "token lifetime")
	url := fs.String("url", "", "enrolment URL (default http://<relay host>:51821)")
	relayFlag := fs.String("relay-id", "", "relay to invite to (needed if there are several)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *role != string(wgconf.RoleServer) && *role != string(wgconf.RoleConsumer) {
		return errors.New("invite: --role must be server or consumer")
	}
	n, err := loadNetwork(env)
	if err != nil {
		return err
	}
	s, err := openStore(env, n)
	if err != nil {
		return err
	}
	relayID, err := chooseRelay(s, *relayFlag)
	if err != nil {
		return err
	}
	tok, err := s.Invite(relayID, wgconf.Role(*role), *ttl)
	if err != nil {
		return err
	}
	if *url == "" {
		host, _, _ := net.SplitHostPort(n.Endpoint)
		*url = "http://" + net.JoinHostPort(host, strconv.Itoa(enrolPort))
	}
	fmt.Fprintf(env.Out, "single-use, valid %s. On the %s machine run:\n\naspire-wg join %s --relay %s --relay-key %s --name <name> --mode %s\n",
		*ttl, *role, tok, *url, n.RelayKey, *role)
	return nil
}

// Reload brings the relay's firewall, wg0.conf and running interface up to date
// with the state. It holds the state lock while doing so, so that the last
// reload to finish has applied the newest state. If anything fails, all access
// between peers is closed until a later reload succeeds.
func Reload(env Env) error {
	n, err := loadNetwork(env)
	if err != nil {
		return errors.Join(err, env.closeAccess(n))
	}
	applied := false
	s, err := openStore(env, n)
	if err == nil {
		err = s.WithMembers(func(members []relay.Member) error {
			applied = true
			if err := env.apply(n, members); err != nil {
				return errors.Join(err, env.closeAccess(n))
			}
			return nil
		})
	}
	if err != nil && !applied { // the state could not be read
		err = errors.Join(err, env.closeAccess(n))
	}
	return err
}

// apply makes the system match members. The firewall goes first: a peer must
// never be connected under rules made for someone else.
func (e Env) apply(n wgconf.Network, members []relay.Member) error {
	priv, err := os.ReadFile(e.path("private.key"))
	if err != nil {
		return err
	}
	conf := e.path(iface + ".conf")
	if err := writeFile(conf, []byte(wgconf.RenderRelay(strings.TrimSpace(string(priv)), n, members))); err != nil {
		return err
	}
	if _, err := e.Runner.Run(wgconf.FirewallScript(n, members), "nft", "-f", "-"); err != nil {
		return err
	}
	if conf, _, err = e.tunnelConf(); err != nil {
		return err
	}
	// syncconf adds and removes peers without dropping the other tunnels.
	_, err = e.Runner.Run("", "bash", "-c", `wg syncconf "$1" <(wg-quick strip "$2")`, "_", iface, conf)
	return err
}

// startSession lets a consumer use its grants until it has been idle too long.
func (e Env) startSession(consumer netip.Addr) error {
	_, err := e.Runner.Run(wgconf.SessionScript(consumer), "nft", "-f", "-")
	return err
}

// closeAccess withdraws every grant. It loads the whole table with none, which
// also covers a missing table, and failing that empties the set of grants.
func (e Env) closeAccess(n wgconf.Network) error {
	_, err := e.Runner.Run(wgconf.FirewallScript(n, nil), "nft", "-f", "-")
	if err == nil {
		return nil
	}
	if _, ferr := e.Runner.Run("", "nft", "flush", "set", "inet", "aspire_wg", "access"); ferr != nil {
		return fmt.Errorf("could not close access, check the firewall: %w", errors.Join(err, ferr))
	}
	return fmt.Errorf("closed access by emptying the grants: %w", err)
}

func ServeHandler(env Env) (http.Handler, error) {
	n, err := loadNetwork(env)
	if err != nil {
		return nil, err
	}
	s, err := openStore(env, n)
	if err != nil {
		return nil, err
	}
	startSession := func(a netip.Addr) {
		if err := env.startSession(a); err != nil {
			fmt.Fprintf(env.Out, "warning: %s joined without access: %v; grant it with `aspire-wg activate`\n", a, err)
		}
	}
	return enroll.Handler(s, n, func() error { return Reload(env) }, startSession), nil
}

func cmdServe(ctx context.Context, env Env, args []string) error {
	fs := newFlags("serve")
	listen := fs.String("listen", ":"+strconv.Itoa(enrolPort), "enrolment listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// The firewall lets peers reach the relay on this port only, so record it
	// for this and every later reload.
	if err := env.recordEnrolPort(*listen); err != nil {
		return err
	}
	h, err := ServeHandler(env)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { <-ctx.Done(); srv.Shutdown(context.Background()) }()
	fmt.Fprintf(env.Out, "enrolment endpoint on %s (plain HTTP; tokens are single-use, pin the relay key with --relay-key)\n", *listen)
	warning := env.reconcile("")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for env.Sleep(ctx, reconcileEvery) == nil {
			warning = env.reconcile(warning)
		}
	}()
	err = srv.ListenAndServe()
	stop()
	<-done
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// reconcile reapplies the state, repairing anything an earlier failure or
// another program left behind. It reports a failure only when it differs from
// the previous one, which it returns.
func (e Env) reconcile(previous string) string {
	err := Reload(e)
	if err == nil {
		return ""
	}
	if w := err.Error(); w != previous {
		fmt.Fprintf(e.Out, "warning: could not apply the state; access is closed, will retry: %v\n", err)
		return w
	}
	return previous
}

func (e Env) recordEnrolPort(listen string) error {
	_, service, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("serve: --listen: %w", err)
	}
	port, err := net.LookupPort("tcp", service)
	if err != nil {
		return fmt.Errorf("serve: --listen: %w", err)
	}
	n, err := loadNetwork(e)
	if err != nil || port == 0 || port == n.EnrolPort {
		return err
	}
	n.EnrolPort = port
	b, err := json.MarshalIndent(n, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(e.path("network.json"), b)
}

func cmdRevoke(env Env, args []string) error {
	const revokeUsage = "usage: revoke [--relay-id ID] <name>"
	fs := newFlags("revoke")
	relayFlag := fs.String("relay-id", "", "relay to revoke from (needed if there are several)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		return errors.New(revokeUsage)
	}
	name := fs.Arg(0)
	s, err := relayHost(env)
	if err != nil {
		return err
	}
	relayID, err := chooseRelay(s, *relayFlag)
	if err != nil {
		return err
	}
	if err := s.Revoke(relayID, name); err != nil {
		if errors.Is(err, relay.ErrNotFound) {
			return fmt.Errorf("revoke: no member %q in that relay: %w", name, err)
		}
		return err
	}
	return Reload(env)
}

// cmdActivate gives a consumer a new session. It exists only on the relay host:
// a consumer that could renew itself would never expire.
func cmdActivate(env Env, args []string) error {
	fs := newFlags("activate")
	relayFlag := fs.String("relay-id", "", "relay the name belongs to (needed if there are several)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		return errors.New("usage: activate [--relay-id ID] <name>")
	}
	name := fs.Arg(0)
	s, err := relayHost(env)
	if err != nil {
		return err
	}
	relayID, err := chooseRelay(s, *relayFlag)
	if err != nil {
		return err
	}
	for _, m := range s.Members(relayID) {
		if m.Name != name {
			continue
		}
		if m.Role != wgconf.RoleConsumer {
			return fmt.Errorf("activate: %q is a %s there; only consumers need a session", name, m.Role)
		}
		if err := env.startSession(m.Address); err != nil {
			return fmt.Errorf("activate: could not start the session (is the tunnel up? run `aspire-wg up`): %w", err)
		}
		fmt.Fprintf(env.Out, "%s (%s) has access until it goes unused for an hour\n", name, m.Address)
		return nil
	}
	return fmt.Errorf("activate: no member %q in that relay", name)
}

func cmdJoin(ctx context.Context, env Env, args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: join <token> --relay URL --name NAME [--relay-key KEY] [--mode server|consumer]")
	}
	token := args[0]
	fs := newFlags("join")
	relayURL := fs.String("relay", "", "relay enrolment URL")
	name := fs.String("name", "", "name of this machine")
	pin := fs.String("relay-key", "", "expected relay public key")
	mode := fs.String("mode", "", "expected role (server|consumer)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	conf := env.path(iface + ".conf")
	enrolled := exists(conf)
	if !enrolled && *relayURL == "" {
		return errors.New("join: --relay is required")
	}
	if *name == "" {
		h, err := os.Hostname()
		if err != nil || h == "" {
			return errors.New("join: --name is required")
		}
		*name = h
	}
	if enrolled {
		return env.joinAnother(ctx, *relayURL, *pin, enroll.MembershipRequest{Token: token, Name: *name, Role: wgconf.Role(*mode)})
	}
	local, err := env.localNetworks()
	if err != nil {
		return err
	}
	priv, pub, err := env.genKeys()
	if err != nil {
		return err
	}
	resp, err := enroll.Join(ctx, *relayURL, enroll.JoinRequest{Token: token, Name: *name, PublicKey: pub})
	if err != nil {
		return err
	}
	if *pin != "" && resp.RelayPublicKey != *pin {
		return errors.New("join: relay public key does not match --relay-key; not writing configuration")
	}
	if *mode != "" && string(resp.Role) != *mode {
		return fmt.Errorf("join: invite is for role %q, not %q; not writing configuration", resp.Role, *mode)
	}
	addr, err := netip.ParseAddr(resp.Address)
	if err != nil {
		return err
	}
	subnet, err := netip.ParsePrefix(resp.Subnet)
	if err != nil {
		return err
	}
	if err := checkSubnet(subnet, local); err != nil {
		return fmt.Errorf("join: %w\nthe invite is used up and the relay has registered this machine: run `aspire-wg revoke %s` on the relay host (with --relay-id %s if it has several relays), then remove that network or use a relay with another subnet, and join with a new invite", err, *name, resp.RelayID)
	}
	if err := os.MkdirAll(env.Dir, 0o700); err != nil {
		return err
	}
	n := wgconf.Network{Subnet: subnet, Endpoint: resp.Endpoint, RelayKey: resp.RelayPublicKey}
	if err := writeFile(env.path("private.key"), []byte(priv+"\n")); err != nil {
		return err
	}
	if err := writeFile(conf, []byte(wgconf.RenderClient(priv, addr, n))); err != nil {
		return err
	}
	// Only servers run expose, so only they publish their address.
	if string(resp.Role) == "server" {
		if err := env.publishAddress(netip.PrefixFrom(addr, subnet.Bits())); err != nil {
			return err
		}
	}
	fmt.Fprintf(env.Out, "joined relay %s\n", resp.RelayID)
	fmt.Fprintf(env.Out, "joined as %s (%s) with address %s\nbring the tunnel up with: aspire-wg up\n", *name, resp.Role, addr)
	return nil
}

// FormatStatus renders `wg show <iface> dump`. Private keys are never printed.
func FormatStatus(dump string, now time.Time) string {
	var b strings.Builder
	lines := strings.Split(strings.TrimSpace(dump), "\n")
	for i, l := range lines {
		f := strings.Split(l, "\t")
		if i == 0 || len(f) < 8 { // first line is the interface itself
			continue
		}
		hs := "no handshake"
		if ts, err := strconv.ParseInt(f[4], 10, 64); err == nil && ts > 0 {
			hs = "handshake " + now.Sub(time.Unix(ts, 0)).Round(time.Second).String() + " ago"
		}
		rx, _ := strconv.ParseInt(f[5], 10, 64)
		tx, _ := strconv.ParseInt(f[6], 10, 64)
		fmt.Fprintf(&b, "peer %s\n  allowed %s, endpoint %s\n  %s, rx %s, tx %s\n", f[0], f[3], f[2], hs, size(rx), size(tx))
	}
	return b.String()
}

func size(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	v, u := float64(n)/1024, "KiB"
	for _, next := range []string{"MiB", "GiB", "TiB"} {
		if v < 1024 {
			break
		}
		v, u = v/1024, next
	}
	return fmt.Sprintf("%.1f %s", v, u)
}

// cmdExpose polls the running AppHost (`aspire describe`) and forwards its
// loopback HTTP endpoints onto the VPN address until ctx is cancelled. A
// failed poll leaves the current forwards in place.
func cmdExpose(ctx context.Context, env Env, args []string) error {
	fs := newFlags("expose")
	apphost := fs.String("apphost", "", "AppHost file or directory (default: let aspire find it)")
	interval := fs.Duration("interval", 5*time.Second, "how often to look for changed endpoints")
	bindFlag := fs.String("bind", "", "address to listen on (default: this machine's VPN address)")
	relayFlag := fs.String("relay", "", "relay enrolment URL to announce ports to (default: http://<relay VPN address>:51821)")
	relayID := fs.String("relay-id", "", "relay to share the AppHost in (needed if this machine serves several)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *interval <= 0 {
		return errors.New("expose: --interval must be positive")
	}
	prefix, prefixErr := env.vpnPrefix()
	bind := prefix.Addr()
	if *bindFlag != "" {
		a, err := netip.ParseAddr(*bindFlag)
		if err != nil {
			return fmt.Errorf("expose: bad --bind: %w", err)
		}
		bind = a
	} else if prefixErr != nil {
		return fmt.Errorf("expose: no VPN address (run join first, or pass --bind): %w", prefixErr)
	}
	relayURL := *relayFlag
	if relayURL == "" && prefixErr == nil {
		// The relay's VPN address is the first host address of our subnet.
		relayURL = "http://" + net.JoinHostPort(wgconf.RelayAddr(prefix).String(), strconv.Itoa(enrolPort))
	}
	if !bind.IsValid() || bind.IsUnspecified() {
		return errors.New("expose: --bind must be a specific address; a wildcard would publish on every interface")
	}
	fw, err := env.NewForwarder(bind)
	if err != nil {
		return err
	}
	defer fw.Close()

	cmd := []string{"describe", "--format", "Json", "--non-interactive", "--nologo"}
	if *apphost != "" {
		cmd = append(cmd, "--apphost", *apphost)
	}
	var lastReport, lastWarning, lastAnnounceWarning string
	var announcedPorts []int
	announcedOnce := false
	// announce tells the relay which ports are open; it is retried on the
	// next poll if it fails, and only repeated when the set changes.
	announce := func(ctx context.Context, ports []int) {
		if env.AnnouncePorts == nil || relayURL == "" || (announcedOnce && slices.Equal(ports, announcedPorts)) {
			return
		}
		if err := env.AnnouncePorts(ctx, relayURL, *relayID, ports); err != nil {
			if w := err.Error(); w != lastAnnounceWarning {
				fmt.Fprintf(env.Out, "warning: could not announce ports to the relay (will retry): %v\n", err)
				if *relayID == "" && strings.Contains(w, "(409)") {
					fmt.Fprintln(env.Out, "this machine is a server in several relays: restart expose with --relay-id (printed by join)")
				}
				lastAnnounceWarning = w
			}
			return
		}
		lastAnnounceWarning = ""
		announcedOnce, announcedPorts = true, slices.Clone(ports)
	}
	// Close the ports on the relay when we stop: they belong to this run.
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		announce(ctx, nil)
	}()
	aspire := env.Aspire
	if aspire == "" {
		aspire = "aspire"
	}
	for {
		out, err := env.Runner.Run("", aspire, cmd...)
		var eps []discover.Endpoint
		if err == nil {
			eps, err = discover.Parse([]byte(out))
		}
		if err != nil {
			if w := err.Error(); w != lastWarning {
				fmt.Fprintf(env.Out, "warning: could not read AppHost state (keeping current forwards): %v\n", err)
				lastWarning = w
			}
		} else {
			lastWarning = ""
			ports := make([]int, len(eps))
			for i, e := range eps {
				ports[i] = e.Port
			}
			failed := fw.Sync(ports)
			open := make([]int, 0, len(ports))
			for _, p := range ports {
				if failed[p] == nil {
					open = append(open, p)
				}
			}
			announce(ctx, open)
			if r := report(bind, eps, failed); r != lastReport {
				fmt.Fprint(env.Out, r)
				lastReport = r
			}
		}
		if env.Sleep(ctx, *interval) != nil {
			return nil
		}
	}
}

func report(bind netip.Addr, eps []discover.Endpoint, failed map[int]error) string {
	if len(eps) == 0 {
		return "no running AppHost endpoints to expose\n"
	}
	var b strings.Builder
	b.WriteString("exposed on the VPN:\n")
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
