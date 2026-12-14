// Package cli implements the aspire-wg commands. All side effects go through
// Env (directory, command runner, tunnel, output, clock, randomness) so it can
// be tested without a real network.
//
// Nothing here needs root: WireGuard runs inside the process (see package
// tunnel), so there is no interface, route or firewall rule to manage.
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
	"strconv"
	"strings"
	"time"

	"aspirewg/internal/enroll"
	"aspirewg/internal/relay"
	"aspirewg/internal/tunnel"
	"aspirewg/internal/wgconf"
	"aspirewg/internal/wgkey"
)

const (
	iface = wgconf.Interface // names the client's configuration file
	// Clear of the usual container networks; Podman takes 10.88.0.0/16.
	defaultNet  = "10.213.0.0/24"
	defaultPort = 51820
	enrolPort   = wgconf.DefaultEnrolPort
)

// Runner runs other programs; only the Aspire CLI is one.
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
	Out    io.Writer
	Now    func() time.Time
	Rand   io.Reader

	// StartTunnel starts the userspace WireGuard device.
	StartTunnel func(tunnel.Config) (Tunnel, error)
	// NewForwarder forwards ports that listen accepts on the address bind.
	NewForwarder func(bind netip.Addr, listen func(port int) (net.Listener, error)) (Forwarder, error)
	Sleep        func(ctx context.Context, d time.Duration) error // returns ctx.Err() if cancelled

	// AnnouncePorts tells the relay (at the given enrolment URL) which TCP
	// ports this server publishes and what to show about its resources. nil disables announcing. The context says
	// how to send it through the tunnel (see enroll.Via).
	AnnouncePorts func(ctx context.Context, relayURL, relayID string, ports []int, resources []wgconf.Resource) error

	// AddMembership asks the relay (over the VPN) to add this machine to
	// another relay. nil means enroll.AddMembership.
	AddMembership func(ctx context.Context, relayURL string, req enroll.MembershipRequest) (enroll.MembershipResponse, error)

	// OpenBrowser is given the sign-in page, which is also printed. nil: only printed.
	OpenBrowser func(page string)

	// In is where a person answers a question (see open). nil: nobody answers.
	In io.Reader
	// What register-links needs to know of this machine: its system, the
	// user's home and data directories (XDG_DATA_HOME, may be empty) and the
	// full path of this program.
	GOOS, Home, DataHome, Exe string
}

const usage = `usage: aspire-wg <command>

  init intermediate --endpoint host:port [--subnet CIDR]
  relay create <label> | list | delete <id>                     (relay)
  invite [--relay-id ID] --role server|consumer [--ttl 15m] [--url http://host:51821]
  serve [--listen :51821]            (relay: the VPN, the port mappings and enrolment)
  agent --allow-user NAME|UID [--socket PATH]
                                     (relay: let one local user manage relays of its own)
  join <token> --relay URL --name NAME [--relay-key KEY] [--mode server|consumer]
  join LINK-OR-CODE --relay-api URL [--name NAME]
  join --relay-api URL --relay ID --mode server|consumer [--name NAME]
  login --relay-api URL
  renew --relay-api URL              (consumer: start this machine's hour of access again)
                                     (on an enrolled machine, join adds the invite's relay;
                                     stop expose or connect first)
  expose [--relay-id ID] [--apphost PATH] [--share ID=APPHOST]... [--interval 5s]
                                     (server: share the running AppHost's endpoints)
  connect [--interval 5s]            (consumer: open what is shared with you on 127.0.0.1)
  revoke [--relay-id ID] <name>      (relay)
  activate [--relay-id ID] <name>    (relay: renew a consumer's access)
  status
  register-links [--remove]          (have this user's desktop open aspire-wg:// join links)
  open aspire-wg://join?relay-api=URL#CODE
                                     (what such a link runs: asks, then joins as a consumer)
  --reset                            (delete this machine's configuration)

No command needs root. The configuration is in $ASPIRE_WG_DIR, by default
~/.config/aspire-wg.`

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
	case "connect":
		return cmdConnect(ctx, env, args[1:])
	case "status":
		return cmdStatus(env)
	case "open":
		return cmdOpen(ctx, env, args[1:])
	case "register-links":
		return cmdRegisterLinks(env, args[1:])
	case "up", "down":
		return fmt.Errorf("%s: there is no network interface any more: serve, expose and connect each run the tunnel while they run", args[0])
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
	priv, pub, err := wgkey.Generate(env.Rand)
	if err != nil {
		return err
	}
	n := wgconf.Network{Subnet: prefix.Masked(), Endpoint: *endpoint, ListenPort: listen, RelayKey: pub}
	nb, _ := json.MarshalIndent(n, "", "  ")
	for f, data := range map[string][]byte{
		"private.key":  []byte(priv + "\n"),
		"network.json": nb,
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
	fmt.Fprintf(env.Out, "relay initialised; public key %s\nstart it with: aspire-wg serve\n", pub)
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

// ServeHandler is the enrolment protocol of this relay host. A running serve
// notices the changes by itself.
func ServeHandler(env Env) (http.Handler, error) {
	n, err := loadNetwork(env)
	if err != nil {
		return nil, err
	}
	s, err := openStore(env, n)
	if err != nil {
		return nil, err
	}
	return env.enrolHandler(s, n, func() error { return nil }), nil
}

func (e Env) enrolHandler(s *relay.Store, n wgconf.Network, onChange func() error) http.Handler {
	return enroll.Handler(s, n, onChange, func(a netip.Addr) {
		if err := s.StartSession(a); err != nil {
			fmt.Fprintf(e.Out, "warning: %s joined without access: %v; grant it with `aspire-wg activate`\n", a, err)
		}
	})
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
	return nil // a running serve applies it within a second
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
		if err := s.StartSession(m.Address); err != nil {
			return fmt.Errorf("activate: could not start the session: %w", err)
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
	priv, pub, err := wgkey.Generate(env.Rand)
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
	fmt.Fprintf(env.Out, "joined relay %s\n", resp.RelayID)
	fmt.Fprintf(env.Out, "joined as %s (%s) with address %s\n%s\n", *name, resp.Role, addr, nextStep(resp.Role))
	return nil
}

// nextStep says what a machine does with its new role.
func nextStep(role wgconf.Role) string {
	if role == wgconf.RoleServer {
		return "share your running AppHost with: aspire-wg expose"
	}
	return "open what is shared with you with: aspire-wg connect"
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
