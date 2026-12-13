package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"aspirewg/internal/relayapi"
	"aspirewg/internal/wgconf"
)

// signInTime is how long a person has to sign in.
const signInTime = 5 * time.Minute

// deviceName is what a relay accepts.
var deviceName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// usesRelayAPI reports whether join goes through the relay API, not an invite.
func usesRelayAPI(args []string) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		return strings.HasPrefix(a, "-") && name == "relay-api"
	})
}

func (e Env) signIn(ctx context.Context, api *relayapi.Client) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, signInTime)
	defer cancel()
	return api.SignIn(ctx, func(page string) {
		fmt.Fprintf(e.Out, "sign in with FolkID in a browser on this machine:\n  %s\n", page)
		if e.OpenBrowser != nil {
			e.OpenBrowser(page)
		}
	})
}

func cmdLogin(ctx context.Context, env Env, args []string) error {
	fs := newFlags("login")
	address := fs.String("relay-api", "", "address of the relay API")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *address == "" || fs.NArg() > 0 {
		return errors.New("usage: login --relay-api URL")
	}
	api, err := relayapi.New(*address, nil)
	if err != nil {
		return err
	}
	token, err := env.signIn(ctx, api)
	if err != nil {
		return err
	}
	me, err := api.Me(ctx, token)
	if err != nil {
		return err
	}
	list, err := api.Relays(ctx, token)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Out, "signed in as %q\n", me.Name)
	if len(list) == 0 {
		fmt.Fprintln(env.Out, "no relays yet")
	}
	for _, r := range list {
		fmt.Fprintf(env.Out, "%s  %-6s  %q\n", r.ID, r.Role, r.Label)
	}
	return nil
}

func cmdRenew(ctx context.Context, env Env, args []string) error {
	fs := newFlags("renew")
	address := fs.String("relay-api", "", "address of the relay API")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *address == "" || fs.NArg() > 0 {
		return errors.New("usage: renew --relay-api URL")
	}
	api, err := relayapi.New(*address, nil)
	if err != nil {
		return err
	}
	tunnel, err := env.currentTunnel()
	if err != nil {
		return err
	}
	if !tunnel.enrolled {
		return errors.New("renew: this machine has not joined a relay")
	}
	out, err := env.Runner.Run(tunnel.private, "wg", "pubkey")
	if err != nil {
		return err
	}
	pub := strings.TrimSpace(out)
	token, err := env.signIn(ctx, api)
	if err != nil {
		return err
	}
	devices, err := api.Devices(ctx, token)
	if err != nil {
		return err
	}
	for _, d := range devices {
		if d.PublicKey != pub {
			continue
		}
		if err := api.Renew(ctx, token, d.ID); err != nil {
			return err
		}
		fmt.Fprintf(env.Out, "access renewed for %q\n", d.Name)
		return nil
	}
	return errors.New("renew: this machine is not one of your devices: join again")
}

const joinAPIUsage = `usage: join LINK-OR-CODE --relay-api URL [--name NAME]              (a relay you were invited to)
       join --relay-api URL --relay ID --mode server|consumer [--name NAME]   (a relay of your own)`

// joinAPI enrols this machine through the relay API, signed in as a person.
func joinAPI(ctx context.Context, env Env, args []string) error {
	// The code may come before or after the flags.
	var codes []string
	fs := newFlags("join")
	address := fs.String("relay-api", "", "address of the relay API")
	own := fs.String("relay", "", "ID of a relay of your own")
	mode := fs.String("mode", "", "server or consumer")
	name := fs.String("name", "", "name of this machine")
	for {
		if err := fs.Parse(args); err != nil {
			return fmt.Errorf("%w\n%s", err, joinAPIUsage)
		}
		if fs.NArg() == 0 {
			break
		}
		codes, args = append(codes, fs.Arg(0)), fs.Args()[1:]
	}
	switch {
	case len(codes) == 1 && *own == "" && (*mode == "" || *mode == string(wgconf.RoleConsumer)):
		*mode = string(wgconf.RoleConsumer)
	case len(codes) == 0 && (*mode == string(wgconf.RoleServer) || *mode == string(wgconf.RoleConsumer)) && *own != "":
	default:
		return errors.New(joinAPIUsage)
	}
	if *name == "" {
		*name, _ = os.Hostname()
	}
	if !deviceName.MatchString(*name) {
		return fmt.Errorf("join: %q is not a device name (letters, digits, . _ -): pass --name", *name)
	}
	api, err := relayapi.New(*address, nil)
	if err != nil {
		return err
	}
	// Everything that can be refused is, before anyone is asked to sign in.
	tunnel, err := env.currentTunnel()
	if err != nil {
		return err
	}
	priv, pub := tunnel.private, ""
	var local []LocalNetwork
	if !tunnel.enrolled {
		// An enrolled machine keeps its tunnel, which is on the VPN subnet.
		if local, err = env.localNetworks(); err != nil {
			return err
		}
	}
	if tunnel.enrolled {
		out, err := env.Runner.Run(priv, "wg", "pubkey")
		if err != nil {
			return err
		}
		pub = strings.TrimSpace(out)
	} else if priv, pub, err = env.genKeys(); err != nil {
		return err
	}

	token, err := env.signIn(ctx, api)
	if err != nil {
		return err
	}
	relayID := *own
	if len(codes) == 1 {
		// A link carries its code after the #, where browsers keep it to themselves.
		code := codes[0]
		if _, fragment, found := strings.Cut(code, "#"); found {
			code = fragment
		}
		joined, err := api.Join(ctx, token, code)
		if err != nil {
			return err
		}
		relayID = joined.ID
		fmt.Fprintf(env.Out, "you are in the relay %q\n", joined.Label)
	}
	got, err := api.Enrol(ctx, token, relayID, pub, *name, *mode)
	if err != nil {
		return err
	}
	return env.writeEnrolment(tunnel, priv, *mode, *name, local, got)
}

type tunnel struct {
	enrolled bool
	private  string
	address  netip.Prefix
	relayKey string
}

// currentTunnel reads this machine's configuration, if it is a client's.
func (e Env) currentTunnel() (tunnel, error) {
	if exists(e.path("network.json")) {
		return tunnel{}, errors.New("join: this machine is the relay host; join from a server or consumer")
	}
	path := e.path(iface + ".conf")
	if !exists(path) {
		return tunnel{}, nil
	}
	refuse := fmt.Errorf("join: %s already exists and is not an aspire-wg client configuration; refusing to overwrite it", path)
	conf, err := os.ReadFile(path)
	if err != nil {
		return tunnel{}, fmt.Errorf("join: this machine is already enrolled, but its configuration cannot be read: %w", err)
	}
	t := tunnel{enrolled: true}
	if t.address, err = wgconf.ParsePrefix(string(conf)); err != nil {
		return tunnel{}, refuse
	}
	if t.relayKey, err = wgconf.ParseRelayKey(string(conf)); err != nil {
		return tunnel{}, refuse
	}
	private, err := os.ReadFile(e.path("private.key"))
	if err != nil {
		return tunnel{}, refuse
	}
	t.private = strings.TrimSpace(string(private))
	return t, nil
}

func (e Env) writeEnrolment(t tunnel, priv, mode, name string, local []LocalNetwork, got relayapi.Enrolment) error {
	if got.Role != mode {
		return fmt.Errorf("join: asked to be a %s, answered %q; not writing configuration", mode, got.Role)
	}
	addr, err := netip.ParseAddr(got.Address)
	if err != nil {
		return err
	}
	subnet, err := netip.ParsePrefix(got.Subnet)
	if err != nil {
		return err
	}
	prefix := netip.PrefixFrom(addr, subnet.Bits())
	if t.enrolled {
		if got.RelayPublicKey != t.relayKey || addr != t.address.Addr() {
			return errors.New("join: this machine is enrolled with another relay host; its configuration is unchanged")
		}
	} else {
		if err := checkSubnet(subnet, local); err != nil {
			return fmt.Errorf("join: %w\nthe relay has registered this machine as %q: remove that device in the relay service, then remove that network and join again", err, name)
		}
		if err := os.MkdirAll(e.Dir, 0o700); err != nil {
			return err
		}
		if err := writeFile(e.path("private.key"), []byte(priv+"\n")); err != nil {
			return err
		}
		n := wgconf.Network{Subnet: subnet, Endpoint: got.Endpoint, RelayKey: got.RelayPublicKey}
		if err := writeFile(e.path(iface+".conf"), []byte(wgconf.RenderClient(priv, addr, n))); err != nil {
			return err
		}
	}
	// Only servers run expose, so only they publish their address.
	if mode == string(wgconf.RoleServer) {
		if err := e.publishAddress(prefix); err != nil {
			return err
		}
	}
	fmt.Fprintf(e.Out, "joined relay %s as %s with address %s\n", got.RelayID, mode, addr)
	if t.enrolled {
		fmt.Fprintln(e.Out, "the tunnel is unchanged")
	} else {
		fmt.Fprintln(e.Out, "bring the tunnel up with: aspire-wg up")
	}
	return nil
}
