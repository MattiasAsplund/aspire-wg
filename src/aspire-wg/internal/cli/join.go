package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"

	"aspirewg/internal/enroll"
	"aspirewg/internal/wgconf"
)

// joinAnother adds an enrolled machine to another relay. The tunnel, its key and
// its configuration stay as they are. The request goes through the tunnel,
// which is how the relay knows which machine is asking.
func (e Env) joinAnother(ctx context.Context, enrolURL, pin string, req enroll.MembershipRequest) error {
	if exists(e.path("network.json")) {
		return errors.New("join: this machine is the relay host; join from a server or consumer")
	}
	path := e.path(iface + ".conf")
	refuse := fmt.Errorf("join: %s already exists and is not an aspire-wg client configuration; refusing to overwrite it", path)
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("join: this machine is already enrolled, but its configuration cannot be read: %w", err)
	}
	prefix, err := wgconf.ParsePrefix(string(b))
	if err != nil || !exists(e.path("private.key")) {
		return refuse
	}
	key, err := wgconf.ParseRelayKey(string(b))
	if err != nil {
		return refuse
	}
	// Do not hand one relay host's invite to another.
	if pin != "" && pin != key {
		return errors.New("join: this machine is enrolled with another relay host (--relay-key differs); nothing was sent")
	}
	// The relay listens on the same port inside the VPN as outside.
	port := strconv.Itoa(enrolPort)
	if enrolURL != "" {
		u, err := url.Parse(enrolURL)
		if err != nil {
			return fmt.Errorf("join: --relay: %w", err)
		}
		if p := u.Port(); p != "" {
			port = p
		}
	}
	add := e.AddMembership
	if add == nil {
		add = enroll.AddMembership
	}
	resp, err := add(ctx, "http://"+net.JoinHostPort(wgconf.RelayAddr(prefix).String(), port), req)
	if err != nil {
		var unreachable *url.Error
		if errors.As(err, &unreachable) {
			return fmt.Errorf("join: cannot reach the relay through the tunnel (bring it up with `aspire-wg up`): %w", err)
		}
		return err
	}
	// A machine that was only a consumer now needs its address for expose.
	if resp.Role == wgconf.RoleServer {
		if err := e.publishAddress(prefix); err != nil {
			return err
		}
	}
	fmt.Fprintf(e.Out, "joined relay %s\njoined as %s (%s); the tunnel is unchanged\n", resp.RelayID, req.Name, resp.Role)
	return nil
}
