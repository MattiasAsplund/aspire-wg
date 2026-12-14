package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"

	"aspirewg/internal/enroll"
	"aspirewg/internal/wgconf"
)

// joinAnother adds an enrolled machine to another relay. The key and the
// configuration stay as they are. The request goes through the tunnel, which is
// how the relay knows which machine is asking.
func (e Env) joinAnother(ctx context.Context, enrolURL, pin string, req enroll.MembershipRequest) error {
	c, err := e.readClient()
	if err != nil {
		return fmt.Errorf("join: %w", err)
	}
	// Do not hand one relay host's invite to another.
	if pin != "" && pin != c.relayKey {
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
	tn, stop, err := e.startClient(c)
	if err != nil {
		return fmt.Errorf("join: %w\nthe invite has not been used: stop aspire-wg expose or connect, join, and start it again", err)
	}
	defer stop()
	resp, err := add(enroll.Via(ctx, through(tn)), "http://"+net.JoinHostPort(wgconf.RelayAddr(c.address).String(), port), req)
	if err != nil {
		var unreachable *url.Error
		if errors.As(err, &unreachable) {
			return fmt.Errorf("join: cannot reach the relay through the tunnel (is `aspire-wg serve` running on the relay host?): %w", err)
		}
		return err
	}
	fmt.Fprintf(e.Out, "joined relay %s\njoined as %s (%s); the tunnel is unchanged\n%s\n", resp.RelayID, req.Name, resp.Role, nextStep(resp.Role))
	return nil
}
