package cli

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

// relayHost opens the state of the relay host this command runs on.
func relayHost(env Env) (*relay.Store, error) {
	n, err := loadNetwork(env)
	if err != nil {
		return nil, err
	}
	return openStore(env, n)
}

// chooseRelay returns the relay a command acts on: the one named, or the only
// one there is. It never picks between several, which could hand access to the
// wrong one.
func chooseRelay(s *relay.Store, id string) (string, error) {
	relays := s.Relays()
	switch {
	case id != "":
		if !slices.ContainsFunc(relays, func(r relay.Relay) bool { return r.ID == id }) {
			return "", fmt.Errorf("no relay with ID %q (see `aspire-wg relay list`)", id)
		}
		return id, nil
	case len(relays) == 0:
		return s.DefaultRelay()
	case len(relays) == 1:
		return relays[0].ID, nil
	}
	return "", errors.New("there are several relays: name one with --relay-id (see `aspire-wg relay list`)")
}

const relayUsage = "usage: relay create <label> | list | delete <id>"

func cmdRelay(env Env, args []string) error {
	if len(args) == 0 {
		return errors.New(relayUsage)
	}
	s, err := relayHost(env)
	if err != nil {
		return err
	}
	switch {
	case args[0] == "create" && len(args) == 2:
		r, err := s.CreateRelay(args[1])
		if err != nil {
			return fmt.Errorf("relay create: the label must be 1 to 64 characters on one line: %w", err)
		}
		fmt.Fprintf(env.Out, "created relay %s\ninvite its members with: aspire-wg invite --relay-id %s --role server|consumer\n", r.ID, r.ID)
		return nil
	case args[0] == "list" && len(args) == 1:
		for _, r := range s.Relays() {
			mark := ""
			if r.Managed {
				mark = "  (agent)"
			}
			fmt.Fprintf(env.Out, "%s  %s%s\n%s", r.ID, r.Label, mark, describeMembers(s.Members(r.ID)))
		}
		return nil
	case args[0] == "delete" && len(args) == 2:
		if err := s.DeleteRelay(args[1]); err != nil {
			if errors.Is(err, relay.ErrNotFound) {
				return fmt.Errorf("no relay with ID %q (see `aspire-wg relay list`)", args[1])
			}
			return err
		}
		return nil // a running serve applies it within a second
	}
	return errors.New(relayUsage)
}

func describeMembers(members []relay.Member) string {
	var b strings.Builder
	for _, m := range members {
		fmt.Fprintf(&b, "  %s (%s) %s", m.Name, m.Role, m.Address)
		if m.Role == wgconf.RoleServer && len(m.Ports) > 0 {
			ports := make([]string, len(m.Ports))
			for i, p := range m.Ports {
				ports[i] = strconv.Itoa(p)
			}
			fmt.Fprintf(&b, "  ports %s", strings.Join(ports, ","))
		}
		b.WriteString("\n")
	}
	return b.String()
}
