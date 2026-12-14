package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"aspirewg/internal/gateway"
	"aspirewg/internal/wgconf"
)

// cmdConnect opens a port on 127.0.0.1 for every port shared with this
// consumer, following what the relay lists, until ctx is cancelled.
func cmdConnect(ctx context.Context, env Env, args []string) error {
	fs := newFlags("connect")
	interval := fs.Duration("interval", 5*time.Second, "how often to look for changed ports")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errors.New("usage: connect [--interval 5s]")
	}
	if *interval <= 0 {
		return errors.New("connect: --interval must be positive")
	}
	client, err := env.readClient()
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	tn, stop, err := env.startClient(client)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer stop()
	relay := client.relayAt()
	local := gateway.NewLocal(func(ctx context.Context) (net.Conn, error) { return tn.DialContext(ctx, relay) })
	defer local.Close()
	httpClient := through(tn)

	var lastReport, lastWarning string
	for {
		listing, err := gateway.Fetch(ctx, httpClient, "http://"+relay.String())
		if err != nil {
			if w := err.Error(); w != lastWarning && ctx.Err() == nil {
				fmt.Fprintf(env.Out, "warning: could not ask the relay what is shared (keeping the open ports): %v\n", err)
				lastWarning = w
			}
		} else {
			lastWarning = ""
			if r := describeForwards(listing, local.Sync(listing.Mappings)); r != lastReport {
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

func describeForwards(l gateway.Listing, forwards []gateway.Forwarded) string {
	var b strings.Builder
	if len(forwards) == 0 && len(l.Resources) == 0 {
		b.WriteString("nothing is shared with you at the moment\n")
	} else {
		b.WriteString("open on this machine:\n")
	}
	described := describeResources(&b, l.Resources, forwards)
	for _, f := range forwards {
		server := wgconf.CleanText(f.Server)
		switch {
		case described[netip.AddrPortFrom(f.Address, uint16(f.Port))]:
		case f.Err != nil:
			fmt.Fprintf(&b, "  %s:%d NOT opened: %v\n", server, f.Port, f.Err)
		default:
			fmt.Fprintf(&b, "  http://%s  ->  %s:%d\n", f.Local, server, f.Port)
		}
	}
	if l.SessionSeconds <= 0 {
		b.WriteString("your access has run out: connections are refused until you renew it (aspire-wg renew --relay-api URL)\n" +
			"or the relay's operator runs `aspire-wg activate`\n")
	}
	return b.String()
}

// describeResources writes a table of each server's resources, with a link
// that a terminal can open for every endpoint. It returns the ports it covered.
// The strings come from another machine, so they are cleaned before printing.
func describeResources(b *strings.Builder, resources []gateway.Shared, forwards []gateway.Forwarded) map[netip.AddrPort]bool {
	byTarget := map[netip.AddrPort]gateway.Forwarded{}
	for _, f := range forwards {
		byTarget[netip.AddrPortFrom(f.Address, uint16(f.Port))] = f
	}
	covered := map[netip.AddrPort]bool{}
	var servers []netip.Addr
	for _, r := range resources {
		if !slices.Contains(servers, r.Address) {
			servers = append(servers, r.Address)
		}
	}
	for _, server := range servers {
		rows := [][4]string{{"NAME", "TYPE", "STATE", "LINK"}}
		name := ""
		for _, r := range resources {
			if r.Address != server {
				continue
			}
			name = wgconf.CleanText(r.Server)
			var links []string
			for _, e := range r.Endpoints {
				target := netip.AddrPortFrom(server, uint16(e.Port))
				f, ok := byTarget[target]
				if !ok {
					continue
				}
				covered[target] = true
				links = append(links, fmt.Sprintf("%s  ->  %s:%d", link(f, e.Scheme), wgconf.CleanText(r.Server), e.Port))
			}
			if len(links) == 0 {
				links = []string{"-"}
			}
			for _, l := range links {
				rows = append(rows, [4]string{wgconf.CleanText(r.Name), wgconf.CleanText(r.Type), wgconf.CleanText(r.State), l})
			}
		}
		var width [3]int
		for _, row := range rows {
			for i := range width {
				width[i] = max(width[i], utf8.RuneCountInString(row[i]))
			}
		}
		fmt.Fprintf(b, "server %s:\n", name)
		for _, row := range rows {
			fmt.Fprintf(b, "  %-*s  %-*s  %-*s  %s\n", width[0], row[0], width[1], row[1], width[2], row[2], row[3])
		}
	}
	return covered
}

// link is the address to open for a forwarded port. A certificate of the
// server's is issued for localhost, so https uses that name.
func link(f gateway.Forwarded, scheme string) string {
	switch {
	case f.Err != nil:
		return "NOT opened: " + f.Err.Error()
	case scheme == "https":
		return fmt.Sprintf("https://localhost:%d", f.Local.Port())
	}
	return "http://" + f.Local.String()
}
