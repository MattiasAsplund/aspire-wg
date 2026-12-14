// Command probe is a hostile client for the end-to-end tests. With the key of
// an enrolled machine it brings up a tunnel of its own, as anyone who has the
// key can, and tries what aspire-wg never would. For the test only.
//
//	probe DIR TARGET...
//
// A target is "connect:ADDR:PORT" (ask the relay to map it) or
// "dial:ADDR:PORT" (open it directly through the tunnel). For each it prints
// "TARGET open" or "TARGET refused".
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"aspirewg/internal/gateway"
	"aspirewg/internal/tunnel"
	"aspirewg/internal/wgconf"
)

func read(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func main() {
	if len(os.Args) < 3 {
		log.Fatal("usage: probe DIR TARGET...")
	}
	conf := read(filepath.Join(os.Args[1], "wg0.conf"))
	prefix, err := wgconf.ParsePrefix(conf)
	if err != nil {
		log.Fatal(err)
	}
	key, _ := wgconf.ParseRelayKey(conf)
	endpoint, _ := wgconf.ParseEndpoint(conf)
	// Claim to route everything, not just the VPN.
	t, err := tunnel.Start(tunnel.Config{
		PrivateKey: read(filepath.Join(os.Args[1], "private.key")), Address: prefix.Addr(),
		Peers: []tunnel.Peer{{PublicKey: key, Allowed: netip.MustParsePrefix("0.0.0.0/0"), Endpoint: endpoint, Keepalive: time.Second}},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer t.Close()
	relay := netip.AddrPortFrom(wgconf.RelayAddr(prefix), wgconf.DefaultEnrolPort)
	toRelay := func(ctx context.Context) (net.Conn, error) { return t.DialContext(ctx, relay) }

	// The relay must answer at all, or "refused" would mean nothing.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	c, err := toRelay(ctx)
	cancel()
	if err != nil {
		log.Fatalf("cannot reach the relay: %v", err)
	}
	c.Close()

	for _, target := range os.Args[2:] {
		how, address, _ := strings.Cut(target, ":")
		to, err := netip.ParseAddrPort(address)
		if err != nil {
			log.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		var conn net.Conn
		switch how {
		case "connect":
			conn, err = gateway.Connect(ctx, toRelay, to)
		case "dial":
			conn, err = t.DialContext(ctx, to)
		default:
			log.Fatalf("unknown target %q", target)
		}
		cancel()
		if err != nil {
			fmt.Println(target, "refused")
			continue
		}
		conn.Close()
		fmt.Println(target, "open")
	}
}
