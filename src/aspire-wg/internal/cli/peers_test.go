package cli

import (
	"net/netip"
	"slices"
	"testing"

	"aspirewg/internal/tunnel"
	"aspirewg/internal/wgconf"
)

// A device in two relays is one peer, restricted to its own single address.
func TestEachDeviceIsOnePeerWithOnlyItsOwnAddress(t *testing.T) {
	d := wgconf.Peer{PublicKey: "K", Address: netip.MustParseAddr("10.88.0.2")}
	got := devicePeers([]wgconf.Member{{RelayID: "a", Peer: d}, {RelayID: "b", Peer: d}})
	if len(got) != 1 || got[0].PublicKey != "K" || got[0].Allowed != netip.MustParsePrefix("10.88.0.2/32") || got[0].Endpoint != "" {
		t.Fatalf("%+v", got)
	}
}

// An address freed and given to a new device within a round belongs to the new
// key alone.
func TestALingeringPeerNeverKeepsAReusedAddress(t *testing.T) {
	at := func(key, a string) tunnel.Peer {
		return tunnel.Peer{PublicKey: key, Allowed: netip.MustParsePrefix(a + "/32")}
	}
	got := withLingering([]tunnel.Peer{at("NEW", "10.88.0.2")}, []tunnel.Peer{at("OLD", "10.88.0.2"), at("GONE", "10.88.0.3")})
	if want := []tunnel.Peer{at("NEW", "10.88.0.2"), at("GONE", "10.88.0.3")}; !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
}
