package wgconf

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
)

func addr(n int) netip.Addr { return netip.AddrFrom4([4]byte{10, 88, 0, byte(n)}) }

func member(relay string, role Role, n int, ports ...int) Member {
	return Member{RelayID: relay, Peer: Peer{Role: role, Address: addr(n), Ports: ports}}
}

func grant(consumer, server, port int) Grant {
	return Grant{Consumer: addr(consumer), Server: addr(server), Port: port}
}

func TestAccessConnectsConsumersToTheAnnouncedPortsOfServersInTheirRelay(t *testing.T) {
	got := Access([]Member{
		member("a", RoleConsumer, 3),
		member("a", RoleServer, 2, 5001, 5000),
		member("b", RoleServer, 4, 6000),
		member("b", RoleConsumer, 5),
	})
	want := []Grant{grant(3, 2, 5000), grant(3, 2, 5001), grant(5, 4, 6000)}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

// A developer's machine serves several relays, with other ports in each.
func TestAccessUsesThePortsAnnouncedForThatRelay(t *testing.T) {
	got := Access([]Member{
		member("a", RoleServer, 2, 5000),
		member("b", RoleServer, 2, 6000),
		member("a", RoleConsumer, 3),
		member("b", RoleConsumer, 4),
	})
	want := []Grant{grant(3, 2, 5000), grant(4, 2, 6000)}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

func TestAccessListsAGrantOnceWhenTwoRelaysJustifyIt(t *testing.T) {
	got := Access([]Member{
		member("a", RoleServer, 2, 5000, 5000),
		member("a", RoleConsumer, 3),
		member("b", RoleServer, 2, 5000),
		member("b", RoleConsumer, 3),
	})
	if want := []Grant{grant(3, 2, 5000)}; !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

// Bad input must never grant anything.
func TestAccessIgnoresMalformedMembers(t *testing.T) {
	v6 := Member{RelayID: "a", Peer: Peer{Role: RoleConsumer, Address: netip.MustParseAddr("fd00::3")}}
	noAddr := Member{RelayID: "a", Peer: Peer{Role: RoleConsumer}}
	for name, members := range map[string][]Member{
		"no relay":     {member("", RoleServer, 2, 80), member("", RoleConsumer, 3)},
		"unknown role": {member("a", RoleServer, 2, 80), member("a", Role("admin"), 3)},
		"no address":   {member("a", RoleServer, 2, 80), noAddr},
		"IPv6":         {member("a", RoleServer, 2, 80), v6},
		"bad ports":    {member("a", RoleServer, 2, 0, -1, 65536), member("a", RoleConsumer, 3)},
		"nobody":       nil,
	} {
		if got := Access(members); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The isolation property, checked on many random memberships: for every pair of
// devices and every port, a grant exists exactly when one relay holds both, the
// one as consumer and the other as server announcing that port.
func TestAccessIsGrantedOnlyWhenOneRelayJustifiesIt(t *testing.T) {
	const devices, relays, ports = 6, 4, 4
	rnd := rand.New(rand.NewPCG(1, 2)) // fixed seed: the same cases every run
	total := 0
	for round := range 500 {
		var members []Member
		for r := range relays {
			for d := range devices {
				role := []Role{RoleConsumer, RoleServer, ""}[rnd.IntN(3)]
				if role == "" {
					continue // not a member of this relay
				}
				var announced []int
				for p := range ports {
					if role == RoleServer && rnd.IntN(3) == 0 {
						announced = append(announced, 5000+p)
					}
				}
				members = append(members, member(fmt.Sprint(r), role, d+2, announced...))
			}
		}
		got := Access(members)
		total += len(got)
		for c := range devices {
			for s := range devices {
				for p := range ports {
					g := grant(c+2, s+2, 5000+p)
					justified := false
					for _, x := range members {
						for _, y := range members {
							justified = justified || x.RelayID == y.RelayID &&
								x.Role == RoleConsumer && x.Address == g.Consumer &&
								y.Role == RoleServer && y.Address == g.Server && slices.Contains(y.Ports, g.Port)
						}
					}
					if slices.Contains(got, g) != justified {
						t.Fatalf("round %d: grant %v: justified=%v\nmembers %+v", round, g, justified, members)
					}
				}
			}
		}
	}
	if total == 0 {
		t.Fatal("no grants at all: the random cases test nothing")
	}
}
