package relay

import (
	"errors"
	"slices"
	"testing"
	"time"

	"aspirewg/internal/wgconf"
)

// serverInTwo returns a device that is a server in relays a and b.
func serverInTwo(t *testing.T, s *Store) (dev Member, a, b string) {
	t.Helper()
	a, b = newRelay(t, s, "a"), newRelay(t, s, "b")
	dev = join(t, s, a, wgconf.RoleServer, "laptop", 1)
	tok, _ := s.Invite(b, wgconf.RoleServer, time.Hour)
	if _, err := s.AddMembership(tok, dev.Address, "laptop", ""); err != nil {
		t.Fatal(err)
	}
	return dev, a, b
}

func TestPortsAreAnnouncedPerRelay(t *testing.T) {
	s, _, _ := newStore(t)
	dev, a, b := serverInTwo(t, s)
	if _, err := s.SetPorts(dev.Address, a, []int{5000}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetPorts(dev.Address, b, []int{6000}); err != nil {
		t.Fatal(err)
	}
	if got := s.Members(a)[0].Ports; !slices.Equal(got, []int{5000}) {
		t.Errorf("a: %v", got)
	}
	if got := s.Members(b)[0].Ports; !slices.Equal(got, []int{6000}) {
		t.Errorf("b: %v", got)
	}
}

func TestPortsNeedARelayOnlyWhenTheDeviceServesSeveral(t *testing.T) {
	s, _, _ := newStore(t)
	dev, a, _ := serverInTwo(t, s)
	if _, err := s.SetPorts(dev.Address, "", []int{80}); !errors.Is(err, ErrAmbiguousRelay) {
		t.Errorf("two relays: %v", err)
	}
	one := join(t, s, a, wgconf.RoleServer, "desktop", 2)
	if changed, err := s.SetPorts(one.Address, "", []int{80}); err != nil || !changed {
		t.Errorf("one relay: changed=%v err=%v", changed, err)
	}
}

func TestPortsAreRefusedForARelayTheDeviceDoesNotServe(t *testing.T) {
	s, _, _ := newStore(t)
	a, b := newRelay(t, s, "a"), newRelay(t, s, "b")
	srv := join(t, s, a, wgconf.RoleServer, "laptop", 1)
	join(t, s, b, wgconf.RoleServer, "other", 2)
	tok, _ := s.Invite(b, wgconf.RoleConsumer, time.Hour)
	s.AddMembership(tok, srv.Address, "visitor", "") // a consumer in b
	for name, relayID := range map[string]string{"consumer there": b, "no such relay": "nope"} {
		if _, err := s.SetPorts(srv.Address, relayID, []int{80}); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, m := range s.Members(b) {
		if len(m.Ports) != 0 {
			t.Errorf("a refused announcement changed state: %+v", m)
		}
	}
}
