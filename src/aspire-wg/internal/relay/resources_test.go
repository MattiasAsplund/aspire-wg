package relay

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"aspirewg/internal/wgconf"
)

func TestResourcesAreStoredWithTheAnnouncedPorts(t *testing.T) {
	s, _, _ := newStore(t)
	a := newRelay(t, s, "a")
	dev := join(t, s, a, wgconf.RoleServer, "laptop", 1)
	web := []wgconf.Resource{{Name: "web", Type: "Executable", State: "Running", Endpoints: []wgconf.Endpoint{{Port: 5000, Scheme: "http"}}}}
	if changed, err := s.SetShared(dev.Address, a, []int{5000}, web); err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if got := s.Members(a)[0].Resources; !reflect.DeepEqual(got, web) {
		t.Errorf("stored %+v", got)
	}
	// A change of state alone is a change.
	stopped := []wgconf.Resource{{Name: "web", State: "Finished"}}
	if changed, err := s.SetShared(dev.Address, a, []int{5000}, stopped); err != nil || !changed {
		t.Errorf("state change: changed=%v err=%v", changed, err)
	}
	if changed, _ := s.SetShared(dev.Address, a, []int{5000}, stopped); changed {
		t.Error("the same again is no change")
	}
}

func TestResourcesThatCouldHarmAreRefused(t *testing.T) {
	s, _, _ := newStore(t)
	a := newRelay(t, s, "a")
	dev := join(t, s, a, wgconf.RoleServer, "laptop", 1)
	long := strings.Repeat("x", 65)
	for name, r := range map[string][]wgconf.Resource{
		"no name":         {{Name: ""}},
		"escape in name":  {{Name: "a\x1b[2J"}},
		"escape in state": {{Name: "a", State: "\n"}},
		"long type":       {{Name: "a", Type: long}},
		"bad scheme":      {{Name: "a", Endpoints: []wgconf.Endpoint{{Port: 80, Scheme: "file"}}}},
		"bad port":        {{Name: "a", Endpoints: []wgconf.Endpoint{{Port: 70000, Scheme: "http"}}}},
		"too many":        make([]wgconf.Resource, wgconf.MaxResources+1),
		"too many ports":  {{Name: "a", Endpoints: make([]wgconf.Endpoint, wgconf.MaxEndpoints+1)}},
	} {
		if _, err := s.SetShared(dev.Address, a, []int{5000}, r); !errors.Is(err, ErrInvalidPorts) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if m := s.Members(a)[0]; m.Ports != nil || m.Resources != nil {
		t.Errorf("a refused announcement was stored: %+v", m)
	}
}
