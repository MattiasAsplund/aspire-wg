package relay

import (
	"errors"
	"os"
	"slices"
	"testing"

	"aspirewg/internal/wgconf"
)

func TestStoredMembershipsCompileToIsolatedAccess(t *testing.T) {
	s, _, path := newStore(t)
	a, b := newRelay(t, s, "a"), newRelay(t, s, "b")
	srvA := join(t, s, a, wgconf.RoleServer, "dev", 1)
	conA := join(t, s, a, wgconf.RoleConsumer, "biz", 2)
	srvB := join(t, s, b, wgconf.RoleServer, "dev", 3)
	conB := join(t, s, b, wgconf.RoleConsumer, "biz", 4)
	s.SetPorts(srvA.Address, a, []int{5000})
	s.SetPorts(srvB.Address, b, []int{6000})

	var members []Member
	if err := s.WithMembers(func(m []Member) error { members = m; return nil }); err != nil {
		t.Fatal(err)
	}
	want := []wgconf.Grant{
		{Consumer: conA.Address, Server: srvA.Address, Port: 5000},
		{Consumer: conB.Address, Server: srvB.Address, Port: 6000},
	}
	if got := wgconf.Access(members); !slices.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}

	boom := errors.New("boom")
	if err := s.WithMembers(func([]Member) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("the callback's error is lost: %v", err)
	}

	// An unreadable state must be reported, not passed off as "no members".
	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	if err := s.WithMembers(func([]Member) error { called = true; return nil }); err == nil || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
}
