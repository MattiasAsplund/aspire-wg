package relay

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"aspirewg/internal/wgconf"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func sessionStore(t *testing.T) (*Store, *clock, netip.Addr, string) {
	t.Helper()
	c := &clock{time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := New(path, netip.MustParsePrefix("10.88.0.0/24"), c.now, &counterReader{})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := s.DefaultRelay()
	tok, _ := s.Invite(id, wgconf.RoleConsumer, time.Hour)
	m, err := s.Redeem(tok, "biz", key(1))
	if err != nil {
		t.Fatal(err)
	}
	return s, c, m.Address, path
}

func left(t *testing.T, s *Store, a netip.Addr) time.Duration {
	t.Helper()
	all, err := s.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	return all[a]
}

func TestAMemberHasNoSessionUntilOneIsStarted(t *testing.T) {
	s, _, a, _ := sessionStore(t)
	if got := left(t, s, a); got != 0 {
		t.Fatalf("%v", got)
	}
	if err := s.StartSession(a); err != nil {
		t.Fatal(err)
	}
	if got := left(t, s, a); got != SessionTimeout {
		t.Fatalf("%v", got)
	}
}

func TestSessionsAreSharedThroughTheStateFile(t *testing.T) {
	s, c, a, path := sessionStore(t)
	s.StartSession(a)
	other, err := New(path, netip.MustParsePrefix("10.88.0.0/24"), c.now, &counterReader{})
	if err != nil {
		t.Fatal(err)
	}
	if got := left(t, other, a); got != SessionTimeout {
		t.Fatalf("%v", got)
	}
}

func TestUseExtendsALiveSessionButRevivesNone(t *testing.T) {
	s, c, a, _ := sessionStore(t)
	s.StartSession(a)
	c.t = c.t.Add(50 * time.Minute)
	if live, err := s.TouchSession(a); !live || err != nil {
		t.Fatalf("%v %v", live, err)
	}
	if got := left(t, s, a); got != SessionTimeout {
		t.Fatalf("not extended: %v", got)
	}
	c.t = c.t.Add(SessionTimeout)
	if got := left(t, s, a); got != 0 {
		t.Fatalf("outlived the hour: %v", got)
	}
	if live, _ := s.TouchSession(a); live || left(t, s, a) != 0 {
		t.Fatal("an expired session was revived")
	}
}

func TestEndingASession(t *testing.T) {
	s, _, a, _ := sessionStore(t)
	s.StartSession(a)
	if err := s.EndSession(a); err != nil {
		t.Fatal(err)
	}
	if got := left(t, s, a); got != 0 {
		t.Fatalf("%v", got)
	}
}

func TestOnlyMembersCanHaveASession(t *testing.T) {
	s, _, _, _ := sessionStore(t)
	stranger := netip.MustParseAddr("10.88.0.99")
	if err := s.StartSession(stranger); err != ErrNotFound {
		t.Fatalf("%v", err)
	}
}

// Whoever is given a freed address next must not inherit its session.
func TestRemovingADeviceEndsItsSession(t *testing.T) {
	s, _, a, _ := sessionStore(t)
	s.StartSession(a)
	id, _ := s.DefaultRelay()
	if err := s.Revoke(id, "biz"); err != nil {
		t.Fatal(err)
	}
	tok, _ := s.Invite(id, wgconf.RoleConsumer, time.Hour)
	m, err := s.Redeem(tok, "next", key(2))
	if err != nil || m.Address != a {
		t.Fatalf("%v %v", m.Address, err)
	}
	if got := left(t, s, a); got != 0 {
		t.Fatalf("inherited %v", got)
	}
}
