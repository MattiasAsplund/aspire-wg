package relay

import (
	"errors"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/wgconf"
)

func newRelay(t *testing.T, s *Store, label string) string {
	t.Helper()
	r, err := s.CreateRelay(label)
	if err != nil {
		t.Fatal(err)
	}
	return r.ID
}

// home is the relay used by everything that does not name one.
func home(t *testing.T, s *Store) string {
	t.Helper()
	id, err := s.DefaultRelay()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func join(t *testing.T, s *Store, relayID string, role wgconf.Role, name string, k byte) Member {
	t.Helper()
	tok, err := s.Invite(relayID, role, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.Redeem(tok, name, key(k))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

var uuidRE = `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`

func TestCreateRelayGivesEachRelayItsOwnUUID(t *testing.T) {
	s, _, _ := newStore(t)
	a, b := newRelay(t, s, "shop"), newRelay(t, s, "shop")
	if a == b {
		t.Fatalf("same id twice: %q", a)
	}
	for _, id := range []string{a, b} {
		if !matches(uuidRE, id) {
			t.Errorf("not a v4 UUID: %q", id)
		}
	}
	if got := s.Relays(); len(got) != 2 || got[0].Label != "shop" {
		t.Fatalf("relays: %+v", got)
	}
}

func TestCreateRelayRejectsBadLabel(t *testing.T) {
	s, _, _ := newStore(t)
	for _, bad := range []string{"", "   ", "a\nb", strings.Repeat("x", 65)} {
		if _, err := s.CreateRelay(bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("label %q: %v", bad, err)
		}
	}
	if len(s.Relays()) != 0 {
		t.Error("a rejected label created a relay")
	}
}

func TestDefaultRelayIsCreatedOnceAndRemembered(t *testing.T) {
	s, clk, path := newStore(t)
	id := home(t, s)
	other, err := New(path, subnet, clk.now, &counterReader{n: 90})
	if err != nil {
		t.Fatal(err)
	}
	if got := home(t, other); got != id || len(s.Relays()) != 1 {
		t.Fatalf("got %q want %q, relays %+v", got, id, s.Relays())
	}
}

func TestInviteBelongsToARelayAndTheNewDeviceJoinsIt(t *testing.T) {
	s, _, _ := newStore(t)
	a, b := newRelay(t, s, "a"), newRelay(t, s, "b")
	m := join(t, s, b, wgconf.RoleServer, "dev", 1)
	if m.RelayID != b || m.Role != wgconf.RoleServer {
		t.Fatalf("member: %+v", m)
	}
	if got := s.Members(a); len(got) != 0 {
		t.Errorf("relay a: %+v", got)
	}
	if got := s.Members(b); len(got) != 1 || got[0].Name != "dev" {
		t.Errorf("relay b: %+v", got)
	}
}

func TestInviteForUnknownRelayRefused(t *testing.T) {
	s, _, _ := newStore(t)
	if _, err := s.Invite("nope", wgconf.RoleServer, time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestNamesAreUniqueWithinARelayOnly(t *testing.T) {
	s, _, _ := newStore(t)
	a, b := newRelay(t, s, "a"), newRelay(t, s, "b")
	join(t, s, a, wgconf.RoleServer, "laptop", 1)
	join(t, s, b, wgconf.RoleServer, "laptop", 2)
	tok, _ := s.Invite(a, wgconf.RoleConsumer, time.Hour)
	if _, err := s.Redeem(tok, "laptop", key(3)); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("same relay: %v", err)
	}
}

// The firewall does not know about relays yet, so only the default relay may
// reach the WireGuard configuration.
func TestPeersListsOnlyTheDefaultRelay(t *testing.T) {
	s, _, _ := newStore(t)
	join(t, s, newRelay(t, s, "other"), wgconf.RoleServer, "stranger", 1)
	join(t, s, home(t, s), wgconf.RoleServer, "dev", 2)
	if got := s.Peers(); len(got) != 1 || got[0].Name != "dev" {
		t.Fatalf("peers: %+v", got)
	}
}
