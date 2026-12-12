package relay

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"aspirewg/internal/wgconf"
)

func TestEnrolledDeviceJoinsASecondRelayWithAnotherRole(t *testing.T) {
	s, _, _ := newStore(t)
	a, b := newRelay(t, s, "a"), newRelay(t, s, "b")
	first := join(t, s, a, wgconf.RoleServer, "laptop", 1)
	tok, _ := s.Invite(b, wgconf.RoleConsumer, time.Hour)
	m, err := s.AddMembership(tok, first.Address, "anna", "")
	if err != nil {
		t.Fatal(err)
	}
	if m.RelayID != b || m.Role != wgconf.RoleConsumer || m.Address != first.Address || m.PublicKey != first.PublicKey {
		t.Fatalf("member: %+v", m)
	}
	if len(s.Members(a)) != 1 || len(s.Members(b)) != 1 || len(s.st.Devices) != 1 {
		t.Fatalf("state: %+v", s.st)
	}
	if _, err := s.AddMembership(tok, first.Address, "again", ""); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("replay: %v", err)
	}
}

func TestAddMembershipRefusalsKeepTheToken(t *testing.T) {
	s, _, _ := newStore(t)
	a, b := newRelay(t, s, "a"), newRelay(t, s, "b")
	dev := join(t, s, a, wgconf.RoleServer, "laptop", 1)
	join(t, s, b, wgconf.RoleServer, "taken", 2)

	same, _ := s.Invite(a, wgconf.RoleConsumer, time.Hour)
	if _, err := s.AddMembership(same, dev.Address, "other", ""); !errors.Is(err, ErrAlreadyMember) {
		t.Errorf("already a member: %v", err)
	}
	tok, _ := s.Invite(b, wgconf.RoleConsumer, time.Hour)
	for name, c := range map[string]struct {
		addr string
		name string
		want error
	}{
		"unknown device": {"10.88.0.99", "x", ErrNotFound},
		"taken name":     {dev.Address.String(), "taken", ErrNameTaken},
		"invalid name":   {dev.Address.String(), "a b", ErrInvalidName},
	} {
		if _, err := s.AddMembership(tok, netip.MustParseAddr(c.addr), c.name, ""); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.AddMembership(tok, dev.Address, "fine", ""); err != nil {
		t.Errorf("token must survive the refusals: %v", err)
	}
}

func TestOnlyTheLastMembershipFreesTheDevice(t *testing.T) {
	s, _, _ := newStore(t)
	a, b := newRelay(t, s, "a"), newRelay(t, s, "b")
	dev := join(t, s, a, wgconf.RoleServer, "laptop", 1)
	tok, _ := s.Invite(b, wgconf.RoleServer, time.Hour)
	if _, err := s.AddMembership(tok, dev.Address, "laptop", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(a, "laptop"); err != nil {
		t.Fatal(err)
	}
	if next := join(t, s, a, wgconf.RoleConsumer, "biz", 2); next.Address == dev.Address {
		t.Fatalf("address of a device still in relay b was handed out: %v", next.Address)
	}
	if err := s.Revoke(b, "laptop"); err != nil {
		t.Fatal(err)
	}
	if next := join(t, s, a, wgconf.RoleConsumer, "biz2", 1); next.Address != dev.Address {
		t.Fatalf("address not freed: got %v want %v", next.Address, dev.Address)
	}
}

func TestRevokeOnlyReachesTheNamedRelay(t *testing.T) {
	s, _, _ := newStore(t)
	a, b := newRelay(t, s, "a"), newRelay(t, s, "b")
	join(t, s, a, wgconf.RoleServer, "laptop", 1)
	if err := s.Revoke(b, "laptop"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if len(s.Members(a)) != 1 {
		t.Fatal("member of another relay removed")
	}
}

func TestDeleteRelayRemovesItsMembersAndInvitesOnly(t *testing.T) {
	s, _, _ := newStore(t)
	a, b := newRelay(t, s, "a"), newRelay(t, s, "b")
	shared := join(t, s, a, wgconf.RoleServer, "laptop", 1)
	tok, _ := s.Invite(b, wgconf.RoleServer, time.Hour)
	s.AddMembership(tok, shared.Address, "laptop", "")
	join(t, s, a, wgconf.RoleConsumer, "only-a", 2)
	pendingA, _ := s.Invite(a, wgconf.RoleConsumer, time.Hour)
	pendingB, _ := s.Invite(b, wgconf.RoleConsumer, time.Hour)

	if err := s.DeleteRelay(a); err != nil {
		t.Fatal(err)
	}
	if len(s.Relays()) != 1 || len(s.Members(a)) != 0 || len(s.Members(b)) != 1 || len(s.st.Devices) != 1 {
		t.Fatalf("state: %+v", s.st)
	}
	if _, err := s.Redeem(pendingA, "late", key(3)); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("invite of a deleted relay: %v", err)
	}
	if _, err := s.Redeem(pendingB, "ok", key(3)); err != nil {
		t.Errorf("invite of another relay: %v", err)
	}
	if err := s.DeleteRelay(a); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
}

func TestDeletedDefaultRelayIsReplaced(t *testing.T) {
	s, _, _ := newStore(t)
	old := home(t, s)
	if err := s.DeleteRelay(old); err != nil {
		t.Fatal(err)
	}
	if got := home(t, s); got == old || len(s.Relays()) != 1 {
		t.Fatalf("default %q, relays %+v", got, s.Relays())
	}
}

func TestAddMembershipHonoursTheExpectedRole(t *testing.T) {
	s, _, _ := newStore(t)
	a, b := newRelay(t, s, "a"), newRelay(t, s, "b")
	dev := join(t, s, a, wgconf.RoleServer, "laptop", 1)
	tok, _ := s.Invite(b, wgconf.RoleServer, time.Hour)
	if _, err := s.AddMembership(tok, dev.Address, "laptop", wgconf.RoleConsumer); !errors.Is(err, ErrRoleMismatch) {
		t.Fatalf("got %v", err)
	}
	if len(s.Members(b)) != 0 {
		t.Fatal("added despite the mismatch")
	}
	if _, err := s.AddMembership(tok, dev.Address, "laptop", wgconf.RoleServer); err != nil {
		t.Errorf("token must survive a mismatch: %v", err)
	}
}
