package relay

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"aspirewg/internal/wgconf"
)

// The managed operations are what `aspire-wg agent` offers another program. A
// relay it manages is one it created; every other relay is the operator's.

const (
	idA = "11111111-1111-4111-8111-111111111111"
	idB = "22222222-2222-4222-8222-222222222222"
)

func noHook(netip.Addr) error { return nil }

func managedPair(t *testing.T) *Store {
	t.Helper()
	s, _, _ := newStore(t)
	for _, id := range []string{idA, idB} {
		if err := s.CreateManaged(id, "shop"); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func ensure(t *testing.T, s *Store, relayID, name string, k byte, role wgconf.Role) Member {
	t.Helper()
	m, err := s.EnsureDevice(relayID, key(k), name, role, noHook)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestCreateManagedIsSafeToRepeat(t *testing.T) {
	s := managedPair(t)
	if err := s.CreateManaged(idA, "renamed"); err != nil {
		t.Fatal(err)
	}
	got, err := s.ManagedRelays()
	if err != nil || len(got) != 2 || got[0].ID != idA || got[0].Label != "renamed" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestCreateManagedRefusesBadInput(t *testing.T) {
	s, _, _ := newStore(t)
	for name, c := range map[string][2]string{
		"no id":         {"", "x"},
		"not a uuid":    {"shop", "x"},
		"upper case":    {"AAAAAAAA-1111-4111-8111-111111111111", "x"},
		"no label":      {idA, " "},
		"control chars": {idA, "a\nb"},
	} {
		if err := s.CreateManaged(c[0], c[1]); !errors.Is(err, ErrInvalidName) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOperatorRelaysAreOutOfReach(t *testing.T) {
	s, _, _ := newStore(t)
	own := newRelay(t, s, "operator")
	member := join(t, s, own, wgconf.RoleConsumer, "biz", 1)

	if err := s.CreateManaged(own, "taken over"); !errors.Is(err, ErrNotManaged) {
		t.Errorf("create: %v", err)
	}
	if err := s.DeleteManaged(own); !errors.Is(err, ErrNotManaged) {
		t.Errorf("delete: %v", err)
	}
	if _, err := s.EnsureDevice(own, key(2), "intruder", wgconf.RoleConsumer, noHook); !errors.Is(err, ErrNotFound) {
		t.Errorf("add: %v", err)
	}
	if err := s.RemoveDevice(own, member.PublicKey); !errors.Is(err, ErrNotManaged) {
		t.Errorf("remove: %v", err)
	}
	if _, err := s.ManagedMembers(own); !errors.Is(err, ErrNotFound) {
		t.Errorf("list: %v", err)
	}
	if _, err := s.ManagedConsumer(member.PublicKey); !errors.Is(err, ErrNotFound) {
		t.Errorf("consumer: %v", err)
	}
	if got, _ := s.ManagedRelays(); len(got) != 0 {
		t.Errorf("listed: %+v", got)
	}
	if len(s.Members(own)) != 1 {
		t.Error("the operator's relay changed")
	}
}

func TestEnsureDeviceEnrolsOnceAndAnswersARepeatTheSame(t *testing.T) {
	s := managedPair(t)
	first := ensure(t, s, idA, "laptop", 1, wgconf.RoleConsumer)
	again := ensure(t, s, idA, "laptop", 1, wgconf.RoleConsumer)
	if first.Address != again.Address || !first.Address.IsValid() || len(s.Members(idA)) != 1 || len(s.st.Devices) != 1 {
		t.Fatalf("%+v %+v %+v", first, again, s.st)
	}
}

func TestEnsureDeviceKeepsOneAddressAcrossRelays(t *testing.T) {
	s := managedPair(t)
	a := ensure(t, s, idA, "laptop", 1, wgconf.RoleConsumer)
	b := ensure(t, s, idB, "laptop", 1, wgconf.RoleServer)
	if a.Address != b.Address || b.Role != wgconf.RoleServer || len(s.st.Devices) != 1 {
		t.Fatalf("%+v %+v", a, b)
	}
}

func TestEnsureDeviceRefuses(t *testing.T) {
	s := managedPair(t)
	ensure(t, s, idA, "laptop", 1, wgconf.RoleConsumer)
	for name, c := range map[string]struct {
		relayID, key, name string
		role               wgconf.Role
		want               error
	}{
		"unknown relay":      {"33333333-3333-4333-8333-333333333333", key(2), "x", wgconf.RoleConsumer, ErrNotFound},
		"bad key":            {idA, "short", "x", wgconf.RoleConsumer, ErrInvalidKey},
		"bad name":           {idA, key(2), "a b", wgconf.RoleConsumer, ErrInvalidName},
		"bad role":           {idA, key(2), "x", "admin", ErrInvalidRole},
		"name taken":         {idA, key(2), "laptop", wgconf.RoleConsumer, ErrNameTaken},
		"member, other role": {idA, key(1), "laptop", wgconf.RoleServer, ErrAlreadyMember},
		"member, other name": {idA, key(1), "phone", wgconf.RoleConsumer, ErrAlreadyMember},
	} {
		if _, err := s.EnsureDevice(c.relayID, c.key, c.name, c.role, noHook); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if len(s.Members(idA)) != 1 || len(s.st.Devices) != 1 {
		t.Errorf("a refusal changed the state: %+v", s.st)
	}
}

// A freed address is handed out again, so whatever the kernel still holds for
// it has to go first. If that fails nothing is stored, and a retry runs it again.
func TestEnsureDevicePreparesANewAddressBeforeStoringIt(t *testing.T) {
	s := managedPair(t)
	var prepared []netip.Addr
	boom := errors.New("nft")
	if _, err := s.EnsureDevice(idA, key(1), "laptop", wgconf.RoleConsumer, func(netip.Addr) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	if len(s.Members(idA)) != 0 || len(s.st.Devices) != 0 {
		t.Fatalf("stored despite the failure: %+v", s.st)
	}
	hook := func(a netip.Addr) error { prepared = append(prepared, a); return nil }
	m, err := s.EnsureDevice(idA, key(1), "laptop", wgconf.RoleConsumer, hook)
	if err != nil || len(prepared) != 1 || prepared[0] != m.Address {
		t.Fatalf("%+v %v %v", m, prepared, err)
	}
	// A second relay gives the device no new address.
	if _, err := s.EnsureDevice(idB, key(1), "laptop", wgconf.RoleConsumer, hook); err != nil || len(prepared) != 1 {
		t.Fatalf("%v %v", prepared, err)
	}
}

func TestRemoveDeviceAndDeleteManagedAreSafeToRepeat(t *testing.T) {
	s := managedPair(t)
	ensure(t, s, idA, "laptop", 1, wgconf.RoleConsumer)
	ensure(t, s, idB, "laptop", 1, wgconf.RoleConsumer)
	for range 2 {
		if err := s.RemoveDevice(idA, key(1)); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.Members(idA)) != 0 || len(s.Members(idB)) != 1 {
		t.Fatalf("%+v", s.st)
	}
	for range 2 {
		if err := s.DeleteManaged(idB); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RemoveDevice(idB, key(1)); err != nil { // the relay is gone already
		t.Fatal(err)
	}
	if len(s.st.Devices) != 0 {
		t.Errorf("device kept without a membership: %+v", s.st.Devices)
	}
}

func TestManagedConsumerFindsOnlyConsumers(t *testing.T) {
	s := managedPair(t)
	m := ensure(t, s, idA, "phone", 1, wgconf.RoleConsumer)
	ensure(t, s, idA, "dev", 2, wgconf.RoleServer)
	if got, err := s.ManagedConsumer(key(1)); err != nil || got != m.Address {
		t.Errorf("%v %v", got, err)
	}
	for _, k := range []string{key(2), key(3)} {
		if _, err := s.ManagedConsumer(k); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v", err)
		}
	}
}

// The mark must survive a reload, or a restart would hand every relay back to
// the operator and the agent could no longer revoke.
func TestManagedMarkIsStored(t *testing.T) {
	s, clk, path := newStore(t)
	if err := s.CreateManaged(idA, "shop"); err != nil {
		t.Fatal(err)
	}
	again, err := New(path, subnet, clk.now, &counterReader{n: 90})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := again.ManagedRelays(); len(got) != 1 || got[0].ID != idA {
		t.Errorf("%+v", got)
	}
}

// A public key is not a secret. A machine enrolled on the command line must not
// be taken over, or its access renewed, by someone who only knows its key.
func TestEnsureDeviceRefusesKeysEnrolledOnTheCommandLine(t *testing.T) {
	s := managedPair(t)
	own, err := s.CreateRelay("operator")
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.Invite(own.ID, wgconf.RoleConsumer, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(token, "theirs", key(7)); err != nil {
		t.Fatal(err)
	}
	prepared := false
	for _, role := range []wgconf.Role{wgconf.RoleConsumer, wgconf.RoleServer} {
		_, err := s.EnsureDevice(idA, key(7), "laptop", role, func(netip.Addr) error { prepared = true; return nil })
		if !errors.Is(err, ErrForeignKey) {
			t.Errorf("%s: %v", role, err)
		}
	}
	if prepared || len(s.Members(idA)) != 0 || len(s.Members(own.ID)) != 1 {
		t.Errorf("something changed: %+v", s.st)
	}
}

// The other way round: a machine enrolled here stays usable after the operator
// also adds it to a relay of their own.
func TestAManagedDeviceStaysOneAfterJoiningAnOperatorRelay(t *testing.T) {
	s := managedPair(t)
	m := ensure(t, s, idA, "laptop", 1, wgconf.RoleConsumer)
	own, err := s.CreateRelay("operator")
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.Invite(own.ID, wgconf.RoleConsumer, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddMembership(token, m.Address, "laptop", wgconf.RoleConsumer); err != nil {
		t.Fatal(err)
	}
	reopened, err := New(s.path, s.subnet, s.now, s.rnd)
	if err != nil {
		t.Fatal(err)
	}
	ensure(t, reopened, idB, "laptop", 1, wgconf.RoleConsumer)
}
