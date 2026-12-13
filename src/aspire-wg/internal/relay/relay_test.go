package relay

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aspirewg/internal/wgconf"
)

var subnet = netip.MustParsePrefix("10.88.0.0/24")

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func key(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

func newStore(t *testing.T) (*Store, *fakeClock, string) {
	t.Helper()
	clk := &fakeClock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), "state.json")
	rnd := &counterReader{}
	s, err := New(path, subnet, clk.now, rnd)
	if err != nil {
		t.Fatal(err)
	}
	return s, clk, path
}

func TestInviteThenRedeemAssignsAddressAndRole(t *testing.T) {
	s, _, _ := newStore(t)
	tok, err := s.Invite(home(t, s), wgconf.RoleServer, time.Hour)
	if err != nil || tok == "" {
		t.Fatalf("invite: %q %v", tok, err)
	}
	p, err := s.Redeem(tok, "dev", key(1))
	if err != nil {
		t.Fatal(err)
	}
	if p.Role != wgconf.RoleServer || p.Address != netip.MustParseAddr("10.88.0.2") || p.Name != "dev" {
		t.Fatalf("peer: %+v", p)
	}
	tok2, _ := s.Invite(home(t, s), wgconf.RoleConsumer, time.Hour)
	p2, err := s.Redeem(tok2, "biz", key(2))
	if err != nil || p2.Address != netip.MustParseAddr("10.88.0.3") {
		t.Fatalf("second: %+v %v", p2, err)
	}
	if len(s.Peers()) != 2 {
		t.Fatalf("peers: %v", s.Peers())
	}
}

func TestTokenIsSingleUse(t *testing.T) {
	s, _, _ := newStore(t)
	tok, _ := s.Invite(home(t, s), wgconf.RoleConsumer, time.Hour)
	if _, err := s.Redeem(tok, "a", key(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(tok, "b", key(2)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("replay: %v", err)
	}
	if len(s.Peers()) != 1 {
		t.Fatal("replayed token registered a peer")
	}
}

func TestExpiredTokenRejected(t *testing.T) {
	s, clk, _ := newStore(t)
	tok, _ := s.Invite(home(t, s), wgconf.RoleConsumer, time.Minute)
	clk.t = clk.t.Add(2 * time.Minute)
	if _, err := s.Redeem(tok, "a", key(1)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired: %v", err)
	}
}

func TestUnknownTokenRejected(t *testing.T) {
	s, _, _ := newStore(t)
	if _, err := s.Redeem("nope", "a", key(1)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown: %v", err)
	}
}

func TestBadPublicKeyRejectedAndTokenKept(t *testing.T) {
	s, _, _ := newStore(t)
	tok, _ := s.Invite(home(t, s), wgconf.RoleConsumer, time.Hour)
	for _, bad := range []string{"", "not base64!!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := s.Redeem(tok, "a", bad); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("key %q: %v", bad, err)
		}
	}
	if _, err := s.Redeem(tok, "a", key(1)); err != nil {
		t.Fatalf("token must survive a rejected key: %v", err)
	}
}

func TestDuplicateNameOrKeyRejected(t *testing.T) {
	s, _, _ := newStore(t)
	t1, _ := s.Invite(home(t, s), wgconf.RoleConsumer, time.Hour)
	s.Redeem(t1, "a", key(1))
	t2, _ := s.Invite(home(t, s), wgconf.RoleConsumer, time.Hour)
	if _, err := s.Redeem(t2, "a", key(2)); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("name: %v", err)
	}
	if _, err := s.Redeem(t2, "b", key(1)); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("key: %v", err)
	}
}

func TestInvalidNameRejected(t *testing.T) {
	s, _, _ := newStore(t)
	tok, _ := s.Invite(home(t, s), wgconf.RoleConsumer, time.Hour)
	for _, bad := range []string{"", "a b", "x\n[Peer]", strings.Repeat("a", 65)} {
		if _, err := s.Redeem(tok, bad, key(1)); err == nil {
			t.Fatalf("name %q accepted", bad)
		}
	}
}

func TestRevokeFreesPeerButNotAddressReuseOfKey(t *testing.T) {
	s, _, _ := newStore(t)
	tok, _ := s.Invite(home(t, s), wgconf.RoleConsumer, time.Hour)
	s.Redeem(tok, "a", key(1))
	if err := s.Revoke(home(t, s), "a"); err != nil {
		t.Fatal(err)
	}
	if len(s.Peers()) != 0 {
		t.Fatal("peer still present")
	}
	if err := s.Revoke(home(t, s), "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second revoke: %v", err)
	}
}

func TestStatePersistsAndTokensAreNotStoredInPlaintext(t *testing.T) {
	s, clk, path := newStore(t)
	tok, _ := s.Invite(home(t, s), wgconf.RoleServer, time.Hour)
	pending, _ := s.Invite(home(t, s), wgconf.RoleConsumer, time.Hour)
	if _, err := s.Redeem(tok, "dev", key(1)); err != nil {
		t.Fatal(err)
	}
	raw, err := readFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, tok) || strings.Contains(raw, pending) {
		t.Fatal("token stored in plaintext")
	}
	s2, err := New(path, subnet, clk.now, &counterReader{n: 100})
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Peers(); len(got) != 1 || got[0].Name != "dev" {
		t.Fatalf("reloaded peers: %v", got)
	}
	if _, err := s2.Redeem(pending, "biz", key(2)); err != nil {
		t.Fatalf("pending invite lost on reload: %v", err)
	}
}

// serve (long-running) and invite/revoke (separate processes) share one state file.
func TestTwoStoresOnSameFileSeeEachOthersChanges(t *testing.T) {
	a, clk, path := newStore(t)
	b, err := New(path, subnet, clk.now, &counterReader{n: 200})
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := a.Invite(home(t, a), wgconf.RoleConsumer, time.Hour) // made after b was opened
	if _, err := b.Redeem(tok, "x", key(1)); err != nil {
		t.Fatalf("b cannot see a's invite: %v", err)
	}
	if got := a.Peers(); len(got) != 1 {
		t.Fatalf("a cannot see b's peer: %v", got)
	}
	if err := a.Revoke(home(t, a), "x"); err != nil {
		t.Fatal(err)
	}
	tok2, _ := a.Invite(home(t, a), wgconf.RoleConsumer, time.Hour)
	if _, err := b.Redeem(tok2, "y", key(2)); err != nil {
		t.Fatal(err)
	}
	if got := a.Peers(); len(got) != 1 || got[0].Name != "y" {
		t.Fatalf("b's save must not resurrect revoked peer: %v", got)
	}
}

func TestConcurrentInvitesAcrossStores(t *testing.T) {
	first, clk, path := newStore(t)
	const count = 16
	id := home(t, first)
	stores := []*Store{first}
	for i := 1; i < count; i++ {
		s, err := New(path, subnet, clk.now, &counterReader{n: byte(i * 32)})
		if err != nil {
			t.Fatal(err)
		}
		stores = append(stores, s)
	}
	start := make(chan struct{})
	errs := make(chan error, count)
	var wg sync.WaitGroup
	for _, s := range stores {
		wg.Add(1)
		go func(s *Store) {
			defer wg.Done()
			<-start
			_, err := s.Invite(id, wgconf.RoleConsumer, time.Hour)
			errs <- err
		}(s)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("invite: %v", err)
		}
	}
	s, err := New(path, subnet, clk.now, &counterReader{})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(s.st.Invites); got != count {
		t.Fatalf("got %d invites, want %d", got, count)
	}
}

func enrol(t *testing.T, s *Store, role wgconf.Role, name string, k byte) wgconf.Peer {
	t.Helper()
	tok, _ := s.Invite(home(t, s), role, time.Hour)
	p, err := s.Redeem(tok, name, key(k))
	if err != nil {
		t.Fatal(err)
	}
	return p.Peer
}

func TestSetPortsStoresSortedPortsForServerAndReportsChange(t *testing.T) {
	s, _, path := newStore(t)
	srv := enrol(t, s, wgconf.RoleServer, "dev", 1)
	changed, err := s.SetPorts(srv.Address, "", []int{5001, 5000, 5000})
	if err != nil || !changed {
		t.Fatalf("first announce: changed=%v err=%v", changed, err)
	}
	if got := s.Peers()[0].Ports; len(got) != 2 || got[0] != 5000 || got[1] != 5001 {
		t.Fatalf("ports: %v", got)
	}
	if changed, err := s.SetPorts(srv.Address, "", []int{5000, 5001}); err != nil || changed {
		t.Fatalf("same ports again: changed=%v err=%v", changed, err)
	}
	// persisted and visible to another store on the same file
	s2, err := New(path, subnet, s.now, &counterReader{})
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Peers()[0].Ports; len(got) != 2 {
		t.Fatalf("not persisted: %v", got)
	}
	// an empty announcement closes everything again
	if changed, err := s.SetPorts(srv.Address, "", nil); err != nil || !changed || len(s.Peers()[0].Ports) != 0 {
		t.Fatalf("clear: changed=%v err=%v ports=%v", changed, err, s.Peers()[0].Ports)
	}
}

func TestSetPortsRejectsConsumersUnknownAddressesAndBadPorts(t *testing.T) {
	s, _, _ := newStore(t)
	srv := enrol(t, s, wgconf.RoleServer, "dev", 1)
	con := enrol(t, s, wgconf.RoleConsumer, "biz", 2)
	if _, err := s.SetPorts(con.Address, "", []int{80}); !errors.Is(err, ErrNotFound) {
		t.Errorf("consumer may not announce ports: %v", err)
	}
	if _, err := s.SetPorts(netip.MustParseAddr("10.88.0.99"), "", []int{80}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown address: %v", err)
	}
	many := make([]int, 300)
	for i := range many {
		many[i] = 1000 + i
	}
	for _, bad := range [][]int{{0}, {65536}, {-1}, many} {
		if _, err := s.SetPorts(srv.Address, "", bad); !errors.Is(err, ErrInvalidPorts) {
			t.Errorf("ports %v accepted: %v", bad[:1], err)
		}
	}
	if len(s.Peers()[0].Ports) != 0 {
		t.Error("a rejected announcement changed state")
	}
}

func TestRevokedServerLosesItsPorts(t *testing.T) {
	s, _, _ := newStore(t)
	srv := enrol(t, s, wgconf.RoleServer, "dev", 1)
	s.SetPorts(srv.Address, "", []int{5000})
	s.Revoke(home(t, s), "dev")
	again := enrol(t, s, wgconf.RoleServer, "dev", 3)
	if len(again.Ports) != 0 || len(s.Peers()[0].Ports) != 0 {
		t.Fatalf("ports survived revocation: %+v", s.Peers())
	}
}

// A token that starts with "-" is taken for a flag by `aspire-wg join <token>`,
// which made enrolment fail for about one invite in 64.
func TestInviteTokenNeverStartsWithDash(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	// The first 16 bytes make the default relay's ID. Then 0xF8... encodes to a
	// token starting with '-'; the bytes after that are fine.
	rnd := bytes.NewReader(slices.Concat(bytes.Repeat([]byte{7}, 16),
		[]byte{0xF8}, bytes.Repeat([]byte{1}, 31), bytes.Repeat([]byte{0x42}, 64)))
	s, err := New(filepath.Join(t.TempDir(), "state.json"), subnet, clk.now, rnd)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.Invite(home(t, s), wgconf.RoleServer, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(tok, "-") {
		t.Fatalf("token %q starts with '-'", tok)
	}
	if _, err := s.Redeem(tok, "dev", key(1)); err != nil {
		t.Fatalf("the token must still be redeemable: %v", err)
	}
}
