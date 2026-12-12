package enroll

import (
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

func noSession(netip.Addr) {}

// sessions is a handler that records, in order, reloads and started sessions.
func sessions(t *testing.T, reload error) (*relay.Store, string, http.Handler, *[]string) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st, err := relay.New(filepath.Join(t.TempDir(), "s.json"), net1.Subnet, func() time.Time { return now }, &counter{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := st.CreateRelay("a")
	if err != nil {
		t.Fatal(err)
	}
	events := &[]string{}
	h := Handler(st, net1,
		func() error { *events = append(*events, "reload"); return reload },
		func(a netip.Addr) { *events = append(*events, "session "+a.String()) })
	return st, r.ID, h, events
}

func joinBody(t *testing.T, st *relay.Store, relayID string, role wgconf.Role, name string, k byte) string {
	t.Helper()
	tok, err := st.Invite(relayID, role, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return `{"token":"` + tok + `","name":"` + name + `","public_key":"` + key(k) + `"}`
}

func TestJoiningAsConsumerStartsASessionAfterTheReload(t *testing.T) {
	st, a, h, events := sessions(t, nil)
	if w := call(h, "/v1/join", "203.0.113.5:999", joinBody(t, st, a, wgconf.RoleConsumer, "biz", 1)); w.Code != http.StatusOK {
		t.Fatalf("join: %d %s", w.Code, w.Body)
	}
	if want := []string{"reload", "session " + st.Members(a)[0].Address.String()}; !slices.Equal(*events, want) {
		t.Errorf("got %q, want %q", *events, want)
	}
}

func TestNoSessionForServersRefusalsOrAFailedReload(t *testing.T) {
	for name, c := range map[string]struct {
		role   wgconf.Role
		reload error
		body   string
	}{
		"server":        {role: wgconf.RoleServer},
		"failed reload": {role: wgconf.RoleConsumer, reload: errors.New("nft failed")},
		"bad token":     {body: `{"token":"nope","name":"x","public_key":"` + key(1) + `"}`},
	} {
		st, a, h, events := sessions(t, c.reload)
		if c.body == "" {
			c.body = joinBody(t, st, a, c.role, "x", 1)
		}
		call(h, "/v1/join", "203.0.113.5:999", c.body)
		if slices.ContainsFunc(*events, func(e string) bool { return e != "reload" }) {
			t.Errorf("%s: %q", name, *events)
		}
	}
}

func TestJoiningASecondRelayAsConsumerStartsASession(t *testing.T) {
	st, a, h, events := sessions(t, nil)
	call(h, "/v1/join", "203.0.113.5:999", joinBody(t, st, a, wgconf.RoleServer, "dev", 1))
	device := st.Members(a)[0]
	b, err := st.CreateRelay("b")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := st.Invite(b.ID, wgconf.RoleConsumer, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	*events = nil
	if w := call(h, "/v1/memberships", from(device), `{"token":"`+tok+`","name":"dev"}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if want := []string{"reload", "session " + device.Address.String()}; !slices.Equal(*events, want) {
		t.Errorf("got %q, want %q", *events, want)
	}
}
