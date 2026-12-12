package enroll

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

// tenants is a relay host with two relays. laptop is a server in relay a;
// other is a server in relay b.
type tenants struct {
	h             http.Handler
	st            *relay.Store
	calls         *int
	a, b          string
	laptop, other relay.Member
}

func newTenants(t *testing.T, onChange ...func() error) tenants {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st, err := relay.New(filepath.Join(t.TempDir(), "s.json"), net1.Subnet, func() time.Time { return now }, &counter{})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	change := func() error { calls++; return nil }
	if len(onChange) > 0 {
		change = onChange[0]
	}
	tn := tenants{h: Handler(st, net1, change, noSession), st: st, calls: &calls}
	for i, p := range []struct {
		relayID *string
		member  *relay.Member
		name    string
	}{{&tn.a, &tn.laptop, "laptop"}, {&tn.b, &tn.other, "other"}} {
		r, err := st.CreateRelay(p.name)
		if err != nil {
			t.Fatal(err)
		}
		*p.relayID = r.ID
		tok := tn.invite(t, r.ID, wgconf.RoleServer)
		if *p.member, err = st.Redeem(tok, p.name, key(byte(i+1))); err != nil {
			t.Fatal(err)
		}
	}
	return tn
}

func (tn tenants) invite(t *testing.T, relayID string, role wgconf.Role) string {
	t.Helper()
	tok, err := tn.st.Invite(relayID, role, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func from(m relay.Member) string { return m.Address.String() + ":40000" }

// call sends a request as if it came from remote.
func call(h http.Handler, path, remote, body string, mutate ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.RemoteAddr = remote
	for _, m := range mutate {
		m(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func ports(m []relay.Member, name string) []int {
	for _, x := range m {
		if x.Name == name {
			return x.Ports
		}
	}
	return nil
}

func TestJoinSaysWhichRelayWasJoined(t *testing.T) {
	tn := newTenants(t)
	srv := httptest.NewServer(tn.h)
	defer srv.Close()
	resp, err := Join(context.Background(), srv.URL, JoinRequest{Token: tn.invite(t, tn.b, wgconf.RoleConsumer), Name: "bo", PublicKey: key(9)})
	if err != nil {
		t.Fatal(err)
	}
	if resp.RelayID != tn.b {
		t.Fatalf("relay_id %q, want %q", resp.RelayID, tn.b)
	}
}

func TestEnrolledDeviceJoinsAnotherRelayOverTheVPN(t *testing.T) {
	tn := newTenants(t)
	tok := tn.invite(t, tn.b, wgconf.RoleConsumer)
	w := call(tn.h, "/v1/memberships", from(tn.laptop), `{"token":"`+tok+`","name":"anna"}`)
	if w.Code != 200 {
		t.Fatalf("got %d: %s", w.Code, w.Body)
	}
	var resp MembershipResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp != (MembershipResponse{RelayID: tn.b, Role: wgconf.RoleConsumer}) {
		t.Fatalf("response %+v %v", resp, err)
	}
	members := tn.st.Members(tn.b)
	if len(members) != 2 || members[1].Name != "anna" || members[1].Address != tn.laptop.Address {
		t.Fatalf("relay b: %+v", members)
	}
	if *tn.calls != 1 {
		t.Errorf("reloads: %d", *tn.calls)
	}
}

// The device is identified by its VPN address, so the call is worthless unless
// it came through the tunnel; otherwise anyone could claim another's address.
func TestSecondJoinIsRefusedFromOutsideTheVPN(t *testing.T) {
	tn := newTenants(t)
	tok := tn.invite(t, tn.b, wgconf.RoleConsumer)
	body := `{"token":"` + tok + `","name":"anna"}`
	withLocal := func(addr string) func(*http.Request) {
		return func(r *http.Request) {
			*r = *r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, netTCP(addr)))
		}
	}
	for name, w := range map[string]*httptest.ResponseRecorder{
		"public source":          call(tn.h, "/v1/memberships", "203.0.113.9:1", body),
		"loopback":               call(tn.h, "/v1/memberships", "127.0.0.1:1", body),
		"bad remote":             call(tn.h, "/v1/memberships", "nonsense", body),
		"via the public address": call(tn.h, "/v1/memberships", from(tn.laptop), body, withLocal("198.51.100.1:51821")),
		"unknown VPN address":    call(tn.h, "/v1/memberships", "10.88.0.77:1", body),
	} {
		if w.Code != 403 {
			t.Errorf("%s: got %d", name, w.Code)
		}
	}
	if len(tn.st.Members(tn.b)) != 1 || *tn.calls != 0 {
		t.Errorf("a refused join changed state: %+v", tn.st.Members(tn.b))
	}
	if w := call(tn.h, "/v1/memberships", from(tn.laptop), body, withLocal("10.88.0.1:51821")); w.Code != 200 {
		t.Errorf("via the relay's VPN address: got %d", w.Code)
	}
}

func TestSecondJoinStatusCodes(t *testing.T) {
	tn := newTenants(t)
	same := tn.invite(t, tn.a, wgconf.RoleConsumer)
	tok := tn.invite(t, tn.b, wgconf.RoleConsumer)
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"unknown token":  {`{"token":"bogus","name":"x"}`, 403},
		"already member": {`{"token":"` + same + `","name":"x"}`, 409},
		"taken name":     {`{"token":"` + tok + `","name":"other"}`, 409},
		"invalid name":   {`{"token":"` + tok + `","name":"a b"}`, 400},
		"unknown field":  {`{"token":"` + tok + `","name":"x","public_key":"k"}`, 400},
		"not json":       {`token=x`, 400},
		"too large":      {`{"token":"` + strings.Repeat("x", 5000) + `"}`, 413},
	} {
		if w := call(tn.h, "/v1/memberships", from(tn.laptop), c.body); w.Code != c.want {
			t.Errorf("%s: got %d, want %d", name, w.Code, c.want)
		}
	}
	if *tn.calls != 0 {
		t.Errorf("reloads: %d", *tn.calls)
	}
}

func TestSecondJoinReloadFailureIs500(t *testing.T) {
	tn := newTenants(t, func() error { return errors.New("nft failed") })
	tok := tn.invite(t, tn.b, wgconf.RoleConsumer)
	if w := call(tn.h, "/v1/memberships", from(tn.laptop), `{"token":"`+tok+`","name":"anna"}`); w.Code != 500 {
		t.Fatalf("got %d", w.Code)
	}
}

func TestPortsAreStoredForTheNamedRelayOnly(t *testing.T) {
	tn := newTenants(t)
	if w := call(tn.h, "/v1/memberships", from(tn.laptop), `{"token":"`+tn.invite(t, tn.b, wgconf.RoleServer)+`","name":"laptop"}`); w.Code != 200 {
		t.Fatalf("second join: %d", w.Code)
	}
	for relayID, port := range map[string]string{tn.a: "5000", tn.b: "6000"} {
		if w := call(tn.h, "/v1/ports", from(tn.laptop), `{"relay_id":"`+relayID+`","ports":[`+port+`]}`); w.Code != 200 {
			t.Fatalf("got %d: %s", w.Code, w.Body)
		}
	}
	if a, b := ports(tn.st.Members(tn.a), "laptop"), ports(tn.st.Members(tn.b), "laptop"); !slices.Equal(a, []int{5000}) || !slices.Equal(b, []int{6000}) {
		t.Errorf("a=%v b=%v", a, b)
	}
	// Now that it serves two relays, it has to say which one.
	if w := call(tn.h, "/v1/ports", from(tn.laptop), `{"ports":[80]}`); w.Code != 409 {
		t.Errorf("unnamed relay: got %d", w.Code)
	}
}

func TestServerCannotAnnounceForAForeignRelay(t *testing.T) {
	tn := newTenants(t)
	for name, relayID := range map[string]string{"another tenant's": tn.b, "no such": "nope"} {
		if w := call(tn.h, "/v1/ports", from(tn.laptop), `{"relay_id":"`+relayID+`","ports":[80]}`); w.Code != 403 {
			t.Errorf("%s relay: got %d", name, w.Code)
		}
	}
	if len(ports(tn.st.Members(tn.b), "other")) != 0 || *tn.calls != 0 {
		t.Errorf("a refused announcement changed state: %+v", tn.st.Members(tn.b))
	}
}

func TestConsumerCannotAnnounceForARelayItConsumes(t *testing.T) {
	tn := newTenants(t)
	if w := call(tn.h, "/v1/memberships", from(tn.laptop), `{"token":"`+tn.invite(t, tn.b, wgconf.RoleConsumer)+`","name":"visitor"}`); w.Code != 200 {
		t.Fatalf("second join: %d", w.Code)
	}
	if w := call(tn.h, "/v1/ports", from(tn.laptop), `{"relay_id":"`+tn.b+`","ports":[80]}`); w.Code != 403 {
		t.Errorf("got %d", w.Code)
	}
}

func TestClientsSendTheTokenAndTheRelay(t *testing.T) {
	var got string
	status := 200
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := new(strings.Builder)
		buf := make([]byte, 512)
		n, _ := r.Body.Read(buf)
		b.Write(buf[:n])
		got = r.Method + " " + r.URL.Path + " " + strings.TrimSpace(b.String())
		w.WriteHeader(status)
		if r.URL.Path == "/v1/memberships" {
			w.Write([]byte(`{"relay_id":"r1","role":"consumer"}`))
		}
	}))
	defer fake.Close()
	resp, err := AddMembership(context.Background(), fake.URL+"/", MembershipRequest{Token: "tok", Name: "anna"})
	if err != nil || resp != (MembershipResponse{RelayID: "r1", Role: wgconf.RoleConsumer}) {
		t.Fatalf("%+v %v", resp, err)
	}
	if got != `POST /v1/memberships {"token":"tok","name":"anna"}` {
		t.Errorf("request: %q", got)
	}
	if err := AnnouncePorts(context.Background(), fake.URL, "r1", []int{80}); err != nil {
		t.Fatal(err)
	}
	if got != `POST /v1/ports {"relay_id":"r1","ports":[80]}` {
		t.Errorf("request: %q", got)
	}
	status = 409
	if _, err := AddMembership(context.Background(), fake.URL, MembershipRequest{Token: "tok", Name: "anna"}); err == nil || !strings.Contains(err.Error(), "409") {
		t.Errorf("refusal not surfaced: %v", err)
	}
}

func TestSecondJoinRefusesAnotherRoleThanExpected(t *testing.T) {
	tn := newTenants(t)
	tok := tn.invite(t, tn.b, wgconf.RoleServer)
	w := call(tn.h, "/v1/memberships", from(tn.laptop), `{"token":"`+tok+`","name":"anna","role":"consumer"}`)
	if w.Code != 409 || *tn.calls != 0 {
		t.Fatalf("got %d, reloads %d", w.Code, *tn.calls)
	}
	if w := call(tn.h, "/v1/memberships", from(tn.laptop), `{"token":"`+tok+`","name":"anna","role":"server"}`); w.Code != 200 {
		t.Errorf("matching role: %d %s", w.Code, w.Body)
	}
}
