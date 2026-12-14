package enroll

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

type counter struct{ n byte }

func (c *counter) Read(p []byte) (int, error) {
	for i := range p {
		c.n++
		p[i] = c.n
	}
	return len(p), nil
}

func key(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

var net1 = wgconf.Network{
	Subnet: netip.MustParsePrefix("10.88.0.0/24"), Endpoint: "relay.example.com:51820",
	ListenPort: 51820, RelayKey: "RELAYPUB=",
}

func setup(t *testing.T) (*httptest.Server, *relay.Store, *int) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st, err := relay.New(filepath.Join(t.TempDir(), "s.json"), net1.Subnet, func() time.Time { return now }, &counter{})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	srv := httptest.NewServer(Handler(st, net1, func() error { calls++; return nil }, noSession))
	t.Cleanup(srv.Close)
	return srv, st, &calls
}

func TestJoinSuccess(t *testing.T) {
	srv, st, calls := setup(t)
	tok, _ := st.Invite(home(st), wgconf.RoleServer, time.Hour)
	resp, err := Join(context.Background(), srv.URL, JoinRequest{Token: tok, Name: "dev", PublicKey: key(1)})
	if err != nil {
		t.Fatal(err)
	}
	want := JoinResponse{Address: "10.88.0.2", Role: wgconf.RoleServer, Subnet: "10.88.0.0/24",
		Endpoint: "relay.example.com:51820", RelayPublicKey: "RELAYPUB=", RelayID: home(st)}
	if resp != want {
		t.Fatalf("got %+v want %+v", resp, want)
	}
	if *calls != 1 {
		t.Fatalf("onChange calls: %d", *calls)
	}
}

func post(t *testing.T, url, body string) *http.Response {
	t.Helper()
	r, err := http.Post(url+"/v1/join", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Body.Close() })
	return r
}

func TestStatusCodes(t *testing.T) {
	srv, st, calls := setup(t)
	tok, _ := st.Invite(home(st), wgconf.RoleConsumer, time.Hour)
	good := `{"token":"` + tok + `","name":"biz","public_key":"` + key(2) + `"}`

	cases := []struct {
		name, body string
		want       int
	}{
		{"unknown token", `{"token":"bogus","name":"x","public_key":"` + key(3) + `"}`, 403},
		{"malformed json", `{`, 400},
		{"unknown field", `{"token":"` + tok + `","name":"biz","public_key":"` + key(2) + `","role":"server"}`, 400},
		{"bad key", `{"token":"` + tok + `","name":"biz","public_key":"zzz"}`, 400},
		{"bad name", `{"token":"` + tok + `","name":"a b","public_key":"` + key(2) + `"}`, 400},
		{"oversized body", `{"token":"` + strings.Repeat("a", 100000) + `"}`, 413},
		{"success", good, 200},
		{"replay", good, 403},
	}
	for _, c := range cases {
		if got := post(t, srv.URL, c.body).StatusCode; got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
	if *calls != 1 {
		t.Errorf("onChange must only run for the one success, got %d", *calls)
	}
}

func TestDuplicateNameIs409(t *testing.T) {
	srv, st, _ := setup(t)
	t1, _ := st.Invite(home(st), wgconf.RoleConsumer, time.Hour)
	t2, _ := st.Invite(home(st), wgconf.RoleConsumer, time.Hour)
	post(t, srv.URL, `{"token":"`+t1+`","name":"a","public_key":"`+key(1)+`"}`)
	if got := post(t, srv.URL, `{"token":"`+t2+`","name":"a","public_key":"`+key(2)+`"}`).StatusCode; got != 409 {
		t.Fatalf("got %d", got)
	}
}

func TestMethodAndPath(t *testing.T) {
	srv, _, _ := setup(t)
	r, _ := http.Get(srv.URL + "/v1/join")
	if r.StatusCode != 405 {
		t.Errorf("GET: %d", r.StatusCode)
	}
	r, _ = http.Post(srv.URL+"/other", "application/json", strings.NewReader("{}"))
	if r.StatusCode != 404 {
		t.Errorf("other path: %d", r.StatusCode)
	}
}

func TestOnChangeFailureIs500ButPeerIsRegistered(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st, _ := relay.New(filepath.Join(t.TempDir(), "s.json"), net1.Subnet, func() time.Time { return now }, &counter{})
	srv := httptest.NewServer(Handler(st, net1, func() error { return errors.New("wg down") }, noSession))
	defer srv.Close()
	tok, _ := st.Invite(home(st), wgconf.RoleConsumer, time.Hour)
	if got := post(t, srv.URL, `{"token":"`+tok+`","name":"a","public_key":"`+key(1)+`"}`).StatusCode; got != 500 {
		t.Fatalf("got %d", got)
	}
}

func TestJoinClientSurfacesRejection(t *testing.T) {
	srv, _, _ := setup(t)
	_, err := Join(context.Background(), srv.URL, JoinRequest{Token: "bogus", Name: "x", PublicKey: key(1)})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("want error mentioning 403, got %v", err)
	}
}

// announce calls the handler directly so the request can come from a VPN address.
func announce(h http.Handler, remote, body string, mutate ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/ports", strings.NewReader(body))
	r.RemoteAddr = remote
	for _, m := range mutate {
		m(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func autoSetup(t *testing.T) (http.Handler, *relay.Store, *int, wgconf.Peer, wgconf.Peer) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st, _ := relay.New(filepath.Join(t.TempDir(), "s.json"), net1.Subnet, func() time.Time { return now }, &counter{})
	calls := 0
	h := Handler(st, net1, func() error { calls++; return nil }, noSession)
	t1, _ := st.Invite(home(st), wgconf.RoleServer, time.Hour)
	srv, _ := st.Redeem(t1, "dev", key(1))
	t2, _ := st.Invite(home(st), wgconf.RoleConsumer, time.Hour)
	con, _ := st.Redeem(t2, "biz", key(2))
	return h, st, &calls, srv.Peer, con.Peer
}

func TestServerAnnouncesPortsAndRelayReloadsOnChangeOnly(t *testing.T) {
	h, st, calls, srv, _ := autoSetup(t)
	remote := srv.Address.String() + ":40000"
	if w := announce(h, remote, `{"ports":[43121,5000]}`); w.Code != 200 {
		t.Fatalf("got %d: %s", w.Code, w.Body)
	}
	if got := st.Members(home(st))[0].Ports; len(got) != 2 || got[0] != 5000 || got[1] != 43121 {
		t.Fatalf("stored %v", got)
	}
	before := *calls
	if w := announce(h, remote, `{"ports":[5000,43121]}`); w.Code != 200 {
		t.Fatalf("repeat: %d", w.Code)
	}
	if *calls != before {
		t.Error("an unchanged announcement must not reload the relay")
	}
	announce(h, remote, `{"ports":[]}`)
	if *calls != before+1 || len(st.Members(home(st))[0].Ports) != 0 {
		t.Errorf("clearing ports: calls=%d ports=%v", *calls, st.Members(home(st))[0].Ports)
	}
}

func TestAnnounceIsRefusedForConsumersStrangersAndGarbage(t *testing.T) {
	h, st, calls, srv, con := autoSetup(t)
	for name, c := range map[string]struct {
		remote, body string
		want         int
	}{
		"consumer":        {con.Address.String() + ":1", `{"ports":[80]}`, 403},
		"unenrolled VPN":  {"10.88.0.77:1", `{"ports":[80]}`, 403},
		"outside the VPN": {"203.0.113.9:1", `{"ports":[80]}`, 403},
		"loopback":        {"127.0.0.1:1", `{"ports":[80]}`, 403},
		"bad remote":      {"nonsense", `{"ports":[80]}`, 403},
		"bad port":        {srv.Address.String() + ":1", `{"ports":[70000]}`, 400},
		"not json":        {srv.Address.String() + ":1", `ports=80`, 400},
		"unknown field":   {srv.Address.String() + ":1", `{"ports":[80],"role":"x"}`, 400},
		"too large":       {srv.Address.String() + ":1", `{"ports":[` + strings.Repeat("80,", 50000) + `80]}`, 413},
	} {
		if w := announce(h, c.remote, c.body); w.Code != c.want {
			t.Errorf("%s: got %d want %d", name, w.Code, c.want)
		}
	}
	if *calls != 0 || len(st.Members(home(st))[0].Ports)+len(st.Members(home(st))[1].Ports) != 0 {
		t.Errorf("a refused announcement changed state (calls=%d)", *calls)
	}
}

func TestAnnounceOnlyAcceptedOnTheRelaysVPNAddress(t *testing.T) {
	h, st, _, srv, _ := autoSetup(t)
	withLocal := func(addr string) func(*http.Request) {
		return func(r *http.Request) {
			*r = *r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, netTCP(addr)))
		}
	}
	remote := srv.Address.String() + ":1"
	if w := announce(h, remote, `{"ports":[80]}`, withLocal("198.51.100.1:51821")); w.Code != 403 {
		t.Errorf("via the public address: got %d", w.Code)
	}
	if len(st.Members(home(st))[0].Ports) != 0 {
		t.Error("announcement over the public interface was stored")
	}
	if w := announce(h, remote, `{"ports":[80]}`, withLocal("10.88.0.1:51821")); w.Code != 200 {
		t.Errorf("via the relay's VPN address: got %d", w.Code)
	}
}

func TestAnnounceReloadFailureIs500(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st, _ := relay.New(filepath.Join(t.TempDir(), "s.json"), net1.Subnet, func() time.Time { return now }, &counter{})
	tok, _ := st.Invite(home(st), wgconf.RoleServer, time.Hour)
	srv, _ := st.Redeem(tok, "dev", key(1))
	h := Handler(st, net1, func() error { return errors.New("nft failed") }, noSession)
	if w := announce(h, srv.Address.String()+":1", `{"ports":[80]}`); w.Code != 500 {
		t.Fatalf("got %d", w.Code)
	}
}

func TestAnnouncePortsClientSendsPortsAndSurfacesRefusal(t *testing.T) {
	var got string
	status := 200
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := new(bytes.Buffer)
		b.ReadFrom(r.Body)
		got = r.Method + " " + r.URL.Path + " " + strings.TrimSpace(b.String())
		w.WriteHeader(status)
	}))
	defer fake.Close()
	if err := AnnouncePorts(context.Background(), fake.URL+"/", "", []int{43121, 5000}); err != nil {
		t.Fatal(err)
	}
	if got != `POST /v1/ports {"ports":[43121,5000]}` {
		t.Fatalf("request: %q", got)
	}
	if err := AnnouncePorts(context.Background(), fake.URL, "", nil); err != nil || !strings.Contains(got, `{"ports":[]}`) {
		t.Fatalf("empty list must be sent as []: %q %v", got, err)
	}
	status = 403
	if err := AnnouncePorts(context.Background(), fake.URL, "", []int{80}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("want error mentioning 403, got %v", err)
	}
}

func netTCP(s string) net.Addr {
	a, _ := net.ResolveTCPAddr("tcp", s)
	return a
}

// home is the relay the store uses when a command does not name one.
func home(s *relay.Store) string {
	id, err := s.DefaultRelay()
	if err != nil {
		panic(err)
	}
	return id
}
