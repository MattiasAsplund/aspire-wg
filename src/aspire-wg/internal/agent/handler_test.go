package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

var network = wgconf.Network{Subnet: netip.MustParsePrefix("10.88.0.0/24"), Endpoint: "relay.example:51820", RelayKey: "RELAYPUB="}

const (
	relayA = "11111111-1111-4111-8111-111111111111"
	keyA   = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	keyB   = "//////////////////////////////////////////8=" // needs escaping anywhere but in a body
)

type fakeHost struct {
	events []string
	fail   map[string]error
	left   map[netip.Addr]time.Duration
}

func (h *fakeHost) do(e string) error {
	h.events = append(h.events, e)
	return h.fail[strings.Fields(e)[0]]
}
func (h *fakeHost) Apply() error                    { return h.do("apply") }
func (h *fakeHost) StartSession(a netip.Addr) error { return h.do("start " + a.String()) }
func (h *fakeHost) EndSession(a netip.Addr) error   { return h.do("end " + a.String()) }
func (h *fakeHost) Sessions() (map[netip.Addr]time.Duration, error) {
	return h.left, h.fail["sessions"]
}

type fixture struct {
	t     *testing.T
	h     http.Handler
	host  *fakeHost
	store *relay.Store
}

type zero struct{}

func (zero) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func setup(t *testing.T) fixture {
	t.Helper()
	s, err := relay.New(filepath.Join(t.TempDir(), "state.json"), network.Subnet, time.Now, zero{})
	if err != nil {
		t.Fatal(err)
	}
	host := &fakeHost{fail: map[string]error{}}
	return fixture{t: t, h: Handler(s, network, host), host: host, store: s}
}

func (f fixture) call(method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

func (f fixture) want(status int, method, path, body string) string {
	f.t.Helper()
	w := f.call(method, path, body)
	if w.Code != status {
		f.t.Fatalf("%s %s %s: %d %s", method, path, body, w.Code, w.Body)
	}
	return w.Body.String()
}

const devices = "/v1/relays/" + relayA + "/devices"

func device(key, name, role string) string {
	b, _ := json.Marshal(map[string]string{"public_key": key, "name": name, "role": role})
	return string(b)
}

func keyOnly(key string) string {
	b, _ := json.Marshal(map[string]string{"public_key": key})
	return string(b)
}

func (f fixture) createRelay() { f.want(204, "PUT", "/v1/relays/"+relayA, `{"label":"shop"}`) }

func TestRelaysCanBeCreatedListedAndDeletedRepeatedly(t *testing.T) {
	f := setup(t)
	if got := f.want(200, "GET", "/v1/relays", ""); strings.TrimSpace(got) != `{"relays":[]}` {
		t.Errorf("empty list: %s", got)
	}
	f.createRelay()
	f.createRelay()
	if got := f.want(200, "GET", "/v1/relays", ""); strings.TrimSpace(got) != `{"relays":[{"id":"`+relayA+`","label":"shop"}]}` {
		t.Errorf("list: %s", got)
	}
	f.want(204, "DELETE", "/v1/relays/"+relayA, "")
	f.want(204, "DELETE", "/v1/relays/"+relayA, "")
	if len(f.store.Relays()) != 0 {
		t.Error("not deleted")
	}
}

func TestAddingADeviceReturnsWhatItNeedsToConnect(t *testing.T) {
	f := setup(t)
	f.createRelay()
	f.host.events = nil
	got := f.want(200, "PUT", devices, device(keyB, "laptop", "consumer"))
	want := `{"address":"10.88.0.2","role":"consumer","subnet":"10.88.0.0/24","endpoint":"relay.example:51820","relay_public_key":"RELAYPUB="}`
	if strings.TrimSpace(got) != want {
		t.Errorf("got %s", got)
	}
	// The address is cleared of old sessions before the device can use it, and
	// adding does not start one: that is a separate, deliberate step.
	if want := []string{"end 10.88.0.2", "apply"}; !slices.Equal(f.host.events, want) {
		t.Errorf("did %q", f.host.events)
	}
}

// A caller that did not get the answer repeats the request, and the change must
// then be applied even though the store already has it.
func TestRepeatingAChangeAfterAFailedApplyFinishesIt(t *testing.T) {
	f := setup(t)
	f.createRelay()
	f.host.fail["apply"] = errors.New("nft")
	f.want(500, "PUT", devices, device(keyA, "laptop", "consumer"))
	f.host.fail["apply"], f.host.events = nil, nil
	f.want(200, "PUT", devices, device(keyA, "laptop", "consumer"))
	if !slices.Equal(f.host.events, []string{"apply"}) {
		t.Errorf("did %q", f.host.events)
	}
	f.host.events = nil
	f.want(204, "DELETE", devices, keyOnly(keyA))
	f.want(204, "DELETE", devices, keyOnly(keyA))
	f.want(204, "DELETE", "/v1/relays/"+relayA, "")
	if !slices.Equal(f.host.events, []string{"apply", "apply", "apply"}) {
		t.Errorf("did %q", f.host.events)
	}
}

func TestDevicesListShowsPortsAndSessionTime(t *testing.T) {
	f := setup(t)
	f.createRelay()
	f.want(200, "PUT", devices, device(keyA, "biz", "consumer"))
	f.want(200, "PUT", devices, device(keyB, "dev", "server"))
	dev := f.store.Members(relayA)[1]
	if _, err := f.store.SetPorts(dev.Address, relayA, []int{5000}); err != nil {
		t.Fatal(err)
	}
	f.host.left = map[netip.Addr]time.Duration{netip.MustParseAddr("10.88.0.2"): 90 * time.Second}
	got := f.want(200, "GET", devices, "")
	want := `{"devices":[` +
		`{"public_key":"` + keyA + `","name":"biz","role":"consumer","address":"10.88.0.2","ports":[],"session_seconds":90},` +
		`{"public_key":"` + keyB + `","name":"dev","role":"server","address":"10.88.0.3","ports":[5000],"session_seconds":0}]}`
	if strings.TrimSpace(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestStartingASession(t *testing.T) {
	f := setup(t)
	f.createRelay()
	f.want(200, "PUT", devices, device(keyA, "biz", "consumer"))
	f.want(200, "PUT", devices, device(keyB, "dev", "server"))
	f.host.events = nil
	f.want(204, "PUT", "/v1/sessions", keyOnly(keyA))
	f.want(204, "PUT", "/v1/sessions", keyOnly(keyA))
	f.want(404, "PUT", "/v1/sessions", keyOnly(keyB)) // servers have none
	f.want(404, "PUT", "/v1/sessions", keyOnly("nobody"))
	if want := []string{"start 10.88.0.2", "start 10.88.0.2"}; !slices.Equal(f.host.events, want) {
		t.Errorf("did %q", f.host.events)
	}
	f.host.fail["start"] = errors.New("nft")
	f.want(500, "PUT", "/v1/sessions", keyOnly(keyA))
}

func TestRefusals(t *testing.T) {
	f := setup(t)
	f.createRelay()
	f.want(200, "PUT", devices, device(keyA, "laptop", "consumer"))
	own, err := f.store.CreateRelay("operator")
	if err != nil {
		t.Fatal(err)
	}
	operator := "/v1/relays/" + url.PathEscape(own.ID)
	token, err := f.store.Invite(own.ID, wgconf.RoleConsumer, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyOperator := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	if _, err := f.store.Redeem(token, "theirs", keyOperator); err != nil {
		t.Fatal(err)
	}
	f.host.events = nil
	for _, c := range []struct {
		status             int
		method, path, body string
	}{
		{400, "PUT", "/v1/relays/shop", `{"label":"x"}`},
		{400, "PUT", "/v1/relays/" + relayA, `{"label":""}`},
		{400, "PUT", "/v1/relays/" + relayA, `{"label":"x","managed":false}`},
		{400, "PUT", "/v1/relays/" + relayA, `not json`},
		{413, "PUT", devices, device(keyA, strings.Repeat("x", 5000), "consumer")},
		{400, "PUT", devices, device("short", "x", "consumer")},
		{400, "PUT", devices, device(keyB, "a b", "consumer")},
		{400, "PUT", devices, device(keyB, "x", "admin")},
		{409, "PUT", devices, device(keyB, "laptop", "consumer")},
		{409, "PUT", devices, device(keyA, "laptop", "server")},
		{403, "PUT", devices, device(keyOperator, "theirs", "consumer")},
		{403, "PUT", operator, `{"label":"x"}`},
		{403, "DELETE", operator, ""},
		{404, "PUT", operator + "/devices", device(keyB, "x", "consumer")},
		{404, "GET", operator + "/devices", ""},
		{403, "DELETE", operator + "/devices", keyOnly(keyA)},
		{405, "POST", "/v1/relays", ""},
		{404, "GET", "/v1/join", ""},
	} {
		if w := f.call(c.method, c.path, c.body); w.Code != c.status {
			t.Errorf("%s %s %.60s: got %d, want %d (%s)", c.method, c.path, c.body, w.Code, c.status, w.Body)
		}
	}
	if len(f.host.events) != 0 {
		t.Errorf("a refusal did something: %q", f.host.events)
	}
}

func TestAFailureToReadSessionsIsNotReportedAsNone(t *testing.T) {
	f := setup(t)
	f.createRelay()
	f.host.fail["sessions"] = errors.New("nft")
	f.want(500, "GET", devices, "")
}
