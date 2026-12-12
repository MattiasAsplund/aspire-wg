package relayapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// fake is a relay API and the identity provider it points clients to.
type fake struct {
	t        *testing.T
	url      string
	asked    url.Values // of the sign-in page
	verifier string
	requests []string // "METHOD path body", of authorized calls
	status   int      // of API calls, when not 0
	answer   func(params url.Values) url.Values
	config   string
}

func newFake(t *testing.T) *fake {
	f := &fake{t: t}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, _ *http.Request) {
		if f.config != "" {
			io.WriteString(w, f.config)
			return
		}
		reply(w, map[string]string{"issuer": f.url + "/realms/folkid", "client_id": "relay-cli"})
	})
	mux.HandleFunc("GET /realms/folkid/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]string{"authorization_endpoint": f.url + "/auth?existing=1", "token_endpoint": f.url + "/token"})
	})
	mux.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		f.asked = r.URL.Query()
		params := url.Values{"code": {"the-code"}, "state": {f.asked.Get("state")}}
		if f.answer != nil {
			params = f.answer(params)
		}
		http.Redirect(w, r, f.asked.Get("redirect_uri")+"?"+params.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		f.verifier = r.PostFormValue("code_verifier")
		sum := sha256.Sum256([]byte(f.verifier))
		if r.PostFormValue("code") != "the-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.asked.Get("code_challenge") {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		reply(w, map[string]string{"access_token": "the-token"})
	})
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer the-token" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		f.requests = append(f.requests, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)))
		if f.status != 0 {
			w.WriteHeader(f.status)
			io.WriteString(w, `{"error":"the API says why"}`)
			return
		}
		switch r.URL.Path {
		case "/v1/me":
			reply(w, Person{ID: "p1", Name: "Test Person"})
		case "/v1/relays":
			reply(w, map[string]any{"relays": []Relay{{ID: "r1", Label: "shop", Role: "owner"}}})
		case "/v1/join":
			reply(w, Relay{ID: "r1", Label: "shop", Role: "member"})
		default:
			reply(w, Enrolment{RelayID: "r1", Role: "consumer", Address: "10.88.0.2", Subnet: "10.88.0.0/24", Endpoint: "relay.example:51820", RelayPublicKey: "RK"})
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// browse follows the sign-in page, as a person's browser would.
func (f *fake) browse(page string) {
	res, err := http.Get(page)
	if err != nil {
		f.t.Error(err)
		return
	}
	res.Body.Close()
}

func client(t *testing.T, base string) *Client {
	t.Helper()
	c, err := New(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSignsInAfreshWithPKCEAndCallsTheAPI(t *testing.T) {
	f := newFake(t)
	c, ctx := client(t, f.url+"/"), context.Background()
	token, err := c.SignIn(ctx, f.browse)
	if err != nil || token != "the-token" {
		t.Fatal(token, err)
	}
	for k, want := range map[string]string{"client_id": "relay-cli", "response_type": "code", "scope": "openid", "prompt": "login",
		"kc_idp_hint": "folkid", "code_challenge_method": "S256", "existing": "1"} {
		if f.asked.Get(k) != want {
			t.Errorf("%s=%q", k, f.asked.Get(k))
		}
	}
	redirect, err := url.Parse(f.asked.Get("redirect_uri"))
	if err != nil || redirect.Hostname() != "127.0.0.1" || redirect.Path != "/callback" {
		t.Errorf("redirect %v %v", redirect, err)
	}
	if len(f.asked.Get("state")) < 32 || len(f.verifier) < 43 {
		t.Errorf("state %q verifier %q", f.asked.Get("state"), f.verifier)
	}

	me, err := c.Me(ctx, token)
	if err != nil || me.Name != "Test Person" {
		t.Errorf("%+v %v", me, err)
	}
	list, err := c.Relays(ctx, token)
	if err != nil || len(list) != 1 || list[0].ID != "r1" {
		t.Errorf("%+v %v", list, err)
	}
	joined, err := c.Join(ctx, token, "CODE")
	if err != nil || joined.Label != "shop" {
		t.Errorf("%+v %v", joined, err)
	}
	e, err := c.Enrol(ctx, token, "r1", "KEY", "laptop", "consumer")
	if err != nil || e.Address != "10.88.0.2" || e.RelayPublicKey != "RK" {
		t.Errorf("%+v %v", e, err)
	}
	want := []string{"GET /v1/me", "GET /v1/relays", `POST /v1/join {"code":"CODE"}`,
		`POST /v1/relays/r1/devices {"name":"laptop","public_key":"KEY","role":"consumer"}`}
	if strings.Join(f.requests, "\n") != strings.Join(want, "\n") {
		t.Errorf("%q", f.requests)
	}
}

func TestSignInRefusesAnswersThatAreNotItsOwn(t *testing.T) {
	for name, c := range map[string]struct {
		answer func(url.Values) url.Values
		want   string
	}{
		"wrong state": {func(v url.Values) url.Values { v.Set("state", "other"); return v }, "state"},
		"refused": {func(v url.Values) url.Values {
			return url.Values{"state": v["state"], "error": {"access_denied"}}
		}, "access_denied"},
		"wrong code": {func(v url.Values) url.Values { v.Set("code", "other"); return v }, "400"},
	} {
		f := newFake(t)
		f.answer = c.answer
		if _, err := client(t, f.url).SignIn(context.Background(), f.browse); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSignInStopsWhenCancelled(t *testing.T) {
	f := newFake(t)
	ctx, cancel := context.WithCancel(context.Background())
	var redirect string
	_, err := client(t, f.url).SignIn(ctx, func(page string) {
		u, _ := url.Parse(page)
		redirect = u.Query().Get("redirect_uri")
		cancel()
	})
	if err == nil {
		t.Fatal("no error")
	}
	if _, err := http.Get(redirect); err == nil {
		t.Error("still listening")
	}
}

// Tokens and join codes must not cross the network in the clear.
func TestOnlyHTTPSOrThisMachine(t *testing.T) {
	for _, ok := range []string{"https://relay.example", "https://relay.example:8443/", "http://127.0.0.1:3090", "http://localhost:3090", "http://[::1]:1"} {
		if _, err := New(ok, nil); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "relay.example", "http://relay.example", "http://10.88.0.1", "http://127.0.0.1.evil.example", "ftp://x", "https://user:pw@relay.example", "https://relay.example/?a=1"} {
		if _, err := New(bad, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// The API cannot send the sign-in somewhere unprotected either.
	f := newFake(t)
	f.config = `{"issuer":"http://id.example/realms/folkid","client_id":"relay-cli"}`
	shown := false
	if _, err := client(t, f.url).SignIn(context.Background(), func(string) { shown = true }); err == nil || shown {
		t.Errorf("%v shown=%v", err, shown)
	}
}

func TestReportsWhatTheAPIRefuses(t *testing.T) {
	f := newFake(t)
	f.status = http.StatusConflict
	_, err := client(t, f.url).Join(context.Background(), "the-token", "c")
	if err == nil || !strings.Contains(err.Error(), "the API says why") || !strings.Contains(err.Error(), "409") {
		t.Errorf("%v", err)
	}
}

func TestFindsOwnDevicesAndRenewsOne(t *testing.T) {
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		io.WriteString(w, `{"devices":[{"id":"d1","name":"laptop","public_key":"K"}]}`)
	}))
	defer srv.Close()
	c, ctx := client(t, srv.URL), context.Background()
	devices, err := c.Devices(ctx, "t")
	if err != nil || len(devices) != 1 || devices[0] != (Device{ID: "d1", Name: "laptop", PublicKey: "K"}) {
		t.Fatalf("%+v %v", devices, err)
	}
	if err := c.Renew(ctx, "t", "d1"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(requests, "\n") != "GET /v1/me/devices Bearer t\nPOST /v1/me/devices/d1/session Bearer t" {
		t.Errorf("%q", requests)
	}
}
