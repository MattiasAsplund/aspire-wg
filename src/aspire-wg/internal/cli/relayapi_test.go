package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

// fakeRelayAPI is the relay API and its identity provider, signing in anyone.
type fakeRelayAPI struct {
	url      string
	calls    []string
	signIns  int
	address  string
	relayKey string
	role     string // forced on the enrolment answer, when set
	mine     string // the public key the API lists as the person's device
}

func newFakeRelayAPI(t *testing.T) *fakeRelayAPI {
	f := &fakeRelayAPI{address: "10.88.0.3", relayKey: "UmVsYXlSZWxheVJlbGF5UmVsYXlSZWxheVJlbGF5UmVsYXk="}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]string{"issuer": f.url, "client_id": "relay-cli"})
	})
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]string{"authorization_endpoint": f.url + "/auth", "token_endpoint": f.url + "/token"})
	})
	mux.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		f.signIns++
		back := url.Values{"code": {"c"}, "state": {r.URL.Query().Get("state")}}
		http.Redirect(w, r, r.URL.Query().Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) { reply(w, map[string]string{"access_token": "t"}) })
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.calls = append(f.calls, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)))
		var req struct{ Role string }
		json.Unmarshal(body, &req)
		if f.role != "" {
			req.Role = f.role
		}
		switch r.URL.Path {
		case "/v1/me/devices":
			reply(w, map[string]any{"devices": []map[string]string{{"id": "d-other", "name": "phone", "public_key": "other"},
				{"id": "d-mine", "name": "laptop", "public_key": f.mine}}})
		case "/v1/me/devices/d-mine/session":
			w.WriteHeader(http.StatusNoContent)
		case "/v1/me":
			reply(w, map[string]string{"id": "p1", "name": "Test Person"})
		case "/v1/relays":
			reply(w, map[string]any{"relays": []map[string]string{{"id": "r-own", "label": "shop", "role": "owner"}}})
		case "/v1/join":
			reply(w, map[string]string{"id": "r-joined", "label": "shop", "role": "member"})
		default:
			reply(w, map[string]string{"relay_id": strings.Split(r.URL.Path, "/")[3], "role": req.Role, "address": f.address,
				"subnet": "10.88.0.0/24", "endpoint": "relay.example:51820", "relay_public_key": f.relayKey})
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// relayEnv is an environment whose "browser" follows the sign-in page.
func relayEnv(t *testing.T) (Env, *fakeRunner, func() string) {
	env, r, out := newEnv(t)
	env.OpenBrowser = func(page string) {
		res, err := http.Get(page)
		if err != nil {
			t.Error(err)
			return
		}
		res.Body.Close()
	}
	return env, r, out.String
}

func runCLI(env Env, args ...string) error { return Run(context.Background(), env, args) }

func TestLoginShowsWhoYouAreAndYourRelays(t *testing.T) {
	f := newFakeRelayAPI(t)
	env, _, out := relayEnv(t)
	if err := runCLI(env, "login", "--relay-api", f.url); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{f.url + "/auth?", "Test Person", "r-own", "shop", "owner"} {
		if !strings.Contains(out(), want) {
			t.Errorf("no %q in:\n%s", want, out())
		}
	}
	if entries, _ := os.ReadDir(env.Dir); len(entries) != 0 {
		t.Errorf("wrote %v", entries)
	}
}

func TestJoinByLinkMakesAConsumer(t *testing.T) {
	for _, link := range []string{"https://relay.example/join#THE-CODE", "THE-CODE"} {
		f := newFakeRelayAPI(t)
		env, r, out := relayEnv(t)
		if err := runCLI(env, "join", link, "--relay-api", f.url, "--name", "laptop"); err != nil {
			t.Fatal(err)
		}
		if f.calls[0] != `POST /v1/join {"code":"THE-CODE"}` || !strings.HasPrefix(f.calls[1], "POST /v1/relays/r-joined/devices ") ||
			!strings.Contains(f.calls[1], `"name":"laptop"`) || !strings.Contains(f.calls[1], `"role":"consumer"`) || f.signIns != 1 {
			t.Errorf("%q, %d sign-ins", f.calls, f.signIns)
		}
		conf := read(t, env.path("wg0.conf"))
		for _, want := range []string{"Address = 10.88.0.3/24", "PublicKey = " + f.relayKey, "Endpoint = relay.example:51820", "PrivateKey = "} {
			if !strings.Contains(conf, want) {
				t.Errorf("no %q in:\n%s", want, conf)
			}
		}
		key := strings.TrimSpace(read(t, env.path("private.key")))
		if strings.Contains(strings.Join(f.calls, " "), key) || strings.Contains(out(), key) {
			t.Error("the private key left the machine")
		}
		if exists(env.path("vpn-address")) {
			t.Error("a consumer publishes nothing")
		}
		if !strings.Contains(out(), "aspire-wg up") || !strings.Contains(out(), "r-joined") {
			t.Errorf("output:\n%s", out())
		}
		for _, c := range r.calls {
			if c.name != "wg" {
				t.Errorf("ran %v", c)
			}
		}
	}
}

func TestJoinOwnRelayAsServerAndThenAnother(t *testing.T) {
	f := newFakeRelayAPI(t)
	env, r, out := relayEnv(t)
	if err := runCLI(env, "join", "--relay-api", f.url, "--relay", "r-own", "--mode", "server", "--name", "dev"); err != nil {
		t.Fatal(err)
	}
	if read(t, env.path("vpn-address")) != "10.88.0.3/24\n" || !strings.Contains(f.calls[0], `"role":"server"`) {
		t.Errorf("%q %q", read(t, env.path("vpn-address")), f.calls)
	}
	conf, key := read(t, env.path("wg0.conf")), f.calls[0][strings.Index(f.calls[0], `"public_key"`):]
	made := len(r.calls)
	// A second relay: the same key, and the tunnel is left alone.
	if err := runCLI(env, "join", "CODE", "--relay-api", f.url, "--name", "dev"); err != nil {
		t.Fatal(err)
	}
	last := f.calls[len(f.calls)-1]
	if read(t, env.path("wg0.conf")) != conf || !strings.HasSuffix(last, strings.Replace(key, "server", "consumer", 1)) {
		t.Errorf("%q / %q", last, key)
	}
	for _, c := range r.calls[made:] {
		if c.args[0] == "genkey" {
			t.Error("made a new key")
		}
	}
	if !strings.Contains(out(), "tunnel is unchanged") {
		t.Errorf("output:\n%s", out())
	}
}

func TestJoinRefusesAnotherRelayHost(t *testing.T) {
	f := newFakeRelayAPI(t)
	env, _, _ := relayEnv(t)
	if err := runCLI(env, "join", "CODE", "--relay-api", f.url, "--name", "laptop"); err != nil {
		t.Fatal(err)
	}
	conf := read(t, env.path("wg0.conf"))
	for name, change := range map[string]func(){
		"key":     func() { f.relayKey = "b3RoZXJvdGhlcm90aGVyb3RoZXJvdGhlcm90aGVyb3Q=" },
		"address": func() { f.address = "10.88.0.9" },
	} {
		was, wasKey := f.address, f.relayKey
		change()
		if err := runCLI(env, "join", "CODE", "--relay-api", f.url, "--name", "laptop"); err == nil || !strings.Contains(err.Error(), "another relay host") {
			t.Errorf("%s: %v", name, err)
		}
		f.address, f.relayKey = was, wasKey
	}
	if read(t, env.path("wg0.conf")) != conf {
		t.Error("configuration changed")
	}
}

func TestJoinThroughTheAPIChecksBeforeSigningIn(t *testing.T) {
	f := newFakeRelayAPI(t)
	for name, args := range map[string][]string{
		"neither":          {},
		"both":             {"CODE", "--relay", "r", "--mode", "server"},
		"own without mode": {"--relay", "r"},
		"bad mode":         {"--relay", "r", "--mode", "admin"},
		"server by link":   {"CODE", "--mode", "server"},
		"bad name":         {"CODE", "--name", "my laptop"},
		"unknown flag":     {"CODE", "--unknown"},
		"two codes":        {"CODE", "OTHER"},
	} {
		env, _, _ := relayEnv(t)
		if err := runCLI(env, append([]string{"join", "--relay-api", f.url}, args...)...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if f.signIns != 0 {
		t.Errorf("signed in %d times", f.signIns)
	}
	// The relay host itself, and a configuration that is not ours.
	for name, prepare := range map[string]func(Env){
		"relay host":     func(e Env) { os.WriteFile(e.path("network.json"), []byte("{}"), 0o600) },
		"foreign tunnel": func(e Env) { os.WriteFile(e.path("wg0.conf"), []byte("[Interface]\n"), 0o600) },
	} {
		env, _, _ := relayEnv(t)
		prepare(env)
		if err := runCLI(env, "join", "CODE", "--relay-api", f.url, "--name", "laptop"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if f.signIns != 0 {
		t.Errorf("signed in %d times", f.signIns)
	}
}

func TestJoinWritesNothingWhenTheAnswerIsNotWhatWasAsked(t *testing.T) {
	f := newFakeRelayAPI(t)
	f.role = "server"
	env, _, _ := relayEnv(t)
	if err := runCLI(env, "join", "CODE", "--relay-api", f.url, "--name", "laptop"); err == nil {
		t.Fatal("accepted")
	}
	if exists(env.path("wg0.conf")) || exists(env.path("vpn-address")) {
		t.Error("wrote configuration")
	}
}

func TestRenewStartsThisMachinesHourAgain(t *testing.T) {
	f := newFakeRelayAPI(t)
	env, _, out := relayEnv(t)
	if err := runCLI(env, "join", "CODE", "--relay-api", f.url, "--name", "laptop"); err != nil {
		t.Fatal(err)
	}
	pub := f.calls[1][strings.Index(f.calls[1], `"public_key":"`)+14:]
	f.mine = pub[:strings.Index(pub, `"`)]
	f.calls = nil
	if err := runCLI(env, "renew", "--relay-api", f.url); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.calls, "|") != "GET /v1/me/devices|POST /v1/me/devices/d-mine/session" || f.signIns != 2 {
		t.Errorf("%q, %d sign-ins", f.calls, f.signIns)
	}
	if !strings.Contains(out(), "renewed") {
		t.Errorf("output:\n%s", out())
	}
}

func TestRenewRefuses(t *testing.T) {
	f := newFakeRelayAPI(t)
	env, _, _ := relayEnv(t)
	// Not enrolled: nothing to renew, and nobody is asked to sign in.
	if err := runCLI(env, "renew", "--relay-api", f.url); err == nil || f.signIns != 0 {
		t.Errorf("%v, %d sign-ins", err, f.signIns)
	}
	if err := runCLI(env, "renew"); err == nil {
		t.Error("without the API")
	}
	// Enrolled, but not as this person's device.
	if err := runCLI(env, "join", "CODE", "--relay-api", f.url, "--name", "laptop"); err != nil {
		t.Fatal(err)
	}
	f.mine = "someone elses key"
	f.calls = nil
	if err := runCLI(env, "renew", "--relay-api", f.url); err == nil || !strings.Contains(err.Error(), "join") {
		t.Errorf("%v", err)
	}
	if len(f.calls) != 1 {
		t.Errorf("%q", f.calls)
	}
}
