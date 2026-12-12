package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"aspirewg/internal/enroll"
)

// enrolled is a relay host with its default relay, a second relay, and a machine
// that has joined the default relay as a consumer.
type enrolled struct {
	relay, client Env
	second        string   // ID of the second relay
	key           string   // the relay host's public key
	urls          []string // where the client sent its second joins
}

func newEnrolled(t *testing.T) *enrolled {
	t.Helper()
	relayEnv, _, relayOut := newEnv(t)
	initRelay(t, relayEnv)
	h, err := ServeHandler(relayEnv)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	client, _, _ := newEnv(t)
	tok, key := invite(t, relayEnv, relayOut, "consumer")
	mustRun(t, client, "join", tok, "--relay", srv.URL, "--relay-key", key, "--name", "biz")

	e := &enrolled{relay: relayEnv, client: client, key: key}
	e.second = idRE.FindString(mustRun(t, relayEnv, "relay", "create", "second"))
	// Stands in for the tunnel: the request arrives from the client's VPN address.
	e.client.AddMembership = func(_ context.Context, u string, req enroll.MembershipRequest) (enroll.MembershipResponse, error) {
		e.urls = append(e.urls, u)
		body, _ := json.Marshal(req)
		r := httptest.NewRequest(http.MethodPost, "/v1/memberships", strings.NewReader(string(body)))
		r.RemoteAddr = "10.88.0.2:40000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var resp enroll.MembershipResponse
		if w.Code != http.StatusOK {
			return resp, fmt.Errorf("refused (%d): %s", w.Code, w.Body)
		}
		return resp, json.Unmarshal(w.Body.Bytes(), &resp)
	}
	return e
}

func (e *enrolled) invite(t *testing.T, role string) string {
	t.Helper()
	m := joinLine.FindStringSubmatch(mustRun(t, e.relay, "invite", "--relay-id", e.second, "--role", role))
	if m == nil {
		t.Fatal("no join line")
	}
	return m[1]
}

func TestJoinOnAnEnrolledMachineAddsARelayAndKeepsItsTunnel(t *testing.T) {
	e := newEnrolled(t)
	conf, private := read(t, e.client.path("wg0.conf")), read(t, e.client.path("private.key"))
	out := mustRun(t, e.client, "join", e.invite(t, "consumer"), "--relay", "http://relay.example.com:8443", "--relay-key", e.key, "--name", "anna")
	if !strings.Contains(out, e.second) {
		t.Errorf("output does not name the relay:\n%s", out)
	}
	if want := "http://10.88.0.1:8443"; len(e.urls) != 1 || e.urls[0] != want {
		t.Errorf("sent to %v, want the relay's VPN address %s", e.urls, want)
	}
	if read(t, e.client.path("wg0.conf")) != conf || read(t, e.client.path("private.key")) != private {
		t.Error("tunnel configuration changed")
	}
	if list := mustRun(t, e.relay, "relay", "list"); !strings.Contains(list, "anna (consumer) 10.88.0.2") {
		t.Errorf("not a member:\n%s", list)
	}
	if exists(e.client.path("vpn-address")) {
		t.Error("a consumer publishes no address")
	}
}

// A consumer that becomes a server somewhere has to be able to run expose.
func TestSecondJoinAsServerPublishesTheAddress(t *testing.T) {
	e := newEnrolled(t)
	mustRun(t, e.client, "join", e.invite(t, "server"), "--name", "dev")
	if got := strings.TrimSpace(read(t, e.client.path("vpn-address"))); got != "10.88.0.2/24" {
		t.Errorf("vpn-address %q", got)
	}
	if want := "http://10.88.0.1:51821"; e.urls[0] != want {
		t.Errorf("sent to %v", e.urls)
	}
}

func TestSecondJoinSendsNothingToAnotherRelayHost(t *testing.T) {
	e := newEnrolled(t)
	_, err := run(t, e.client, "join", e.invite(t, "consumer"), "--relay-key", "SOMEOTHERKEY=", "--name", "anna")
	if err == nil || len(e.urls) != 0 {
		t.Fatalf("err=%v sent=%v", err, e.urls)
	}
}

func TestSecondJoinHonoursTheExpectedRole(t *testing.T) {
	e := newEnrolled(t)
	tok := e.invite(t, "server")
	if _, err := run(t, e.client, "join", tok, "--name", "anna", "--mode", "consumer"); err == nil {
		t.Fatal("role mismatch accepted")
	}
	if strings.Contains(mustRun(t, e.relay, "relay", "list"), "anna") {
		t.Error("joined despite the mismatch")
	}
	mustRun(t, e.client, "join", tok, "--name", "anna", "--mode", "server")
}

func TestSecondJoinSaysToBringTheTunnelUp(t *testing.T) {
	e := newEnrolled(t)
	e.client.AddMembership = func(context.Context, string, enroll.MembershipRequest) (enroll.MembershipResponse, error) {
		return enroll.MembershipResponse{}, &url.Error{Op: "Post", URL: "x", Err: errors.New("no route to host")}
	}
	_, err := run(t, e.client, "join", "tok", "--name", "anna")
	if err == nil || !strings.Contains(err.Error(), "aspire-wg up") {
		t.Fatalf("got %v", err)
	}
}

func TestTheRelayHostCannotJoin(t *testing.T) {
	e := newEnrolled(t)
	e.relay.AddMembership = e.client.AddMembership
	_, err := run(t, e.relay, "join", "tok", "--relay", "http://x:1", "--name", "me")
	if err == nil || len(e.urls) != 0 {
		t.Fatalf("err=%v sent=%v", err, e.urls)
	}
}

func TestFirstJoinNamesTheRelay(t *testing.T) {
	e := newEnrolled(t)
	h, _ := ServeHandler(e.relay)
	srv := httptest.NewServer(h)
	defer srv.Close()
	fresh, _, _ := newEnv(t)
	r := fresh.Runner.(*fakeRunner)
	r.n = 40
	out := mustRun(t, fresh, "join", e.invite(t, "consumer"), "--relay", srv.URL, "--name", "bo")
	if !strings.Contains(out, e.second) {
		t.Errorf("output does not name the relay:\n%s", out)
	}
}
