package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/enroll"
	"aspirewg/internal/filelock"
	"aspirewg/internal/wgkey"
)

// joinable is a relay serving enrolment, with an invite for the role.
func joinable(t *testing.T, role string) (relayEnv Env, url, token, key string) {
	t.Helper()
	relayEnv, _, out := newEnv(t)
	initRelay(t, relayEnv)
	h, err := ServeHandler(relayEnv)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	tok, key := invite(t, relayEnv, out, role)
	return relayEnv, srv.URL, tok, key
}

func TestJoinEndToEnd(t *testing.T) {
	relayEnv, url, tok, relayKey := joinable(t, "server")
	env, r, _ := newEnv(t)
	out := mustRun(t, env, "join", tok, "--relay", url, "--relay-key", relayKey, "--name", "dev", "--mode", "server")
	conf := read(t, filepath.Join(env.Dir, "wg0.conf"))
	for _, want := range []string{"Address = 10.88.0.2/24", "Endpoint = relay.example.com:51820", "PublicKey = " + relayKey, "PersistentKeepalive = 25"} {
		if !strings.Contains(conf, want) {
			t.Errorf("client conf missing %q:\n%s", want, conf)
		}
	}
	for _, f := range []string{"wg0.conf", "private.key"} {
		if fi, err := os.Stat(env.path(f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s must be 0600", f)
		}
	}
	public, err := wgkey.Public(strings.TrimSpace(read(t, env.path("private.key"))))
	if err != nil {
		t.Fatal(err)
	}
	if m := storeOf(t, relayEnv).Members(storeOf(t, relayEnv).Relays()[0].ID); len(m) != 1 || m[0].PublicKey != public {
		t.Errorf("registered %+v, key %s", m, public)
	}
	if !strings.Contains(out, "with address 10.88.0.2") || !strings.Contains(out, "aspire-wg expose") {
		t.Errorf("output:\n%s", out)
	}
	if len(r.calls) != 0 {
		t.Errorf("join needs no other programs, ran %v", r.calls)
	}
}

func TestConsumerJoinSaysHowToConnect(t *testing.T) {
	_, url, tok, _ := joinable(t, "consumer")
	env, _, _ := newEnv(t)
	if out := mustRun(t, env, "join", tok, "--relay", url, "--name", "biz"); !strings.Contains(out, "aspire-wg connect") {
		t.Errorf("output:\n%s", out)
	}
}

func TestJoinRejectsWrongRelayKeyAndWritesNothing(t *testing.T) {
	_, url, tok, _ := joinable(t, "consumer")
	env, _, _ := newEnv(t)
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	if _, err := run(t, env, "join", tok, "--relay", url, "--relay-key", other, "--name", "biz"); err == nil {
		t.Fatal("pin mismatch must fail")
	}
	if exists(env.path("wg0.conf")) || exists(env.path("private.key")) {
		t.Fatal("config written despite pin mismatch")
	}
}

func TestJoinRejectsRoleMismatch(t *testing.T) {
	_, url, tok, key := joinable(t, "consumer")
	env, _, _ := newEnv(t)
	if _, err := run(t, env, "join", tok, "--relay", url, "--relay-key", key, "--name", "x", "--mode", "server"); err == nil {
		t.Fatal("invite is for consumer; --mode server must fail")
	}
}

func TestJoinRefusesExistingConfigAndBadToken(t *testing.T) {
	_, url, _, _ := joinable(t, "consumer")
	env, _, _ := newEnv(t)
	withTunnel(&env)
	if _, err := run(t, env, "join", "bogus", "--relay", url, "--name", "x"); err == nil {
		t.Fatal("bad token must fail")
	}
	os.WriteFile(filepath.Join(env.Dir, "wg0.conf"), []byte("keep"), 0o600)
	if _, err := run(t, env, "join", "whatever", "--relay", url, "--name", "x"); err == nil {
		t.Fatal("must refuse to overwrite existing config")
	}
	if read(t, filepath.Join(env.Dir, "wg0.conf")) != "keep" {
		t.Fatal("existing config modified")
	}
}

// enrolled is a relay host with its default relay, a second relay, and a machine
// that has joined the default relay as a consumer.
type enrolled struct {
	relay, client Env
	tunnel        *fakeTunnel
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
	e.tunnel = withTunnel(&e.client)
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
	// It made a tunnel of its own for the request, and took it down again.
	if e.tunnel.config.PrivateKey != strings.TrimSpace(private) || !e.tunnel.closed {
		t.Errorf("tunnel %+v closed=%v", e.tunnel.config, e.tunnel.closed)
	}
	if list := mustRun(t, e.relay, "relay", "list"); !strings.Contains(list, "anna (consumer) 10.88.0.2") {
		t.Errorf("not a member:\n%s", list)
	}
}

// Two tunnels with one key would take the connection from each other.
func TestSecondJoinRefusesWhileTheTunnelIsInUse(t *testing.T) {
	e := newEnrolled(t)
	release, err := filelock.Try(e.client.path("tunnel.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	_, err = run(t, e.client, "join", e.invite(t, "consumer"), "--name", "anna")
	if err == nil || !strings.Contains(err.Error(), "stop") || len(e.urls) != 0 || e.tunnel.config.PrivateKey != "" {
		t.Fatalf("err=%v sent=%v", err, e.urls)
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

func TestSecondJoinSaysWhenTheRelayCannotBeReached(t *testing.T) {
	e := newEnrolled(t)
	e.client.AddMembership = func(context.Context, string, enroll.MembershipRequest) (enroll.MembershipResponse, error) {
		return enroll.MembershipResponse{}, &url.Error{Op: "Post", URL: "x", Err: errors.New("no route to host")}
	}
	_, err := run(t, e.client, "join", "tok", "--name", "anna")
	if err == nil || !strings.Contains(err.Error(), "aspire-wg serve") {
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
	out := mustRun(t, fresh, "join", e.invite(t, "consumer"), "--relay", srv.URL, "--name", "bo")
	if !strings.Contains(out, e.second) {
		t.Errorf("output does not name the relay:\n%s", out)
	}
}

func TestUnknownCommandAndNoArgs(t *testing.T) {
	env, _, _ := newEnv(t)
	for _, a := range [][]string{{}, {"frobnicate"}} {
		if err := Run(context.Background(), env, a); err == nil {
			t.Errorf("%v: expected error", a)
		}
	}
}

func TestFormatStatus(t *testing.T) {
	now := time.Unix(1_000_100, 0)
	dump := "PRIV\tPUB\t51820\toff\n" + // interface line
		"PEERA=\t(none)\t1.2.3.4:5555\t10.88.0.2/32\t1000000\t2048\t4096\t25\n" +
		"PEERB=\t(none)\t(none)\t10.88.0.3/32\t0\t0\t0\t25\n"
	out := FormatStatus(dump, now)
	for _, want := range []string{"PEERA=", "handshake 1m40s ago", "rx 2.0 KiB", "tx 4.0 KiB", "PEERB=", "no handshake"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "PRIV") {
		t.Error("private key must never be printed")
	}
}

// ---- reset ----

var stateFiles = []string{
	"private.key", "wg0.conf", "network.json", "state.json", "state.json.lock", "vpn-address", "status", "tunnel.lock",
	"private.key.tmp", "wg0.conf.tmp", "network.json.tmp", "state.json.tmp", "vpn-address.tmp", "status.tmp",
	"state.json.v1", "state.json.v1.tmp",
}

func resetEnv(t *testing.T, files ...string) (Env, *fakeRunner) {
	t.Helper()
	env, r, _ := newEnv(t)
	env.Dir = filepath.Join(t.TempDir(), "aspire-wg")
	if err := os.Mkdir(env.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(env.path(f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return env, r
}

func TestResetRemovesAllStateAndTheDirectory(t *testing.T) {
	env, r := resetEnv(t, stateFiles...)
	mustRun(t, env, "--reset")
	if exists(env.Dir) {
		left, _ := os.ReadDir(env.Dir)
		t.Errorf("directory still there with %v", left)
	}
	if len(r.calls) != 0 {
		t.Errorf("ran %v", r.calls)
	}
}

func TestResetKeepsFilesItDidNotCreate(t *testing.T) {
	env, _ := resetEnv(t, "private.key", "notes.txt")
	out := mustRun(t, env, "--reset")
	if exists(env.path("private.key")) || !exists(env.path("notes.txt")) {
		t.Error("want private.key removed and notes.txt kept")
	}
	if !strings.Contains(out, "kept "+env.Dir) {
		t.Errorf("output does not say the directory was kept:\n%s", out)
	}
}

func TestResetRemovesNothingWhileTheTunnelRuns(t *testing.T) {
	env, _ := resetEnv(t, "private.key", "wg0.conf")
	release, err := filelock.Try(env.path("tunnel.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := run(t, env, "--reset"); err == nil || !strings.Contains(err.Error(), "stop") {
		t.Errorf("err %v", err)
	}
	if !exists(env.path("wg0.conf")) || !exists(env.path("private.key")) {
		t.Error("files removed")
	}
}

func TestResetWithoutConfigurationSucceeds(t *testing.T) {
	env, _ := resetEnv(t)
	os.Remove(env.Dir)
	mustRun(t, env, "--reset")
}

func TestResetRefusesArgumentsAndAReadOnlyDirectory(t *testing.T) {
	env, _ := resetEnv(t, "private.key")
	if _, err := run(t, env, "--reset", "extra"); err == nil || !exists(env.path("private.key")) {
		t.Errorf("extra argument: err %v", err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	os.Chmod(env.Dir, 0o500)
	t.Cleanup(func() { os.Chmod(env.Dir, 0o700) })
	if _, err := run(t, env, "--reset"); err == nil {
		t.Error("read-only directory accepted")
	}
}
