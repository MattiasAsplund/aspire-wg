package cli

import (
	"context"
	"regexp"
	"strings"
	"testing"
)

// run executes one command and returns what it printed.
func run(t *testing.T, env Env, args ...string) (string, error) {
	t.Helper()
	out := env.Out.(interface {
		String() string
		Reset()
	})
	out.Reset()
	err := Run(context.Background(), env, args)
	return out.String(), err
}

func mustRun(t *testing.T, env Env, args ...string) string {
	t.Helper()
	out, err := run(t, env, args...)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return out
}

var idRE = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}`)

func TestRelayCreateAndList(t *testing.T) {
	env, _, _ := twoTenants(t)
	id := idRE.FindString(mustRun(t, env, "relay", "create", "My shop"))
	if id == "" {
		t.Fatal("create printed no relay ID")
	}
	list := mustRun(t, env, "relay", "list")
	for _, want := range []string{"default", id + "  My shop", "dev (server) 10.88.0.3  ports 5000", "biz (consumer) 10.88.0.2"} {
		if !strings.Contains(list, want) {
			t.Errorf("list lacks %q:\n%s", want, list)
		}
	}
}

func TestRelayCommandRejectsBadUse(t *testing.T) {
	env, _, _ := twoTenants(t)
	before := mustRun(t, env, "relay", "list")
	for _, args := range [][]string{
		{"relay"}, {"relay", "bogus"}, {"relay", "create"}, {"relay", "create", "two", "words"}, {"relay", "create", "a\nb"},
		{"relay", "list", "extra"}, {"relay", "delete"}, {"relay", "delete", "no-such-id"},
	} {
		if _, err := run(t, env, args...); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
	if after := mustRun(t, env, "relay", "list"); after != before {
		t.Errorf("a refused command changed something:\n%s", after)
	}
	client, _, _ := newEnv(t)
	if _, err := run(t, client, "relay", "list"); err == nil {
		t.Error("accepted on a machine that is not a relay host")
	}
}

func TestRelayDeleteWithdrawsItsAccessAtOnce(t *testing.T) {
	env, r, s := twoTenants(t)
	id := s.Relays()[1].ID // relay a
	mustRun(t, env, "relay", "delete", id)
	got := lastScript(t, r)
	if strings.Contains(got, ". 5000") || !strings.Contains(got, ". 6000") {
		t.Errorf("after deleting relay a:\n%s", got)
	}
	if strings.Contains(mustRun(t, env, "relay", "list"), id) {
		t.Error("still listed")
	}
}

func TestInviteGoesToTheNamedRelay(t *testing.T) {
	env, _, s := twoTenants(t)
	b := s.Relays()[2].ID
	out := mustRun(t, env, "invite", "--relay-id", b, "--role", "consumer")
	m := joinLine.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no join line:\n%s", out)
	}
	member, err := s.Redeem(m[1], "new", strings.Repeat("N", 43)+"=")
	if err != nil || member.RelayID != b {
		t.Fatalf("%+v %v", member, err)
	}
}

// With several relays, guessing which one is meant could hand access to the
// wrong tenant.
func TestInviteAndRevokeNeedARelayOnceThereAreSeveral(t *testing.T) {
	env, _, _ := twoTenants(t)
	before := mustRun(t, env, "relay", "list")
	for _, args := range [][]string{
		{"invite", "--role", "consumer"},
		{"revoke", "biz"},
		{"invite", "--relay-id", "no-such-id", "--role", "consumer"},
		{"revoke", "--relay-id", "no-such-id", "biz"},
	} {
		_, err := run(t, env, args...)
		if err == nil || !strings.Contains(err.Error(), "relay list") {
			t.Errorf("%q: want an error pointing at `relay list`, got %v", args, err)
		}
	}
	if after := mustRun(t, env, "relay", "list"); after != before {
		t.Errorf("a refused command changed something:\n%s", after)
	}
}

func TestRevokeReachesOnlyTheNamedRelayAtOnce(t *testing.T) {
	env, r, s := twoTenants(t)
	a := s.Relays()[1].ID
	mustRun(t, env, "revoke", "--relay-id", a, "biz") // relay b has a "biz" too
	got := lastScript(t, r)
	if strings.Contains(got, ". 5000") || !strings.Contains(got, ". 6000") {
		t.Errorf("after revoke:\n%s", got)
	}
}

func TestASingleRelayNeedsNoID(t *testing.T) {
	env, _, _ := newEnv(t)
	initRelay(t, env)
	n, _ := loadNetwork(env)
	s, _ := openStore(env, n)
	// The only relay, but no longer the one init made.
	if err := s.DeleteRelay(s.Relays()[0].ID); err != nil {
		t.Fatal(err)
	}
	only, _ := s.CreateRelay("only")
	out := mustRun(t, env, "invite", "--role", "server")
	m := joinLine.FindStringSubmatch(out)
	member, err := s.Redeem(m[1], "dev", strings.Repeat("N", 43)+"=")
	if err != nil || member.RelayID != only.ID {
		t.Fatalf("%+v %v", member, err)
	}
	mustRun(t, env, "revoke", "dev")
}
