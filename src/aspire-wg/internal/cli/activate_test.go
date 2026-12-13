package cli

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/enroll"
	"aspirewg/internal/wgconf"
)

func sessionScript(a string) string { return wgconf.SessionScript(netip.MustParseAddr(a)) }

func TestActivateStartsTheConsumersSession(t *testing.T) {
	env, r, s := twoTenants(t)
	b := s.Relays()[2].ID // after "default" and "a"
	out := mustRun(t, env, "activate", "--relay-id", b, "biz")
	if got := scripts(r); !slices.Equal(got, []string{sessionScript("10.88.0.4")}) {
		t.Errorf("ran %q", got)
	}
	if !strings.Contains(out, "biz (10.88.0.4)") || !strings.Contains(out, "an hour") {
		t.Errorf("unexpected output %q", out)
	}
}

func TestActivateRefuses(t *testing.T) {
	env, r, s := twoTenants(t)
	a := s.Relays()[1].ID
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no name":           {[]string{"activate"}, "usage"},
		"unnamed relay":     {[]string{"activate", "biz"}, "--relay-id"},
		"unknown member":    {[]string{"activate", "--relay-id", a, "nobody"}, "no member"},
		"a server":          {[]string{"activate", "--relay-id", a, "dev"}, "server"},
		"unknown relay":     {[]string{"activate", "--relay-id", "no-such", "biz"}, "no-such"},
		"two names at once": {[]string{"activate", "--relay-id", a, "biz", "dev"}, "usage"},
	} {
		if _, err := run(t, env, c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	if got := scripts(r); got != nil {
		t.Errorf("a refused command ran nft: %q", got)
	}
}

func TestActivateReportsAFirewallFailure(t *testing.T) {
	env, r, s := twoTenants(t)
	r.fail = map[string]error{"nft": errors.New("No such file or directory")}
	out, err := run(t, env, "activate", "--relay-id", s.Relays()[1].ID, "biz")
	if err == nil || !strings.Contains(err.Error(), "aspire-wg up") || strings.Contains(out, "an hour") {
		t.Errorf("got %v %q", err, out)
	}
}

// joinConsumer enrols a consumer through the handler `serve` uses.
func joinConsumer(t *testing.T, env Env) (enroll.JoinResponse, error) {
	t.Helper()
	n, _ := loadNetwork(env)
	s, _ := openStore(env, n)
	id, err := s.DefaultRelay()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.Invite(id, wgconf.RoleConsumer, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h, err := ServeHandler(env)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	return enroll.Join(context.Background(), srv.URL, enroll.JoinRequest{Token: tok, Name: "anna", PublicKey: strings.Repeat("Z", 43) + "="})
}

func TestServeStartsTheSessionOfAJoiningConsumer(t *testing.T) {
	env, r, _ := twoTenants(t)
	resp, err := joinConsumer(t, env)
	if err != nil {
		t.Fatal(err)
	}
	if got := scripts(r); len(got) == 0 || got[len(got)-1] != sessionScript(resp.Address) {
		t.Errorf("ran %q", got)
	}
}

// The token is used up by then, so failing the join would strand the machine.
func TestJoinSucceedsAndWarnsIfTheSessionCannotBeStarted(t *testing.T) {
	env, r, _ := twoTenants(t)
	r.hook = func(c call) error {
		if strings.Contains(c.stdin, "element inet aspire_wg session") {
			return errors.New("nft failed")
		}
		return nil
	}
	if _, err := joinConsumer(t, env); err != nil {
		t.Fatalf("join failed: %v", err)
	}
	if out := env.Out.(interface{ String() string }).String(); !strings.Contains(out, "aspire-wg activate") {
		t.Errorf("no warning: %q", out)
	}
}
