package cli

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

// twoTenants initialises a relay host with two relays, each with a server that
// announced a port and a consumer: 10.88.0.2 -> .3:5000 and .4 -> .5:6000.
func twoTenants(t *testing.T) (Env, *fakeRunner, *relay.Store) {
	t.Helper()
	env, r, _ := newEnv(t)
	initRelay(t, env)
	n, err := loadNetwork(env)
	if err != nil {
		t.Fatal(err)
	}
	s, err := openStore(env, n)
	if err != nil {
		t.Fatal(err)
	}
	key := byte(100)
	join := func(relayID string, role wgconf.Role, name string) relay.Member {
		tok, err := s.Invite(relayID, role, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		key++
		m, err := s.Redeem(tok, name, strings.Repeat(string(rune('A'+key-100)), 43)+"=")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	for i, port := range []int{5000, 6000} {
		space, err := s.CreateRelay([]string{"a", "b"}[i])
		if err != nil {
			t.Fatal(err)
		}
		consumer := join(space.ID, wgconf.RoleConsumer, "biz")
		server := join(space.ID, wgconf.RoleServer, "dev")
		if _, err := s.SetPorts(server.Address, space.ID, []int{port}); err != nil {
			t.Fatal(err)
		}
		_ = consumer
	}
	r.calls = nil
	return env, r, s
}

const bothTenants = "add element inet aspire_wg access { 10.88.0.2 . 10.88.0.3 . 5000, 10.88.0.4 . 10.88.0.5 . 6000 }"

// scripts returns what was fed to `nft -f`, oldest first.
func scripts(r *fakeRunner) []string {
	var out []string
	for _, c := range r.calls {
		if c.name == "nft" && len(c.args) > 0 && c.args[0] == "-f" {
			out = append(out, c.stdin)
		}
	}
	return out
}

func lastScript(t *testing.T, r *fakeRunner) string {
	t.Helper()
	all := scripts(r)
	if len(all) == 0 {
		t.Fatalf("no firewall applied: %v", r.calls)
	}
	return all[len(all)-1]
}

func wantClosed(t *testing.T, r *fakeRunner) {
	t.Helper()
	if s := lastScript(t, r); strings.Contains(s, "add element") || !strings.Contains(s, "flush set inet aspire_wg access") {
		t.Errorf("access was left open:\n%s", s)
	}
}

func TestReloadAppliesEveryRelaySeparately(t *testing.T) {
	env, r, _ := twoTenants(t)
	if err := Reload(env); err != nil {
		t.Fatal(err)
	}
	if s := lastScript(t, r); !strings.Contains(s, bothTenants) {
		t.Errorf("want only the grants within each relay:\n%s", s)
	}
	conf := read(t, env.path("wg0.conf"))
	if got := strings.Count(conf, "[Peer]"); got != 4 {
		t.Errorf("%d peers in wg0.conf, want the devices of every relay:\n%s", got, conf)
	}
}

func TestReloadAppliesTheFirewallBeforeTheNewPeers(t *testing.T) {
	env, r, _ := twoTenants(t)
	if err := Reload(env); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, c := range r.calls {
		if c.name == "nft" || c.name == "bash" {
			order = append(order, c.name)
		}
	}
	if strings.Join(order, " ") != "nft bash" {
		t.Errorf("order: %v", order)
	}
}

func TestReloadClosesAccessWhenApplyingFails(t *testing.T) {
	for name, fails := range map[string]func(call) bool{
		"firewall":  func(c call) bool { return c.name == "nft" && strings.Contains(c.stdin, "add element") },
		"wireguard": func(c call) bool { return c.name == "bash" },
	} {
		env, r, _ := twoTenants(t)
		r.hook = func(c call) error {
			if fails(c) {
				return errors.New("boom")
			}
			return nil
		}
		if err := Reload(env); err == nil {
			t.Errorf("%s: failure not reported", name)
		}
		wantClosed(t, r)
	}
}

func TestReloadClosesAccessWhenTheStateCannotBeRead(t *testing.T) {
	env, r, _ := twoTenants(t)
	if err := os.WriteFile(env.path("state.json"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Reload(env); err == nil {
		t.Error("failure not reported")
	}
	wantClosed(t, r)
}

func TestReloadFallsBackToFlushingWhenNoScriptLoads(t *testing.T) {
	env, r, _ := twoTenants(t)
	r.hook = func(c call) error {
		if c.name == "nft" && c.args[0] == "-f" {
			return errors.New("boom")
		}
		return nil
	}
	if err := Reload(env); err == nil {
		t.Fatal("failure not reported")
	}
	for _, c := range r.calls {
		if c.name == "nft" && strings.Join(c.args, " ") == "flush set inet aspire_wg access" {
			return
		}
	}
	t.Errorf("grants not flushed: %v", r.calls)
}

func TestRevokeWithdrawsTheGrantAtOnce(t *testing.T) {
	env, r, s := twoTenants(t)
	// revoke works on the default relay until it can name one (step 5)
	home, _ := s.DefaultRelay()
	tok, _ := s.Invite(home, wgconf.RoleServer, time.Hour)
	srv, _ := s.Redeem(tok, "srv", strings.Repeat("S", 43)+"=")
	tok, _ = s.Invite(home, wgconf.RoleConsumer, time.Hour)
	if _, err := s.Redeem(tok, "eve", strings.Repeat("Z", 43)+"="); err != nil {
		t.Fatal(err)
	}
	s.SetPorts(srv.Address, home, []int{7000})
	if err := Reload(env); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lastScript(t, r), ". 7000") {
		t.Fatal("precondition: no grant for eve")
	}
	if err := Run(context.Background(), env, []string{"revoke", "eve"}); err != nil {
		t.Fatal(err)
	}
	if got := lastScript(t, r); strings.Contains(got, ". 7000") || !strings.Contains(got, bothTenants) {
		t.Errorf("after revoke:\n%s", got)
	}
}
