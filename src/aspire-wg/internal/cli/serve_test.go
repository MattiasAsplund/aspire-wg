package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// serve runs `serve` until its sleep has been called `rounds` times, so that it
// reconciles once at start and rounds-1 times after that.
func serve(t *testing.T, env Env, rounds int, args ...string) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	slept := 0
	env.Sleep = func(ctx context.Context, d time.Duration) error {
		if d != reconcileEvery {
			t.Errorf("slept %v", d)
		}
		if slept++; slept >= rounds {
			cancel()
		}
		return ctx.Err()
	}
	return Run(ctx, env, append([]string{"serve", "--listen", "127.0.0.1:0"}, args...))
}

func TestServeReconcilesAtStartAndThenPeriodically(t *testing.T) {
	env, r, _ := twoTenants(t)
	if err := serve(t, env, 3); err != nil {
		t.Fatal(err)
	}
	all := scripts(r)
	if len(all) != 3 {
		t.Fatalf("applied %d times, want 3", len(all))
	}
	for _, s := range all {
		if !strings.Contains(s, bothTenants) {
			t.Errorf("script:\n%s", s)
		}
	}
}

// The tunnel may not be up yet: serve keeps trying, and says so once.
func TestServeKeepsRunningWhenReconcilingFails(t *testing.T) {
	env, r, _ := twoTenants(t)
	r.hook = func(c call) error {
		if c.name == "bash" {
			return errors.New("wg0 is not up")
		}
		return nil
	}
	if err := serve(t, env, 3); err != nil {
		t.Fatal(err)
	}
	out := env.Out.(interface{ String() string }).String()
	if n := strings.Count(out, "wg0 is not up"); n != 1 {
		t.Errorf("warned %d times:\n%s", n, out)
	}
	wantClosed(t, r)
}

// The firewall drops everything from peers to the relay except the port serve
// uses, so it has to know that port, also in later reloads by other commands.
func TestServeOpensTheFirewallForItsOwnPort(t *testing.T) {
	env, r, _ := twoTenants(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env.Sleep = func(ctx context.Context, d time.Duration) error { cancel(); return ctx.Err() }
	if err := Run(ctx, env, []string{"serve", "--listen", "127.0.0.1:38443"}); err != nil {
		t.Fatal(err)
	}
	if s := lastScript(t, r); !strings.Contains(s, "tcp dport 38443 accept") {
		t.Errorf("script:\n%s", s)
	}
	if err := Reload(env); err != nil {
		t.Fatal(err)
	}
	if s := lastScript(t, r); !strings.Contains(s, "tcp dport 38443 accept") {
		t.Errorf("a later reload forgot the port:\n%s", s)
	}
}

func TestServeRefusesAnUnusableListenAddress(t *testing.T) {
	env, _, _ := twoTenants(t)
	for _, bad := range []string{"nonsense", "127.0.0.1:no-such-port"} {
		if err := Run(context.Background(), env, []string{"serve", "--listen", bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
