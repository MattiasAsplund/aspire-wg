package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// resetRunner reports which WireGuard interfaces are up.
type resetRunner struct {
	fakeRunner
	up string
}

func (r *resetRunner) Run(stdin, name string, args ...string) (string, error) {
	out, err := r.fakeRunner.Run(stdin, name, args...)
	if name == "wg" && err == nil && slices.Equal(args, []string{"show", "interfaces"}) {
		return r.up + "\n", nil
	}
	return out, err
}

var stateFiles = []string{
	"private.key", "wg0.conf", "network.json", "state.json", "state.json.lock", "vpn-address",
	"private.key.tmp", "wg0.conf.tmp", "network.json.tmp", "state.json.tmp", "vpn-address.tmp",
	"state.json.v1", "state.json.v1.tmp",
}

func resetEnv(t *testing.T, up string, files ...string) (Env, *resetRunner) {
	t.Helper()
	env, _, _ := newEnv(t)
	env.Dir = filepath.Join(t.TempDir(), "aspire-wg")
	if err := os.Mkdir(env.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(env.path(f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := &resetRunner{up: up}
	env.Runner = r
	return env, r
}

func reset(env Env, extra ...string) error {
	return Run(context.Background(), env, append([]string{"--reset"}, extra...))
}

func TestResetRemovesAllStateAndTheDirectory(t *testing.T) {
	env, r := resetEnv(t, "", stateFiles...)
	if err := reset(env); err != nil {
		t.Fatal(err)
	}
	if exists(env.Dir) {
		left, _ := os.ReadDir(env.Dir)
		t.Errorf("directory still there with %v", left)
	}
	if r.saw("wg-quick", "down") {
		t.Error("took down a tunnel that is not up")
	}
}

func TestResetKeepsFilesItDidNotCreate(t *testing.T) {
	env, _ := resetEnv(t, "", "private.key", "notes.txt")
	if err := reset(env); err != nil {
		t.Fatal(err)
	}
	if exists(env.path("private.key")) || !exists(env.path("notes.txt")) {
		t.Error("want private.key removed and notes.txt kept")
	}
	if out := env.Out.(interface{ String() string }).String(); !strings.Contains(out, "kept "+env.Dir) {
		t.Errorf("output does not say the directory was kept:\n%s", out)
	}
}

func TestResetTakesTheTunnelDownFirst(t *testing.T) {
	env, r := resetEnv(t, "other wg0", "wg0.conf")
	if err := reset(env); err != nil {
		t.Fatal(err)
	}
	if !r.saw("wg-quick", "down") || exists(env.Dir) {
		t.Errorf("calls %v", r.calls)
	}
}

func TestResetRemovesNothingIfTheTunnelStaysUp(t *testing.T) {
	for _, failing := range []string{"wg-quick", "wg"} {
		env, r := resetEnv(t, "wg0", "wg0.conf", "private.key")
		r.fail = map[string]error{failing: errors.New("boom")}
		if err := reset(env); err == nil {
			t.Errorf("%s failing: no error", failing)
		}
		if !exists(env.path("wg0.conf")) || !exists(env.path("private.key")) {
			t.Errorf("%s failing: files removed", failing)
		}
	}
}

func TestResetWithoutConfigurationSucceeds(t *testing.T) {
	env, r := resetEnv(t, "wg0")
	os.Remove(env.Dir)
	if err := reset(env); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 0 {
		t.Errorf("ran %v", r.calls)
	}
}

func TestResetRefusesArgumentsAndAReadOnlyDirectory(t *testing.T) {
	env, _ := resetEnv(t, "", "private.key")
	if err := reset(env, "extra"); err == nil || !exists(env.path("private.key")) {
		t.Errorf("extra argument: err %v", err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	env, r := resetEnv(t, "wg0", "wg0.conf")
	os.Chmod(env.Dir, 0o500)
	t.Cleanup(func() { os.Chmod(env.Dir, 0o700) })
	if err := reset(env); err == nil || len(r.calls) != 0 {
		t.Errorf("read-only directory: err %v, calls %v", err, r.calls)
	}
}

// On macOS the interface is called utunN, and a user without root sees no
// interfaces at all, so the list cannot say whether the tunnel is up.
func TestResetOnMacOSTakesTheTunnelDownWhateverTheInterfaceListSays(t *testing.T) {
	for _, up := range []string{"", "utun4"} {
		env, r := resetEnv(t, up, "wg0.conf")
		env.GOOS = "darwin"
		if err := reset(env); err != nil {
			t.Fatal(err)
		}
		if !r.saw("wg-quick", "down") || exists(env.Dir) {
			t.Errorf("interfaces %q: calls %v", up, r.calls)
		}
	}
}

func TestResetOnMacOSAcceptsATunnelThatIsAlreadyDown(t *testing.T) {
	env, r := resetEnv(t, "", "wg0.conf")
	env.GOOS = "darwin"
	r.fail = map[string]error{"wg-quick": errors.New("wg-quick down: exit status 1: wg-quick: `wg0' is not a WireGuard interface")}
	if err := reset(env); err != nil {
		t.Fatal(err)
	}
	if exists(env.Dir) {
		t.Error("configuration not removed")
	}
}

func TestResetOnMacOSRemovesNothingIfTheTunnelCannotBeTakenDown(t *testing.T) {
	env, r := resetEnv(t, "", "wg0.conf", "private.key")
	env.GOOS = "darwin"
	r.fail = map[string]error{"wg-quick": errors.New("sudo: a password is required")}
	if err := reset(env); err == nil {
		t.Error("no error")
	}
	if !exists(env.path("wg0.conf")) || !exists(env.path("private.key")) {
		t.Error("files removed")
	}
}
