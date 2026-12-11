package cli

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// The errors as real runs report them.
var (
	errSudoDenied = errors.New("wg-quick up: exit status 126: /usr/bin/wg-quick: line 86: /usr/bin/sudo: Permission denied")
	errNoAccess   = errors.New("wg show wg0 dump: exit status 1: Unable to access interface: Operation not permitted")
)

// failWith runs a command whose external program fails with err.
func failWith(t *testing.T, program string, err error, command string) (Env, error) {
	t.Helper()
	env, r := resetEnv(t, "wg0", "wg0.conf")
	r.fail = map[string]error{program: err}
	return env, Run(context.Background(), env, []string{command})
}

func wantInError(t *testing.T, err error, want ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error lacks %q:\n%v", w, err)
		}
	}
}

func TestUpExplainsWhatToRunWhenWgQuickMayNotUseSudo(t *testing.T) {
	env, err := failWith(t, "wg-quick", errSudoDenied, "up")
	wantInError(t, err, errSudoDenied.Error(),
		"sudo install -m 600 '"+env.path("wg0.conf")+"' /etc/wireguard/wg0.conf",
		"sudo wg-quick up wg0")
	if !errors.Is(err, errSudoDenied) {
		t.Error("original error not wrapped")
	}
}

func TestDownExplainsWhatToRunWhenWgQuickMayNotUseSudo(t *testing.T) {
	_, err := failWith(t, "wg-quick", errSudoDenied, "down")
	wantInError(t, err, "sudo wg-quick down wg0")
	if strings.Contains(err.Error(), "sudo install") {
		t.Errorf("down must not copy the config:\n%v", err)
	}
}

func TestStatusExplainsWhatToRunWithoutRoot(t *testing.T) {
	_, err := failWith(t, "wg", errNoAccess, "status")
	wantInError(t, err, errNoAccess.Error(), "sudo wg show")
}

func TestResetExplainsWhatToRunWhenWgQuickMayNotUseSudo(t *testing.T) {
	env, err := failWith(t, "wg-quick", errSudoDenied, "--reset")
	wantInError(t, err, "sudo wg-quick down wg0", "--reset again")
	if !exists(env.path("wg0.conf")) {
		t.Error("configuration removed")
	}
}

func TestOtherFailuresGetNoSudoAdvice(t *testing.T) {
	other := errors.New("wg-quick: Version mismatch: bash 3 detected")
	for command, program := range map[string]string{"up": "wg-quick", "down": "wg-quick", "status": "wg", "--reset": "wg-quick"} {
		_, err := failWith(t, program, other, command)
		if err == nil || strings.Contains(err.Error(), "sudo wg") {
			t.Errorf("%s: %v", command, err)
		}
	}
}

// failToRead is failWith for wg-quick being refused our configuration, which
// AppArmor does even to root.
func failToRead(t *testing.T, command string, relay bool) (Env, error) {
	t.Helper()
	env, r := resetEnv(t, "wg0", "wg0.conf")
	if relay {
		os.WriteFile(env.path("network.json"), []byte("{}"), 0o600)
	}
	r.fail = map[string]error{"wg-quick": errors.New("wg-quick up: exit status 1: /usr/bin/wg-quick: line 40: " + env.path("wg0.conf") + ": Permission denied")}
	return env, Run(context.Background(), env, []string{command})
}

func TestUpAndDownExplainWhatToRunWhenWgQuickMayNotReadTheConfig(t *testing.T) {
	env, err := failToRead(t, "up", false)
	wantInError(t, err, "line 40", "AppArmor",
		"sudo install -m 600 '"+env.path("wg0.conf")+"' /etc/wireguard/wg0.conf",
		"sudo wg-quick up wg0")
	_, err = failToRead(t, "down", false)
	wantInError(t, err, "sudo wg-quick down wg0")
}

func TestResetExplainsWhatToRunWhenWgQuickMayNotReadTheConfig(t *testing.T) {
	env, err := failToRead(t, "--reset", false)
	wantInError(t, err, "sudo wg-quick down wg0", "--reset again")
	if !exists(env.path("wg0.conf")) {
		t.Error("configuration removed")
	}
}

// A copy of the relay's config would go stale at the next invite or revoke.
func TestRelayIsNotToldToCopyItsConfig(t *testing.T) {
	_, err := failToRead(t, "up", true)
	wantInError(t, err, "AppArmor", "README")
	if strings.Contains(err.Error(), "sudo install") {
		t.Errorf("relay told to copy:\n%v", err)
	}
}
