//go:build unix

package cli

import (
	"os"
	"syscall"
	"testing"
)

// While a reload applies, no other process may change the state; otherwise a
// slower reload could restore access that a newer one had withdrawn.
func TestReloadHoldsTheStateLockWhileApplying(t *testing.T) {
	env, r, _ := twoTenants(t)
	checked := 0
	r.hook = func(c call) error {
		if c.name != "nft" && c.name != "bash" {
			return nil
		}
		f, err := os.OpenFile(env.path("state.json.lock"), os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			t.Errorf("state unlocked while running %s", c.name)
		}
		checked++
		return nil
	}
	if err := Reload(env); err != nil {
		t.Fatal(err)
	}
	if checked != 2 {
		t.Errorf("checked %d commands, want 2", checked)
	}
}
