package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"aspirewg/internal/relay"
)

// cmdReset removes this machine's aspire-wg configuration. Only files that
// aspire-wg creates are deleted, since ASPIRE_WG_DIR may hold other things.
func cmdReset(env Env, args []string) error {
	if len(args) != 0 {
		return errors.New("--reset: takes no arguments")
	}
	if _, err := os.Stat(env.Dir); errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(env.Out, "nothing to reset: %s does not exist\n", env.Dir)
		return nil
	}
	// Fail before touching the tunnel if we could not delete the files anyway.
	probe, err := os.CreateTemp(env.Dir, ".reset-*")
	if err != nil {
		return fmt.Errorf("--reset: cannot change %s (run with sudo?): %w", env.Dir, err)
	}
	probe.Close()
	if err := os.Remove(probe.Name()); err != nil {
		return err
	}

	// Once wg0.conf is gone `down` cannot work, so take the tunnel down first.
	conf := env.path(iface + ".conf")
	if env.WireGuardDir != "" {
		if err := env.removeInstalled(); err != nil {
			return err
		}
	} else if exists(conf) {
		if err := env.takeDown(conf); err != nil {
			return err
		}
	}

	files := []string{"state.json.lock"}
	for _, f := range []string{"private.key", iface + ".conf", "network.json", "state.json", "state.json" + relay.BackupSuffix, publicAddressFile} {
		files = append(files, f, f+".tmp")
	}
	for _, f := range files {
		if err := os.Remove(env.path(f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("--reset: %w", err)
		}
	}

	left, err := os.ReadDir(env.Dir)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		fmt.Fprintf(env.Out, "configuration removed; kept %s, which holds files aspire-wg did not create\n", env.Dir)
		return nil
	}
	if err := os.Remove(env.Dir); err != nil {
		return fmt.Errorf("--reset: %w", err)
	}
	fmt.Fprintf(env.Out, "configuration removed, including %s\n", env.Dir)
	return nil
}

// takeDown brings the tunnel described by conf down, if it is up.
func (e Env) takeDown(conf string) error {
	// On macOS the interface is called utunN, and a user without root sees no
	// interfaces at all. Ask wg-quick, which looks it up as root.
	mac := e.GOOS == "darwin"
	if !mac {
		up, err := e.interfaceUp()
		if err != nil || !up {
			return err
		}
	}
	_, err := e.Runner.Run("", "wg-quick", "down", conf)
	if err != nil && !(mac && strings.Contains(err.Error(), "is not a WireGuard interface")) {
		if sudoDenied(err) || e.configDenied(err) {
			return fmt.Errorf("--reset: could not take the tunnel down: %w\nthen run --reset again", e.explainTunnel("down", err))
		}
		return fmt.Errorf("--reset: could not take the tunnel down: %w", err)
	}
	return nil
}

// interfaceUp asks which interfaces are up, which on Linux needs no root.
func (e Env) interfaceUp() (bool, error) {
	up, err := e.Runner.Run("", "wg", "show", "interfaces")
	if err != nil {
		return false, fmt.Errorf("--reset: cannot tell whether the tunnel is up: %w", err)
	}
	return slices.Contains(strings.Fields(up), iface), nil
}
