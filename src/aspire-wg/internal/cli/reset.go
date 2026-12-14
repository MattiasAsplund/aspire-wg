package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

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
		return fmt.Errorf("--reset: cannot change %s (is it yours?): %w", env.Dir, err)
	}
	probe.Close()
	if err := os.Remove(probe.Name()); err != nil {
		return err
	}

	// Taking the lock shows that no tunnel is running on this configuration.
	release, err := env.claimTunnel()
	if err != nil {
		return fmt.Errorf("--reset: %w", err)
	}
	release()

	// vpn-address was written by versions that needed root.
	files := []string{"state.json.lock", tunnelLock}
	for _, f := range []string{"private.key", iface + ".conf", "network.json", "state.json", "state.json" + relay.BackupSuffix, "vpn-address", statusFile} {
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
