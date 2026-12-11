package cli

import (
	"fmt"
	"strings"
)

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// sudoDenied reports that wg-quick was not allowed to run sudo to get root, as
// under Ubuntu's AppArmor profile for wg-quick.
func sudoDenied(err error) bool {
	return err != nil && strings.Contains(err.Error(), "/sudo: Permission denied")
}

// explainTunnel adds the commands to run by hand when `up` or `down` could not
// get root. Other errors are returned unchanged. aspire-wg itself never raises
// its privileges.
func (e Env) explainTunnel(command string, err error) error {
	if !sudoDenied(err) {
		return err
	}
	run := "  sudo wg-quick down " + iface
	if command == "up" {
		run = fmt.Sprintf("  sudo install -m 600 %s /etc/wireguard/%s.conf   (replaces that file if it exists)\n  sudo wg-quick up %s",
			shellQuote(e.path(iface+".conf")), iface, iface)
	}
	return fmt.Errorf("%w\n\nwg-quick is not allowed to run sudo here (Ubuntu confines it with AppArmor). Run:\n%s", err, run)
}

// explainStatus says how to see the tunnel when we may not read it.
func explainStatus(err error) error {
	if err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		return err
	}
	return fmt.Errorf("%w\n\nreading the tunnel needs root. Run:\n  sudo wg show", err)
}
