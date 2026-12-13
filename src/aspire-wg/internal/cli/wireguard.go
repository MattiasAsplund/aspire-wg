package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"aspirewg/internal/wgconf"
)

// Ubuntu confines wg-quick with AppArmor: it reads configurations only from
// /etc/wireguard, may not run sudo, and may not enable IP forwarding. There,
// Env.WireGuardDir is set, wg-quick is given a copy of our configuration in
// that directory, and we do the rest ourselves, with sudo if we are not root.

const (
	installedMarker = "# Installed by aspire-wg"

	readScript  = `if [ -e "$1" ]; then cat "$1"; fi`
	writeScript = `umask 077 && mkdir -p "${1%/*}" && cat > "$1.tmp" && mv "$1.tmp" "$1"`
)

// WireGuardDir returns the directory wg-quick has to read its configuration
// from on this system, or "" if any will do. osRelease is /etc/os-release.
func WireGuardDir(goos, osRelease string) string {
	if goos != "linux" {
		return ""
	}
	for _, line := range strings.Split(osRelease, "\n") {
		key, value, _ := strings.Cut(line, "=")
		if (key == "ID" || key == "ID_LIKE") && slices.Contains(strings.Fields(strings.Trim(value, `"'`)), "ubuntu") {
			return "/etc/wireguard"
		}
	}
	return ""
}

// asRoot runs a command that needs root in WireGuardDir.
func (e Env) asRoot(stdin, name string, args ...string) (string, error) {
	if e.Sudo {
		return e.Runner.Run(stdin, "sudo", append([]string{name}, args...)...)
	}
	return e.Runner.Run(stdin, name, args...)
}

func (e Env) installedPath() string { return filepath.Join(e.WireGuardDir, iface+".conf") }

// installed reports whether there is a configuration in WireGuardDir, and if so
// whether it is this machine's: one we wrote, or a copy made by hand.
func (e Env) installed() (found, ours bool, err error) {
	conf, err := e.asRoot("", "sh", "-c", readScript, "_", e.installedPath())
	if err != nil || conf == "" {
		return false, false, err
	}
	if strings.HasPrefix(conf, installedMarker) {
		return true, true, nil
	}
	key, err := os.ReadFile(e.path("private.key"))
	if errors.Is(err, os.ErrNotExist) {
		return true, false, nil
	}
	if err != nil {
		return true, false, err
	}
	return true, slices.Contains(strings.Split(conf, "\n"), "PrivateKey = "+strings.TrimSpace(string(key))), nil
}

func (e Env) refuseForeign() error {
	return fmt.Errorf("%s was not written by aspire-wg and is left as it is; move it away if it is no longer needed", e.installedPath())
}

// hasHooks reports whether conf has commands that wg-quick would run as root.
func hasHooks(conf string) bool {
	for _, line := range strings.Split(conf, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		for _, hook := range []string{"preup", "postup", "predown", "postdown"} {
			if strings.HasPrefix(line, hook) {
				return true
			}
		}
	}
	return false
}

// tunnelConf returns the configuration to give wg-quick. With WireGuardDir set
// it is a fresh copy there. forwarding reports that the configuration enables
// IP forwarding, which the copy leaves to the caller.
func (e Env) tunnelConf() (path string, forwarding bool, err error) {
	if e.WireGuardDir == "" {
		return e.path(iface + ".conf"), false, nil
	}
	b, err := os.ReadFile(e.path(iface + ".conf"))
	if err != nil {
		return "", false, err
	}
	conf := string(b)
	// Programs running as this user can edit the file, and root would run what
	// they put there. A client's configuration never has commands.
	if e.Sudo && hasHooks(conf) {
		return "", false, fmt.Errorf("%s has PreUp, PostUp, PreDown or PostDown lines, which aspire-wg does not write for a client; not installing it", e.path(iface+".conf"))
	}
	found, ours, err := e.installed()
	if err != nil {
		return "", false, err
	}
	if found && !ours {
		return "", false, e.refuseForeign()
	}
	forwarding = strings.Contains(conf, wgconf.ForwardingHook)
	conf = installedMarker + "; changes here are overwritten\n" + strings.Replace(conf, wgconf.ForwardingHook, "", 1)
	// The content goes through stdin, so what was checked is what is written.
	if _, err := e.asRoot(conf, "sh", "-c", writeScript, "_", e.installedPath()); err != nil {
		return "", false, err
	}
	return e.installedPath(), forwarding, nil
}

// tunnel runs `up` or `down`.
func (e Env) tunnel(command string) error {
	if _, err := os.Stat(e.path(iface + ".conf")); err != nil {
		return fmt.Errorf("no configuration in %s (run init or join first)", e.Dir)
	}
	if e.WireGuardDir == "" {
		_, err := e.Runner.Run("", "wg-quick", command, e.path(iface+".conf"))
		return e.explainTunnel(command, err)
	}
	if command == "down" {
		found, ours, err := e.installed()
		if err != nil {
			return err
		}
		if found {
			if !ours {
				return e.refuseForeign()
			}
			_, err = e.asRoot("", "wg-quick", "down", e.installedPath())
			return err
		}
	}
	path, forwarding, err := e.tunnelConf()
	if err != nil {
		return err
	}
	if forwarding && command == "up" {
		if _, err := e.asRoot("", "sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
			return err
		}
	}
	_, err = e.asRoot("", "wg-quick", command, path)
	return err
}

// removeInstalled takes down and deletes this machine's copy in WireGuardDir.
// Another tunnel's configuration, and its tunnel, are left alone.
func (e Env) removeInstalled() error {
	found, ours, err := e.installed()
	if err != nil {
		return fmt.Errorf("--reset: %w", err)
	}
	if found && !ours {
		return nil
	}
	up, err := e.interfaceUp()
	if err != nil {
		return err
	}
	if up {
		if err := e.tunnel("down"); err != nil {
			return fmt.Errorf("--reset: could not take the tunnel down: %w", err)
		}
		found = true // down installs the copy if it was gone
	}
	if !found {
		return nil
	}
	if _, err := e.asRoot("", "rm", "-f", e.installedPath()); err != nil {
		return fmt.Errorf("--reset: %w", err)
	}
	return nil
}
