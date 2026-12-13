package cli

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ubuntuRunner is a machine whose wg-quick reads only the system directory,
// here a temporary one. sh and rm really run, so the files are real; sudo is
// recorded and then left out.
type ubuntuRunner struct {
	resetRunner
	sudo []string // the programs run through sudo
	root []string // every command that touched the system, in order
}

func (r *ubuntuRunner) Run(stdin, name string, args ...string) (string, error) {
	if name == "sudo" {
		name, args = args[0], args[1:]
		r.sudo = append(r.sudo, name)
	}
	switch name {
	case "sh", "rm", "wg-quick", "sysctl":
		r.root = append(r.root, name+" "+strings.Join(args, " "))
	}
	out, err := r.resetRunner.Run(stdin, name, args...)
	if err != nil || (name != "sh" && name != "rm") {
		return out, err
	}
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	b, err := cmd.Output()
	return string(b), err
}

const (
	clientConf = "[Interface]\nPrivateKey = mine\nAddress = 10.88.0.2/24\n\n[Peer]\nPublicKey = relay\n"
	foreign    = "[Interface]\nPrivateKey = someone-else\nAddress = 192.168.9.2/24\n"
)

// ubuntuEnv is an enrolled machine, not running as root, with tunnel `up`.
func ubuntuEnv(t *testing.T, up, conf string) (Env, *ubuntuRunner) {
	t.Helper()
	env, _ := resetEnv(t, up)
	env.WireGuardDir, env.Sudo = t.TempDir(), true
	writeTest(t, env.path("private.key"), "mine\n")
	writeTest(t, env.path("wg0.conf"), conf)
	r := &ubuntuRunner{resetRunner: resetRunner{up: up}}
	env.Runner = r
	return env, r
}

func writeTest(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func installedPath(env Env) string { return filepath.Join(env.WireGuardDir, "wg0.conf") }

func command(env Env, args ...string) error { return Run(context.Background(), env, args) }

func TestWireGuardDirOnUbuntuAndItsDerivatives(t *testing.T) {
	for name, c := range map[string]struct{ goos, release, want string }{
		"ubuntu":     {"linux", "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n", "/etc/wireguard"},
		"derivative": {"linux", "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n", "/etc/wireguard"},
		"debian":     {"linux", "ID=debian\n", ""},
		"fedora":     {"linux", "ID=fedora\nVERSION_ID=43\n", ""},
		"no release": {"linux", "", ""},
		"macOS":      {"darwin", "ID=ubuntu\n", ""},
	} {
		if got := WireGuardDir(c.goos, c.release); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestUpOnUbuntuInstallsTheConfigAndStartsIt(t *testing.T) {
	env, r := ubuntuEnv(t, "", clientConf)
	if err := command(env, "up"); err != nil {
		t.Fatal(err)
	}
	got := read(t, installedPath(env))
	if !strings.HasPrefix(got, "# Installed by aspire-wg") || !strings.HasSuffix(got, clientConf) {
		t.Errorf("installed:\n%s", got)
	}
	if fi, _ := os.Stat(installedPath(env)); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if last := r.root[len(r.root)-1]; last != "wg-quick up "+installedPath(env) {
		t.Errorf("last command %q", last)
	}
	if !slices.Equal(r.sudo, []string{"sh", "sh", "wg-quick"}) {
		t.Errorf("through sudo: %v", r.sudo)
	}
}

func TestUpOnUbuntuAsRootDoesNotUseSudo(t *testing.T) {
	env, r := ubuntuEnv(t, "", clientConf)
	env.Sudo = false
	if err := command(env, "up"); err != nil {
		t.Fatal(err)
	}
	if len(r.sudo) != 0 {
		t.Errorf("through sudo: %v", r.sudo)
	}
}

func TestUpOnUbuntuReplacesItsOwnEarlierCopy(t *testing.T) {
	for name, old := range map[string]string{
		"installed by aspire-wg": "# Installed by aspire-wg\n[Interface]\nPrivateKey = before-rejoin\n",
		"copied by hand":         clientConf + "# old\n",
	} {
		env, _ := ubuntuEnv(t, "", clientConf)
		writeTest(t, installedPath(env), old)
		if err := command(env, "up"); err != nil {
			t.Fatal(name, err)
		}
		if got := read(t, installedPath(env)); !strings.HasSuffix(got, clientConf) {
			t.Errorf("%s: installed:\n%s", name, got)
		}
	}
}

func TestUpOnUbuntuKeepsAnotherTunnelsConfig(t *testing.T) {
	env, r := ubuntuEnv(t, "", clientConf)
	writeTest(t, installedPath(env), foreign)
	err := command(env, "up")
	wantInError(t, err, installedPath(env), "not written by aspire-wg")
	if read(t, installedPath(env)) != foreign || r.saw("wg-quick", "up") {
		t.Errorf("foreign config touched: %v", r.root)
	}
}

// Root runs hooks in the config, and programs running as the user can edit it.
func TestUpOnUbuntuDoesNotInstallCommandsForRoot(t *testing.T) {
	for _, hook := range []string{"PreUp = id", "  postup=id", "PreDown = id", "POSTDOWN = id"} {
		env, r := ubuntuEnv(t, "", clientConf+"[Interface]\n"+hook+"\n")
		err := command(env, "up")
		wantInError(t, err, "PreUp, PostUp, PreDown or PostDown")
		if exists(installedPath(env)) || r.saw("wg-quick", "up") {
			t.Errorf("%q: installed: %v", hook, r.root)
		}
	}
}

func TestUpOnUbuntuStopsWhenSudoFails(t *testing.T) {
	env, r := ubuntuEnv(t, "", clientConf)
	r.fail = map[string]error{"sh": errors.New("sudo: a password is required")}
	wantInError(t, command(env, "up"), "a password is required")
	if r.saw("wg-quick", "up") {
		t.Error("tunnel started")
	}
}

func TestDownOnUbuntuUsesTheInstalledConfig(t *testing.T) {
	env, r := ubuntuEnv(t, "wg0", clientConf)
	if err := command(env, "up"); err != nil {
		t.Fatal(err)
	}
	if err := command(env, "down"); err != nil {
		t.Fatal(err)
	}
	if last := r.root[len(r.root)-1]; last != "wg-quick down "+installedPath(env) {
		t.Errorf("last command %q", last)
	}
}

func TestDownOnUbuntuLeavesAnotherTunnelUp(t *testing.T) {
	env, r := ubuntuEnv(t, "wg0", clientConf)
	writeTest(t, installedPath(env), foreign)
	wantInError(t, command(env, "down"), "not written by aspire-wg")
	if r.saw("wg-quick", "down") {
		t.Error("foreign tunnel taken down")
	}
}

func TestResetOnUbuntuTakesTheTunnelDownAndRemovesTheCopy(t *testing.T) {
	for _, up := range []string{"wg0", ""} {
		env, r := ubuntuEnv(t, up, clientConf)
		writeTest(t, installedPath(env), "# Installed by aspire-wg\n"+clientConf)
		if err := command(env, "--reset"); err != nil {
			t.Fatal(err)
		}
		if exists(installedPath(env)) || exists(env.Dir) {
			t.Errorf("up %q: files left", up)
		}
		if r.saw("wg-quick", "down") != (up != "") {
			t.Errorf("up %q: %v", up, r.root)
		}
	}
}

func TestResetOnUbuntuTakesDownATunnelWhoseCopyIsGone(t *testing.T) {
	env, r := ubuntuEnv(t, "wg0", clientConf)
	if err := command(env, "--reset"); err != nil {
		t.Fatal(err)
	}
	if !r.saw("wg-quick", "down") || exists(installedPath(env)) || exists(env.Dir) {
		t.Errorf("%v", r.root)
	}
}

func TestResetOnUbuntuLeavesAnotherTunnelAlone(t *testing.T) {
	env, r := ubuntuEnv(t, "wg0", clientConf)
	writeTest(t, installedPath(env), foreign)
	if err := command(env, "--reset"); err != nil {
		t.Fatal(err)
	}
	if read(t, installedPath(env)) != foreign || r.saw("wg-quick", "down") || exists(env.Dir) {
		t.Errorf("%v", r.root)
	}
}

func TestResetOnUbuntuRemovesNothingIfTheTunnelCannotBeTakenDown(t *testing.T) {
	env, r := ubuntuEnv(t, "wg0", clientConf)
	writeTest(t, installedPath(env), "# Installed by aspire-wg\n"+clientConf)
	r.fail = map[string]error{"wg-quick": errors.New("boom")}
	wantInError(t, command(env, "--reset"), "boom")
	if !exists(installedPath(env)) || !exists(env.path("wg0.conf")) {
		t.Error("files removed")
	}
}

// ubuntuRelay is a relay host, run as root.
func ubuntuRelay(t *testing.T) (Env, *ubuntuRunner) {
	t.Helper()
	env, _, _ := newEnv(t)
	env.WireGuardDir = t.TempDir()
	r := &ubuntuRunner{}
	env.Runner = r
	initRelay(t, env)
	return env, r
}

// Ubuntu's profile for wg-quick does not let its sysctl enable forwarding.
func TestUpOnAnUbuntuRelayEnablesForwardingItself(t *testing.T) {
	env, r := ubuntuRelay(t)
	if err := command(env, "up"); err != nil {
		t.Fatal(err)
	}
	got := read(t, installedPath(env))
	if strings.Contains(got, "sysctl") || !strings.Contains(got, "PreUp = nft") {
		t.Errorf("installed:\n%s", got)
	}
	want := []string{"sysctl -w net.ipv4.ip_forward=1", "wg-quick up " + installedPath(env)}
	if len(r.root) < 2 || !slices.Equal(r.root[len(r.root)-2:], want) {
		t.Errorf("commands %v", r.root)
	}
}

func TestAnUbuntuRelayReloadsFromTheInstalledConfig(t *testing.T) {
	env, r := ubuntuRelay(t)
	if err := Reload(env); err != nil {
		t.Fatal(err)
	}
	if !exists(installedPath(env)) {
		t.Fatal("not installed")
	}
	i := slices.IndexFunc(r.calls, func(c call) bool { return c.name == "bash" })
	if i < 0 || r.calls[i].args[len(r.calls[i].args)-1] != installedPath(env) {
		t.Errorf("calls %v", r.calls)
	}
}

// wireguard-tools does not always leave a directory behind.
func TestUpOnUbuntuCreatesTheMissingSystemDirectory(t *testing.T) {
	env, _ := ubuntuEnv(t, "", clientConf)
	env.WireGuardDir = filepath.Join(env.WireGuardDir, "wireguard")
	if err := command(env, "up"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(read(t, installedPath(env)), clientConf) {
		t.Error("not installed")
	}
	if fi, err := os.Stat(env.WireGuardDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("directory: %v %v", fi, err)
	}
}
