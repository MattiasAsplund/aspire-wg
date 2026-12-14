package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// toolRunner stands in for the system's own registration tools.
type toolRunner struct {
	calls  [][]string
	stdins []string
	fail   string // a program that fails
}

func (r *toolRunner) Run(stdin, name string, args ...string) (string, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	r.stdins = append(r.stdins, stdin)
	if name == r.fail {
		return "", errors.New(name + ": failed")
	}
	return "", nil
}

func linkEnv(t *testing.T, goos, exe string) (Env, *toolRunner, func() string) {
	env, _, out := newEnv(t)
	r := &toolRunner{}
	env.Runner, env.GOOS, env.Home, env.Exe = r, goos, t.TempDir(), exe
	return env, r, out.String
}

func TestRegisterLinksOnLinux(t *testing.T) {
	env, r, out := linkEnv(t, "linux", "/opt/my tools/aspire-wg")
	if err := runCLI(env, "register-links"); err != nil {
		t.Fatal(err)
	}
	entry := read(t, filepath.Join(env.Home, ".local/share/applications/aspire-wg.desktop"))
	for _, want := range []string{"[Desktop Entry]\n", "Type=Application\n", "\nExec=\"/opt/my tools/aspire-wg\" open %u\n",
		"\nTerminal=true\n", "\nMimeType=x-scheme-handler/aspire-wg;\n", "\nNoDisplay=true\n"} {
		if !strings.Contains(entry, want) {
			t.Errorf("no %q in:\n%s", want, entry)
		}
	}
	// The default alone is not enough: browsers that open links through the
	// desktop portal (snaps, Flatpaks) only see applications in the database.
	apps := filepath.Join(env.Home, ".local/share/applications")
	if want := [][]string{{"xdg-mime", "default", "aspire-wg.desktop", "x-scheme-handler/aspire-wg"},
		{"update-desktop-database", apps}}; !slices.EqualFunc(r.calls, want, slices.Equal) {
		t.Errorf("ran %q", r.calls)
	}
	if !strings.Contains(out(), "aspire-wg://") {
		t.Errorf("output:\n%s", out())
	}
	if entries, _ := os.ReadDir(env.Dir); len(entries) != 0 {
		t.Errorf("wrote %v to the configuration", entries)
	}
}

func TestRegisterLinksOnLinuxFollowsXDGAndQuotesThePath(t *testing.T) {
	env, _, _ := linkEnv(t, "linux", `/opt/a"b$c`+"`d\\e%f/aspire-wg")
	env.DataHome = t.TempDir()
	mustRun(t, env, "register-links")
	entry := read(t, filepath.Join(env.DataHome, "applications/aspire-wg.desktop"))
	if want := "\nExec=\"/opt/a\\\\\"b\\\\$c\\\\`d\\\\\\\\e%%f/aspire-wg\" open %u\n"; !strings.Contains(entry, want) {
		t.Errorf("no %q in:\n%s", want, entry)
	}
	if exists(filepath.Join(env.Home, ".local")) {
		t.Error("wrote to the default directory too")
	}
}

func TestRegisterLinksRemovesOnLinux(t *testing.T) {
	env, r, out := linkEnv(t, "linux", "/usr/local/bin/aspire-wg")
	mustRun(t, env, "register-links")
	r.calls = nil
	for range 2 { // removing what is not there is not an error
		mustRun(t, env, "register-links", "--remove")
	}
	apps := filepath.Join(env.Home, ".local/share/applications")
	// Once: the second time there is nothing to take out of the database.
	if want := [][]string{{"update-desktop-database", apps}}; exists(filepath.Join(apps, "aspire-wg.desktop")) || !slices.EqualFunc(r.calls, want, slices.Equal) {
		t.Errorf("still registered, or ran %q", r.calls)
	}
	if !strings.Contains(out(), "no longer") {
		t.Errorf("output:\n%s", out())
	}
}

func TestRegisterLinksRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		goos, exe string
		args      []string
		fail      string
	}{
		"another system":      {goos: "plan9", exe: "/bin/aspire-wg"},
		"an unknown program":  {goos: "linux"},
		"a path of two lines": {goos: "linux", exe: "/opt/a\nExec=evil/aspire-wg"},
		"an argument":         {goos: "linux", exe: "/bin/aspire-wg", args: []string{"now"}},
		"an unknown flag":     {goos: "linux", exe: "/bin/aspire-wg", args: []string{"--system"}},
		"a failing tool":      {goos: "linux", exe: "/bin/aspire-wg", fail: "xdg-mime"},
	} {
		env, r, out := linkEnv(t, c.goos, c.exe)
		r.fail = c.fail
		if _, err := run(t, env, append([]string{"register-links"}, c.args...)...); err == nil {
			t.Errorf("%s: accepted:\n%s", name, out())
		}
	}
	env, _, _ := linkEnv(t, "linux", "/bin/aspire-wg")
	env.Home = ""
	if _, err := run(t, env, "register-links"); err == nil {
		t.Error("registered without a home directory")
	}
}

func TestRegisterLinksOnWindows(t *testing.T) {
	env, r, _ := linkEnv(t, "windows", `C:\Program Files\aspire-wg\aspire-wg.exe`)
	mustRun(t, env, "register-links")
	const key = `HKCU\Software\Classes\aspire-wg`
	want := [][]string{
		{"reg", "add", key, "/ve", "/d", "URL:aspire-wg", "/f"},
		{"reg", "add", key, "/v", "URL Protocol", "/d", "", "/f"},
		{"reg", "add", key + `\shell\open\command`, "/ve", "/d", `"C:\Program Files\aspire-wg\aspire-wg.exe" open "%1"`, "/f"},
	}
	if !slices.EqualFunc(r.calls, want, slices.Equal) {
		t.Errorf("ran %q", r.calls)
	}
	r.calls = nil
	mustRun(t, env, "register-links", "--remove")
	if want := [][]string{{"reg", "query", key}, {"reg", "delete", key, "/f"}}; !slices.EqualFunc(r.calls, want, slices.Equal) {
		t.Errorf("ran %q", r.calls)
	}
	// The key is not there: nothing to remove.
	r.calls, r.fail = nil, "reg"
	if _, err := run(t, env, "register-links", "--remove"); err != nil {
		t.Errorf("removing what is not registered: %v", err)
	}
	if _, err := run(t, env, "register-links"); err == nil {
		t.Error("a failing reg went unnoticed")
	}
	env.Exe = `C:\a"b\aspire-wg.exe`
	if _, err := run(t, env, "register-links"); err == nil {
		t.Error("registered a path that cannot be quoted")
	}
}

func TestRegisterLinksOnMacOS(t *testing.T) {
	env, r, out := linkEnv(t, "darwin", `/Users/a/my "tools"/aspire-wg`)
	mustRun(t, env, "register-links")
	app := filepath.Join(env.Home, "Applications", "aspire-wg links.app")
	plist := filepath.Join(app, "Contents", "Info.plist")
	want := [][]string{
		{"osacompile", "-o", app},
		{"plutil", "-replace", "CFBundleIdentifier", "-string", "aspire-wg.links", plist},
		{"plutil", "-replace", "CFBundleURLTypes", "-json", `[{"CFBundleURLName":"aspire-wg","CFBundleURLSchemes":["aspire-wg"]}]`, plist},
		{"plutil", "-replace", "LSUIElement", "-bool", "YES", plist},
		{"codesign", "--force", "--sign", "-", app},
		{lsregister, "-f", app},
	}
	if !slices.EqualFunc(r.calls, want, slices.Equal) {
		t.Errorf("ran %q", r.calls)
	}
	// The script hands the link to a shell in Terminal, quoted by AppleScript.
	script := r.stdins[0]
	for _, want := range []string{"on open location link\n", `quoted form of "/Users/a/my \"tools\"/aspire-wg"`,
		`& " open " & quoted form of link`, `tell application "Terminal"`} {
		if !strings.Contains(script, want) {
			t.Errorf("no %q in:\n%s", want, script)
		}
	}
	if !strings.Contains(out(), "Terminal") {
		t.Errorf("does not warn of the question macOS asks:\n%s", out())
	}

	os.MkdirAll(filepath.Join(app, "Contents"), 0o755) // what osacompile would have made
	r.calls = nil
	for range 2 {
		mustRun(t, env, "register-links", "--remove")
	}
	if want := [][]string{{lsregister, "-u", app}}; !slices.EqualFunc(r.calls, want, slices.Equal) || exists(app) {
		t.Errorf("ran %q; still there: %v", r.calls, exists(app))
	}
	r.fail = "codesign"
	if _, err := run(t, env, "register-links"); err == nil {
		t.Error("a failing tool went unnoticed")
	}
}

// Without desktop-file-utils the default is still set, which is enough for
// some browsers: say what is missing instead of failing.
func TestRegisterLinksOnLinuxSaysWhenTheDatabaseCannotBeUpdated(t *testing.T) {
	env, r, _ := linkEnv(t, "linux", "/usr/local/bin/aspire-wg")
	r.fail = "update-desktop-database"
	out := mustRun(t, env, "register-links")
	if !strings.Contains(out, "warning") || !strings.Contains(out, "desktop-file-utils") {
		t.Errorf("output:\n%s", out)
	}
	if !exists(filepath.Join(env.Home, ".local/share/applications/aspire-wg.desktop")) {
		t.Error("not registered")
	}
}
