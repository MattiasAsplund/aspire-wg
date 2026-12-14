package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAspireCommandPrefersDefaultInstallOnLinux(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, ".aspire", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(bin, "aspire")
	if err := os.WriteFile(want, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := AspireCommand("linux", home); got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestAspireCommandFallsBackToPATH(t *testing.T) {
	// install creates ~/.aspire/bin/aspire below a fresh home with the given mode.
	install := func(mode os.FileMode) string {
		home := t.TempDir()
		p := filepath.Join(home, ".aspire", "bin", "aspire")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		if mode.IsDir() {
			err = os.Mkdir(p, 0o755)
		} else {
			err = os.WriteFile(p, []byte("#!/bin/sh\n"), mode)
		}
		if err != nil {
			t.Fatal(err)
		}
		return home
	}
	// A relative home must never make us run a file from the working directory.
	t.Chdir(install(0o755))
	for name, c := range map[string]struct{ goos, home string }{
		"not installed":  {"linux", t.TempDir()},
		"not executable": {"linux", install(0o644)},
		"a directory":    {"linux", install(os.ModeDir)},
		"no home":        {"linux", ""},
		"relative home":  {"linux", "."},
		"not linux":      {"windows", install(0o755)},
	} {
		if got := AspireCommand(c.goos, c.home); got != "aspire" {
			t.Errorf("%s: got %q want %q", name, got, "aspire")
		}
	}
}

func TestExposeRunsTheConfiguredAspireCommand(t *testing.T) {
	e := exposeEnv(t, 1, step{out: describeJSON("x", 12175)})
	e.env.Aspire = "/home/dev/.aspire/bin/aspire"
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if e.runner.name != e.env.Aspire {
		t.Errorf("ran %q want %q", e.runner.name, e.env.Aspire)
	}
	if len(e.fwd.syncs) != 1 {
		t.Errorf("syncs %v", e.fwd.syncs)
	}
}
