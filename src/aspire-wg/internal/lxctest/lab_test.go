package lxctest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRunner struct {
	calls []string
	fail  map[string]bool // command line prefix -> fail
}

func (f *fakeRunner) Run(_, name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	for p := range f.fail {
		if strings.HasPrefix(line, p) {
			return "", errors.New("boom: " + line)
		}
	}
	return "out", nil
}

func (f *fakeRunner) index(prefix string) int {
	for i, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func newLab(t *testing.T) (*Lab, *fakeRunner) {
	f := &fakeRunner{fail: map[string]bool{}}
	return &Lab{R: f, Dir: t.TempDir(), Base: "/cache/rootfs"}, f
}

var spec = Spec{Name: "server", NICs: []NIC{{Bridge: "awgA", Address: "192.168.210.2/24"}}}

func TestAddContainerWritesConfigAndStarts(t *testing.T) {
	l, f := newLab(t)
	if err := l.AddContainer(spec); err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(filepath.Join(l.Dir, "server", "config"))
	if err != nil || !strings.Contains(string(cfg), "lxc.net.0.link = awgA") ||
		!strings.Contains(string(cfg), "dir:"+filepath.Join(l.Dir, "server", "rootfs")) {
		t.Fatalf("config %q, %v", cfg, err)
	}
	if f.index("cp -a --reflink=auto /cache/rootfs/. "+filepath.Join(l.Dir, "server", "rootfs")) < 0 {
		t.Errorf("rootfs not copied: %q", f.calls)
	}
	if f.index("lxc-start -P "+l.Dir+" -d -n server") < 0 || f.index("lxc-wait -P "+l.Dir+" -n server -s RUNNING") < 0 {
		t.Errorf("not started: %q", f.calls)
	}
}

func TestAddContainerRefusesToReuseAnExistingContainer(t *testing.T) {
	l, f := newLab(t)
	os.MkdirAll(filepath.Join(l.Dir, "server"), 0o755)
	if err := l.AddContainer(spec); err == nil {
		t.Fatal("overwrote an existing container")
	}
	if len(f.calls) != 0 {
		t.Errorf("ran commands: %q", f.calls)
	}
	// and it must not be removed on Close either: it is not ours
	l.Close()
	if f.index("lxc-destroy") >= 0 {
		t.Errorf("destroyed a container we did not create: %q", f.calls)
	}
}

func TestExecRunsInsideTheContainer(t *testing.T) {
	l, f := newLab(t)
	out, err := l.Exec("relay", "wg", "show")
	if err != nil || out != "out" {
		t.Fatal(out, err)
	}
	if want := "lxc-attach -P " + l.Dir + " -n relay -- wg show"; f.calls[0] != want {
		t.Errorf("got %q want %q", f.calls[0], want)
	}
}

func TestCloseRemovesEverythingEvenWhenStepsFail(t *testing.T) {
	l, f := newLab(t)
	l.AddBridge("awgA")
	l.AddContainer(spec)
	l.AddContainer(Spec{Name: "consumer", NICs: []NIC{{Bridge: "awgA", Address: "192.168.210.3/24"}}})
	f.fail["lxc-destroy -P "+l.Dir+" -f -n consumer"] = true
	err := l.Close()
	if err == nil || !strings.Contains(err.Error(), "consumer") {
		t.Fatalf("failure not reported: %v", err)
	}
	if f.index("lxc-destroy -P "+l.Dir+" -f -n server") < 0 {
		t.Errorf("server skipped after consumer failed: %q", f.calls)
	}
	if f.index("ip link delete awgA") < 0 {
		t.Errorf("bridge left behind: %q", f.calls)
	}
	if f.index("ip link delete awgA") < f.index("lxc-destroy -P "+l.Dir+" -f -n server") {
		t.Errorf("bridge removed before containers: %q", f.calls)
	}
}

func TestAddBridgeCreatesAnIsolatedUpBridge(t *testing.T) {
	l, f := newLab(t)
	if err := l.AddBridge("awgA"); err != nil {
		t.Fatal(err)
	}
	if f.index("ip link add awgA type bridge") < 0 || f.index("ip link set awgA up") < 0 {
		t.Errorf("%q", f.calls)
	}
	for _, c := range f.calls { // no address, no masquerade: the bridge must not give the host a path in
		if strings.Contains(c, "addr") || strings.Contains(c, "forward") {
			t.Errorf("bridge is not isolated: %q", c)
		}
	}
}

func TestPutWritesIntoTheContainerRootfs(t *testing.T) {
	l, _ := newLab(t)
	if err := l.AddContainer(spec); err != nil {
		t.Fatal(err)
	}
	if err := l.Put("server", "/usr/local/bin/aspire", []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(l.Dir, "server", "rootfs", "usr/local/bin/aspire")
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("%v %v", st, err)
	}
}

func TestPutCannotEscapeTheRootfs(t *testing.T) {
	l, _ := newLab(t)
	l.AddContainer(spec)
	if err := l.Put("server", "/../config", []byte("x"), 0o644); err == nil {
		t.Fatal("wrote outside the rootfs")
	}
	if err := l.Put("nosuch", "/x", nil, 0o644); err == nil {
		t.Fatal("wrote to a container the lab did not create")
	}
}
