package lxctest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type Runner interface {
	Run(stdin, name string, args ...string) (string, error)
}

// Lab creates host bridges and containers and removes them again. Only what
// the Lab itself created is removed by Close.
type Lab struct {
	R    Runner
	Dir  string // LXC path, normally /var/lib/lxc
	Base string // rootfs directory every container starts as a copy of

	bridges    []string
	containers []string
}

// AddBridge creates an address-less host bridge: a private layer-2 segment
// the host does not take part in.
func (l *Lab) AddBridge(name string) error {
	if !bridgeRe.MatchString(name) {
		return fmt.Errorf("lxctest: bad bridge name %q", name)
	}
	if _, err := l.R.Run("", "ip", "link", "add", name, "type", "bridge"); err != nil {
		return err
	}
	l.bridges = append(l.bridges, name)
	_, err := l.R.Run("", "ip", "link", "set", name, "up")
	return err
}

// AddContainer creates the container from a copy of Base and starts it. It
// refuses to touch a container that already exists.
func (l *Lab) AddContainer(s Spec) error {
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("lxctest: bad container name %q", s.Name)
	}
	dir := filepath.Join(l.Dir, s.Name)
	if _, err := os.Stat(dir); err == nil {
		return fmt.Errorf("lxctest: container %q already exists (leftover from an earlier run?); not touching it", s.Name)
	}
	s.Rootfs = filepath.Join(dir, "rootfs")
	cfg, err := s.Config()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Rootfs, 0o755); err != nil {
		return err
	}
	l.containers = append(l.containers, s.Name)
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(cfg), 0o644); err != nil {
		return err
	}
	if _, err := l.R.Run("", "cp", "-a", "--reflink=auto", l.Base+"/.", s.Rootfs); err != nil {
		return err
	}
	if _, err := l.R.Run("", "lxc-start", "-P", l.Dir, "-d", "-n", s.Name); err != nil {
		return err
	}
	_, err = l.R.Run("", "lxc-wait", "-P", l.Dir, "-n", s.Name, "-s", "RUNNING", "-t", "30")
	return err
}

// Exec runs a command inside a container and returns its stdout.
func (l *Lab) Exec(name string, args ...string) (string, error) {
	return l.R.Run("", "lxc-attach", append([]string{"-P", l.Dir, "-n", name, "--"}, args...)...)
}

// Close removes the containers (newest first), then the bridges. A failing
// step does not stop the rest; all failures are returned.
func (l *Lab) Close() error {
	var errs []error
	for _, n := range slices.Backward(l.containers) {
		if _, err := l.R.Run("", "lxc-destroy", "-P", l.Dir, "-f", "-n", n); err != nil {
			errs = append(errs, fmt.Errorf("destroy %s: %w", n, err))
		}
	}
	for _, b := range slices.Backward(l.bridges) {
		if _, err := l.R.Run("", "ip", "link", "delete", b); err != nil {
			errs = append(errs, fmt.Errorf("delete bridge %s: %w", b, err))
		}
	}
	l.containers, l.bridges = nil, nil
	return errors.Join(errs...)
}

// Put writes a file into the rootfs of a container this Lab created.
func (l *Lab) Put(name, dest string, data []byte, mode os.FileMode) error {
	if !slices.Contains(l.containers, name) {
		return fmt.Errorf("lxctest: %q is not a container of this lab", name)
	}
	root := filepath.Join(l.Dir, name, "rootfs")
	p := filepath.Join(root, dest)
	if rel, err := filepath.Rel(root, p); err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return fmt.Errorf("lxctest: %q is outside the rootfs", dest)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, data, mode)
}
