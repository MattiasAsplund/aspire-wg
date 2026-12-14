//go:build linux

package agent

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// socketDir is short: unix socket paths are limited to about 100 bytes.
func socketDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func get(path string) (string, error) {
	c := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}
	res, err := c.Get("http://agent/")
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return string(b), err
}

func serve(t *testing.T, l net.Listener) {
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "served") })}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
}

func TestTheAllowedUserIsServed(t *testing.T) {
	path := filepath.Join(socketDir(t), "sub", "agent.sock")
	l, err := Listen(path, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	serve(t, l)
	if got, err := get(path); err != nil || got != "served" {
		t.Fatalf("%q %v", got, err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode: %v %v", fi.Mode().Perm(), err)
	}
}

// File permissions do not stop root, and could be loosened by mistake, so the
// kernel's answer about who is connecting decides.
func TestAnyOtherUserIsRefused(t *testing.T) {
	path := filepath.Join(socketDir(t), "agent.sock")
	inner, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	serve(t, onlyUser(inner, os.Getuid()+1))
	if got, err := get(path); err == nil {
		t.Fatalf("served %q", got)
	}
}

func TestListenReplacesAStaleSocketButNothingElse(t *testing.T) {
	dir := socketDir(t)
	stale := filepath.Join(dir, "stale.sock")
	old, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	old.(*net.UnixListener).SetUnlinkOnClose(false)
	old.Close()
	l, err := Listen(stale, os.Getuid())
	if err != nil {
		t.Fatalf("stale socket: %v", err)
	}
	serve(t, l)

	if _, err := Listen(stale, os.Getuid()); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("a live agent was replaced: %v", err)
	}
	file := filepath.Join(dir, "state.json")
	os.WriteFile(file, []byte("keep"), 0o600)
	if _, err := Listen(file, os.Getuid()); err == nil {
		t.Error("replaced a file that is not a socket")
	}
	if b, _ := os.ReadFile(file); string(b) != "keep" {
		t.Error("the file was damaged")
	}
}

// Without root the socket cannot be handed to another user's ownership. The
// kernel's answer about who connects still decides who is served.
func TestAnotherUserCanBeAllowedWithoutRoot(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can hand the socket over")
	}
	path := filepath.Join(socketDir(t), "agent.sock")
	l, err := Listen(path, os.Getuid()+1)
	if err != nil {
		t.Fatal(err)
	}
	serve(t, l)
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o666 {
		t.Errorf("socket mode: %v %v", fi.Mode().Perm(), err)
	}
	// We are not that user, although we may open the socket.
	if got, err := get(path); err == nil {
		t.Fatalf("served %q", got)
	}
}
