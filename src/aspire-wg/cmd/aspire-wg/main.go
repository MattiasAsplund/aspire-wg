// Command aspire-wg shares an Aspire development environment over WireGuard,
// without any privileges.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"aspirewg/internal/cli"
	"aspirewg/internal/enroll"
	"aspirewg/internal/forward"
	"aspirewg/internal/tunnel"
	"aspirewg/internal/wgconf"
)

// execRunner runs real commands. stderr is captured and reported only when the
// command fails (`aspire describe` prints a banner to stderr on every call).
type execRunner struct{}

func (execRunner) Run(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errOut.String()))
	}
	return out.String(), nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func startTunnel(c tunnel.Config) (cli.Tunnel, error) {
	t, err := tunnel.Start(c)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "aspire-wg:", err)
	os.Exit(1)
}

func main() {
	dir, err := cli.DefaultDir(os.Getenv("ASPIRE_WG_DIR"), os.UserConfigDir)
	if err != nil {
		fail(err)
	}
	// SIGTERM too: expose closes its ports on the relay on the way out.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	home, _ := os.UserHomeDir() // without a home, aspire is looked up on PATH
	exe, _ := os.Executable()   // without it, register-links says so
	env := cli.Env{
		Dir: dir, Runner: execRunner{}, Aspire: cli.AspireCommand(runtime.GOOS, home), Out: os.Stdout, Now: time.Now, Rand: rand.Reader,
		StartTunnel: startTunnel,
		NewForwarder: func(b netip.Addr, listen func(int) (net.Listener, error)) (cli.Forwarder, error) {
			return forward.NewOn(b, listen)
		},
		Sleep: sleep,
		In:    os.Stdin, GOOS: runtime.GOOS, Home: home, DataHome: os.Getenv("XDG_DATA_HOME"), Exe: exe,
		AnnouncePorts: func(ctx context.Context, url, relayID string, ports []int, r []wgconf.Resource) error {
			return enroll.AnnouncePorts(ctx, url, relayID, ports, r...)
		},
	}
	if err := cli.Run(ctx, env, os.Args[1:]); err != nil {
		if errors.Is(err, cli.ErrReported) {
			os.Exit(1)
		}
		fail(err)
	}
}
