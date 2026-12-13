// Command aspire-wg exposes an Aspire development environment over WireGuard.
package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"time"

	"aspirewg/internal/cli"
	"aspirewg/internal/enroll"
	"aspirewg/internal/forward"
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

func main() {
	dir := os.Getenv("ASPIRE_WG_DIR")
	if dir == "" {
		dir = "/etc/aspire-wg"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	home, _ := os.UserHomeDir()                  // without a home, aspire is looked up on PATH
	release, _ := os.ReadFile("/etc/os-release") // absent: not Ubuntu
	env := cli.Env{
		WireGuardDir: cli.WireGuardDir(runtime.GOOS, string(release)),
		Sudo:         os.Geteuid() != 0,
		Dir:          dir, Runner: execRunner{}, Aspire: cli.AspireCommand(runtime.GOOS, home), GOOS: runtime.GOOS, Out: os.Stdout, Now: time.Now, Rand: rand.Reader,
		NewForwarder:  func(b netip.Addr) (cli.Forwarder, error) { return forward.New(b) },
		Sleep:         sleep,
		AnnouncePorts: enroll.AnnouncePorts,
		LocalNetworks: cli.LocalNetworks,
	}
	if err := cli.Run(ctx, env, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "aspire-wg:", err)
		os.Exit(1)
	}
}
