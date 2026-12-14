package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"aspirewg/internal/agent"
	"aspirewg/internal/relay"
)

// agentHost applies the agent's changes. They are all in the state, which a
// running serve reads every second, so there is nothing else to do.
type agentHost struct{ store *relay.Store }

func (h agentHost) Apply() error                    { return nil }
func (h agentHost) StartSession(a netip.Addr) error { return h.store.StartSession(a) }

// EndSession is called for an address being given to a new device, while the
// store is locked. The store already ended the session of its last owner.
func (h agentHost) EndSession(netip.Addr) error { return nil }

func (h agentHost) Sessions() (map[netip.Addr]time.Duration, error) { return h.store.Sessions() }

// defaultSocket is in a directory the user can make: the runtime directory, or
// else the configuration directory.
func (e Env) defaultSocket(runtimeDir string) string {
	if runtimeDir != "" {
		return filepath.Join(runtimeDir, "aspire-wg", "agent.sock")
	}
	return e.path("agent.sock")
}

func userID(nameOrID string) (int, error) {
	if id, err := strconv.ParseUint(nameOrID, 10, 31); err == nil {
		return int(id), nil
	}
	u, err := user.Lookup(nameOrID)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

// cmdAgent serves the agent's socket until ctx is cancelled.
func cmdAgent(ctx context.Context, env Env, args []string) error {
	const agentUsage = "usage: agent --allow-user NAME|UID [--socket PATH]"
	fs := newFlags("agent")
	allow := fs.String("allow-user", "", "the only user who may connect")
	socket := fs.String("socket", env.defaultSocket(os.Getenv("XDG_RUNTIME_DIR")), "socket path")
	if err := fs.Parse(args); err != nil || *allow == "" || fs.NArg() != 0 {
		return errors.New(agentUsage)
	}
	uid, err := userID(*allow)
	if err != nil {
		return fmt.Errorf("agent: --allow-user: %w", err)
	}
	n, err := loadNetwork(env)
	if err != nil {
		return err
	}
	s, err := openStore(env, n)
	if err != nil {
		return err
	}
	l, err := agent.Listen(*socket, uid)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: agent.Handler(s, n, agentHost{s}), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		srv.Shutdown(context.Background())
	}()
	fmt.Fprintf(env.Out, "agent listening on %s for user %d\n", *socket, uid)
	err = srv.Serve(l)
	stop()
	<-done
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
