package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os/user"
	"strconv"
	"time"

	"aspirewg/internal/agent"
	"aspirewg/internal/wgconf"
)

const defaultAgentSocket = "/run/aspire-wg/agent.sock"

// agentHost applies the agent's changes with the same steps as the commands.
type agentHost struct{ env Env }

func (h agentHost) Apply() error                    { return Reload(h.env) }
func (h agentHost) StartSession(a netip.Addr) error { return h.env.startSession(a) }

func (h agentHost) EndSession(a netip.Addr) error {
	_, err := h.env.Runner.Run(wgconf.EndSessionScript(a), "nft", "-f", "-")
	return err
}

func (h agentHost) Sessions() (map[netip.Addr]time.Duration, error) {
	out, err := h.env.Runner.Run("", "nft", "-j", "list", "set", "inet", "aspire_wg", "session")
	if err != nil {
		return nil, err
	}
	return wgconf.ParseSessions([]byte(out))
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
	socket := fs.String("socket", defaultAgentSocket, "socket path")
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
	srv := &http.Server{Handler: agent.Handler(s, n, agentHost{env}), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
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
