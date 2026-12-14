package enroll

import (
	"context"
	"net/http"
	"time"
)

type viaKey struct{}

// Via makes requests sent with the returned context use c, which is how they go
// through a userspace tunnel instead of the host's network.
func Via(ctx context.Context, c *http.Client) context.Context {
	return context.WithValue(ctx, viaKey{}, c)
}

func client(ctx context.Context) *http.Client {
	if c, ok := ctx.Value(viaKey{}).(*http.Client); ok {
		return c
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// Public is h limited to what may be done from outside the VPN: enrolling a new
// machine. Everything else an enrolled machine does comes through its tunnel.
func Public(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/join" {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}
