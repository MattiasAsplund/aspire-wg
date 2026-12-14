package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// maxListing bounds what a consumer reads from the relay.
const maxListing = 1 << 20

// Connect asks the relay, reached by dial, for a connection to a server's port.
func Connect(ctx context.Context, dial func(context.Context) (net.Conn, error), to netip.AddrPort) (net.Conn, error) {
	c, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	br := bufio.NewReader(c)
	var res *http.Response
	_, err = fmt.Fprintf(c, "CONNECT %[1]s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", to)
	if err == nil {
		res, err = http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		c.Close()
		return nil, fmt.Errorf("relay refused the connection (%d): %s", res.StatusCode, strings.TrimSpace(string(msg)))
	}
	c.SetDeadline(time.Time{})
	return buffered{c, br}, nil
}

// buffered keeps what was read together with the relay's answer.
type buffered struct {
	net.Conn
	r *bufio.Reader
}

func (b buffered) Read(p []byte) (int, error) { return b.r.Read(p) }

func (b buffered) CloseWrite() error {
	if h, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return h.CloseWrite()
	}
	return b.Conn.Close()
}

// Fetch asks the relay what this consumer may open.
func Fetch(ctx context.Context, c *http.Client, base string) (Listing, error) {
	var out Listing
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/v1/mappings", nil)
	if err != nil {
		return out, err
	}
	res, err := c.Do(req)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return out, fmt.Errorf("relay refused the listing (%d): %s", res.StatusCode, strings.TrimSpace(string(msg)))
	}
	err = json.NewDecoder(io.LimitReader(res.Body, maxListing)).Decode(&out)
	return out, err
}
