package enroll

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The listener on the public network is for new machines only. What an enrolled
// machine does is accepted through the tunnel, never there.
func TestThePublicHandlerOnlyEnrols(t *testing.T) {
	var reached []string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = append(reached, r.Method+" "+r.URL.Path) })
	srv := httptest.NewServer(Public(inner))
	defer srv.Close()
	for _, req := range []struct{ method, path string }{
		{"POST", "/v1/join"}, {"POST", "/v1/memberships"}, {"POST", "/v1/ports"}, {"GET", "/v1/mappings"},
		{"GET", "/v1/join"}, {"CONNECT", "/v1/join"}, {"POST", "/v1/join/../ports"},
	} {
		r, _ := http.NewRequest(req.method, srv.URL, nil)
		r.URL.Opaque = req.path
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			continue
		}
		res.Body.Close()
		if !(req.method == "POST" && req.path == "/v1/join") && res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s %s: %d", req.method, req.path, res.StatusCode)
		}
	}
	if len(reached) != 1 || reached[0] != "POST /v1/join" {
		t.Errorf("reached %q", reached)
	}
}

func TestRequestsCanBeSentThroughAnotherClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	dialled := ""
	hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialled = addr
			return net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		}}}
	if err := AnnouncePorts(Via(context.Background(), hc), "http://10.88.0.1:51821", "", []int{5000}); err != nil {
		t.Fatal(err)
	}
	if dialled != "10.88.0.1:51821" {
		t.Errorf("dialled %q", dialled)
	}
}
