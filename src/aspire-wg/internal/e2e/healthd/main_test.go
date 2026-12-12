package main

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHealthz(t *testing.T) {
	srv := httptest.NewServer(handler("web"))
	defer srv.Close()
	res, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.Contains(string(b), `"status":"ok"`) || !strings.Contains(string(b), `"service":"web"`) {
		t.Fatalf("got %d %s", res.StatusCode, b)
	}
}

func TestUnknownPathIs404(t *testing.T) {
	srv := httptest.NewServer(handler("web"))
	defer srv.Close()
	res, err := http.Get(srv.URL + "/secret")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatalf("status %d", res.StatusCode)
	}
}

// The revoke test needs a connection that stays open and keeps delivering.
func TestStreamKeepsSendingUntilTheClientLeaves(t *testing.T) {
	done := make(chan struct{})
	h := handler("web")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r)
		close(done)
	}))
	defer srv.Close()
	res, err := http.Get(srv.URL + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewReader(res.Body)
	for range 3 {
		line, err := lines.ReadString('\n')
		if err != nil || line != "tick web\n" {
			t.Fatalf("got %q %v", line, err)
		}
	}
	res.Body.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler kept running after the client left")
	}
}
