package enroll

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"aspirewg/internal/wgconf"
)

func TestAnnouncePortsSendsTheResources(t *testing.T) {
	var got string
	fake := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	}))
	defer fake.Close()
	err := AnnouncePorts(context.Background(), fake.URL, "", []int{80}, wgconf.Resource{Name: "web", State: "Running"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"ports":[80],"resources":[{"name":"web","state":"Running"}]}` + "\n"; got != want && got+"\n" != want {
		t.Errorf("sent %q", got)
	}
}

func TestTheRelayStoresAnnouncedResources(t *testing.T) {
	h, st, _, srv, _ := autoSetup(t)
	remote := srv.Address.String() + ":40000"
	var many []wgconf.Resource // more than the 4 KiB other requests may take
	for i := range 100 {
		many = append(many, wgconf.Resource{Name: fmt.Sprintf("resource-%03d", i), Type: "Executable", State: "Running"})
	}
	body, _ := json.Marshal(map[string]any{"ports": []int{80}, "resources": many})
	if w := announce(h, remote, string(body)); w.Code != 200 {
		t.Fatalf("got %d: %s", w.Code, w.Body)
	}
	if got := st.Members(home(st))[0].Resources; len(got) != 100 {
		t.Errorf("stored %d", len(got))
	}
	if w := announce(h, remote, `{"ports":[80],"resources":[{"name":"a\u001b[2J"}]}`); w.Code != 400 {
		t.Errorf("escape in a name: %d", w.Code)
	}
	huge := `{"ports":[80],"resources":[{"name":"` + string(make([]byte, 1<<20)) + `"}]}`
	if w := announce(h, remote, huge); w.Code == 200 {
		t.Error("an unbounded request was accepted")
	}
}
