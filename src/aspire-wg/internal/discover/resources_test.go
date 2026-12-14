package discover

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"aspirewg/internal/wgconf"
)

func TestResourcesKeepNameTypeStateAndLoopbackEndpoints(t *testing.T) {
	got, err := Resources(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]wgconf.Resource{}
	for _, r := range got {
		by[r.Name] = r
	}
	want := wgconf.Resource{Name: "web", Type: "Executable", State: "Running",
		Endpoints: []wgconf.Endpoint{{Port: 12175, Scheme: "http"}, {Port: 12176, Scheme: "https"}}}
	if !reflect.DeepEqual(by["web"], want) {
		t.Errorf("web: %+v", by["web"])
	}
	// A stopped resource is listed, with nothing to open.
	if r := by["old"]; r.State != "Finished" || r.Endpoints != nil {
		t.Errorf("old: %+v", r)
	}
	if r := by["ext"]; r.Name == "" || r.Endpoints != nil {
		t.Errorf("an endpoint elsewhere must not be listed: %+v", r)
	}
	if s := fmt.Sprintf("%+v", got); strings.Contains(s, "SECRET") || strings.Contains(s, "localhost") {
		t.Errorf("leaks more than name, type, state, scheme and port: %s", s)
	}
}

func TestResourcesStripWhatATerminalWouldInterpret(t *testing.T) {
	out := `{"resources":[{"displayName":"a\u001b]0;x\u0007b\nc","resourceType":"` + strings.Repeat("T", 200) + `","state":"Running"},{"displayName":"\u001b"}]}`
	got, err := Resources([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "a]0;xbc" || len(got[0].Type) != 64 {
		t.Errorf("%q", got)
	}
}
