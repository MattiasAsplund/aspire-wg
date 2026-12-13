package e2e

import (
	"slices"
	"testing"
)

func TestPeerPortsReadsTheNamedPeersSortedPorts(t *testing.T) {
	state := []byte(`{"version":2,"peers":"moved to devices and memberships","memberships":[{"name":"consumer"},{"name":"server","ports":[43122,43121]}],"invites":[]}`)
	got, err := peerPorts(state, "server")
	if err != nil || !slices.Equal(got, []int{43121, 43122}) {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := peerPorts(state, "consumer"); err != nil || len(got) != 0 {
		t.Fatalf("peer without ports: %v, %v", got, err)
	}
}

func TestPeerPortsFailsForUnknownPeerAndBadJSON(t *testing.T) {
	if _, err := peerPorts([]byte(`{"memberships":[]}`), "server"); err == nil {
		t.Error("unknown peer accepted")
	}
	if _, err := peerPorts([]byte(`not json`), "server"); err == nil {
		t.Error("bad JSON accepted")
	}
}

func TestReachableMeansAnyHTTPAnswer(t *testing.T) {
	for code, want := range map[string]bool{"200": true, "301": true, "404": true, "503": true, "000": false, "": false, "abc": false, "7": false} {
		if reachable(code) != want {
			t.Errorf("reachable(%q) = %v", code, !want)
		}
	}
}
