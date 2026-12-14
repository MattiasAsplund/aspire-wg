package e2e

import (
	"maps"
	"testing"
)

func TestOfferedReadsWhatConnectListedLast(t *testing.T) {
	log := `open on this machine:
  127.0.0.1:5000  ->  dev:5000
  127.0.0.1:41000  ->  dev:5001
warning: could not ask the relay what is shared (keeping the open ports): x
open on this machine:
  dev:5002 NOT opened: no free port
  127.0.0.1:41999  ->  dev:5001
`
	if got, want := offered(log), map[string]string{"dev:5001": "127.0.0.1:41999"}; !maps.Equal(got, want) {
		t.Errorf("got %v", got)
	}
	table := log + "open on this machine:\nserver dev:\n  NAME  TYPE        STATE    LINK\n  web   Executable  Running  http://127.0.0.1:42000  ->  dev:5003\n"
	if got := offered(table); !maps.Equal(got, map[string]string{"dev:5003": "127.0.0.1:42000"}) {
		t.Errorf("table: %v", got)
	}
	if got := offered(log + "nothing is shared with you at the moment\n"); got == nil || len(got) != 0 {
		t.Errorf("after everything went: %v", got)
	}
	// Nothing listed yet is not the same as nothing shared.
	if got := offered("warning: x\n"); got != nil {
		t.Errorf("before the first listing: %v", got)
	}
}
