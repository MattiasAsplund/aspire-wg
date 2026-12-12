package wgconf

import (
	"net/netip"
	"testing"
	"time"
)

// Output of `nft -j list set inet aspire_wg session`, nft 1.1.6.
const (
	nftNoSessions = `{"nftables": [{"metainfo": {"version": "1.1.6", "release_name": "Commodore Bullmoose #7", "json_schema_version": 1}}, {"set": {"family": "inet", "name": "session", "table": "aspire_wg", "type": "ipv4_addr", "handle": 1, "flags": ["timeout", "dynamic"], "timeout": 3600}}]}`
	nftSessions   = `{"nftables": [{"metainfo": {"version": "1.1.6", "release_name": "Commodore Bullmoose #7", "json_schema_version": 1}}, {"set": {"family": "inet", "name": "session", "table": "aspire_wg", "type": "ipv4_addr", "handle": 1, "flags": ["timeout", "dynamic"], "timeout": 3600, "elem": [{"elem": {"val": "10.88.0.3", "expires": 3599}}, {"elem": {"val": "10.88.0.4", "timeout": 90, "expires": 89}}]}}]}`
)

func TestParseSessions(t *testing.T) {
	got, err := ParseSessions([]byte(nftSessions))
	if err != nil || len(got) != 2 || got[netip.MustParseAddr("10.88.0.3")] != 3599*time.Second || got[netip.MustParseAddr("10.88.0.4")] != 89*time.Second {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := ParseSessions([]byte(nftNoSessions)); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
}

// Saying "no sessions" for output that was not understood would be wrong.
func TestParseSessionsRefusesWhatItDoesNotUnderstand(t *testing.T) {
	for _, in := range []string{"", "not json", `{}`, `{"nftables": []}`,
		`{"nftables": [{"set": {"name": "session", "elem": [{"elem": {"val": "nonsense", "expires": 1}}]}}]}`} {
		if _, err := ParseSessions([]byte(in)); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// Deleting needs the element to exist, so it is added first.
func TestEndSessionScript(t *testing.T) {
	want := "add element inet aspire_wg session { 10.88.0.3 }\ndelete element inet aspire_wg session { 10.88.0.3 }\n"
	if got := EndSessionScript(netip.MustParseAddr("10.88.0.3")); got != want {
		t.Errorf("got %q", got)
	}
}
