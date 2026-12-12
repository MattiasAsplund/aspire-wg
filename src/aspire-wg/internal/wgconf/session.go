package wgconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// sessionElement names one consumer in the session set, in nft's notation.
func sessionElement(consumer netip.Addr) string {
	return " element inet aspire_wg session { " + consumer.String() + " }\n"
}

// SessionScript returns an `nft -f` script that gives the consumer a full
// session, whether or not it has one. Deleting needs the element to exist, so it
// is added first; re-adding restarts the clock on every version of nft.
func SessionScript(consumer netip.Addr) string {
	element := sessionElement(consumer)
	return "add" + element + "delete" + element + "add" + element
}

// EndSessionScript returns an `nft -f` script that leaves the consumer without a
// session, whether or not it had one.
func EndSessionScript(consumer netip.Addr) string {
	element := sessionElement(consumer)
	return "add" + element + "delete" + element
}

// ParseSessions reads `nft -j list set inet aspire_wg session` into the time
// each consumer has left.
func ParseSessions(out []byte) (map[netip.Addr]time.Duration, error) {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Name string `json:"name"`
				Elem []struct {
					Elem struct {
						Val     string `json:"val"`
						Expires int    `json:"expires"`
					} `json:"elem"`
				} `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("wgconf: bad nft output: %w", err)
	}
	for _, item := range doc.Nftables {
		if item.Set == nil || item.Set.Name != "session" {
			continue
		}
		left := map[netip.Addr]time.Duration{}
		for _, e := range item.Set.Elem {
			addr, err := netip.ParseAddr(e.Elem.Val)
			if err != nil {
				return nil, fmt.Errorf("wgconf: bad address in the session set: %w", err)
			}
			left[addr] = time.Duration(e.Elem.Expires) * time.Second
		}
		return left, nil
	}
	return nil, errors.New("wgconf: nft output has no session set")
}
