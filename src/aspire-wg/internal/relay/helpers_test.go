package relay

import (
	"os"
	"regexp"

	"aspirewg/internal/wgconf"
)

func readFile(p string) (string, error) { b, err := os.ReadFile(p); return string(b), err }

// counterReader is deterministic "randomness": every byte differs from the last.
type counterReader struct{ n byte }

func (c *counterReader) Read(p []byte) (int, error) {
	for i := range p {
		c.n++
		p[i] = c.n
	}
	return len(p), nil
}

func matches(re, s string) bool { return regexp.MustCompile(re).MatchString(s) }

// Peers lists the members of the default relay, which most tests work in.
func (s *Store) Peers() []wgconf.Peer {
	unlock, err := s.lock()
	if err != nil {
		return nil
	}
	defer unlock()
	if s.load() != nil {
		return nil
	}
	var peers []wgconf.Peer
	for _, m := range s.st.members(s.st.DefaultRelay) {
		peers = append(peers, m.Peer)
	}
	return peers
}
