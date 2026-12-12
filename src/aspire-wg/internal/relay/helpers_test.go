package relay

import (
	"os"
	"regexp"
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
