package e2e

import (
	"regexp"
	"strings"
)

var forwardLine = regexp.MustCompile(`(?m)^ .*?(127\.0\.0\.1:\d+) +-> +(\S+)$`)

// offered reads connect's output: the local address of each "server:port" in
// its latest listing. It is nil before the first listing.
func offered(log string) map[string]string {
	start := max(strings.LastIndex(log, "open on this machine:"), strings.LastIndex(log, "nothing is shared with you"))
	if start < 0 {
		return nil
	}
	out := map[string]string{}
	for _, m := range forwardLine.FindAllStringSubmatch(log[start:], -1) {
		out[m[2]] = m[1]
	}
	return out
}
