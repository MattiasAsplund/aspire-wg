package e2e

import (
	"errors"
	"fmt"
	"strings"
)

// checkUnprivileged judges what a container showed: the status of every
// aspire-wg process, its network interfaces and its firewall rules.
func checkUnprivileged(out string) error {
	processes, rest, ok := strings.Cut(out, "links:\n")
	links, rules, ok2 := strings.Cut(rest, "rules:")
	if !ok || !ok2 {
		return fmt.Errorf("unexpected output %q", out)
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(processes), "\n") {
		switch f := strings.Fields(line); {
		case len(f) == 5 && f[0] == "Uid:":
			n++
			for _, uid := range f[1:] {
				if uid != "1000" {
					return fmt.Errorf("a process does not run as the user: %s", line)
				}
			}
		case len(f) == 2 && f[0] == "CapEff:":
			if strings.Trim(f[1], "0") != "" {
				return fmt.Errorf("a process has capabilities: %s", line)
			}
		}
	}
	if n == 0 {
		return errors.New("no aspire-wg process to look at")
	}
	for _, link := range strings.Fields(links) {
		if link != "lo" && !strings.HasPrefix(link, "eth") {
			return fmt.Errorf("there is a network interface %q", link)
		}
	}
	if r := strings.TrimSpace(rules); r != "" {
		return fmt.Errorf("there are firewall rules:\n%s", r)
	}
	return nil
}
