package lxctest

import (
	"fmt"
	"os/exec"
	"strings"
)

// ExecRunner runs real commands on the host. A failure carries stderr.
type ExecRunner struct{}

func (ExecRunner) Run(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s%s", name, strings.Join(args, " "), err, strings.TrimSpace(errOut.String()), strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}
