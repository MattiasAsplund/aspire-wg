//go:build !linux

package agent

import (
	"errors"
	"net"
)

// Listen is only implemented on Linux, the only system a relay host runs on.
func Listen(string, int) (net.Listener, error) {
	return nil, errors.New("agent: only supported on Linux")
}
