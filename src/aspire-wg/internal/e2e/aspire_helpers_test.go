package e2e

import (
	"encoding/json"
	"fmt"
	"slices"
)

// peerPorts returns the ports the relay holds for the named peer, read from
// the relay's state.json.
func peerPorts(stateJSON []byte, name string) ([]int, error) {
	var st struct {
		Memberships []struct {
			Name  string
			Ports []int
		}
	}
	if err := json.Unmarshal(stateJSON, &st); err != nil {
		return nil, err
	}
	for _, p := range st.Memberships {
		if p.Name == name {
			ports := slices.Clone(p.Ports)
			slices.Sort(ports)
			return ports, nil
		}
	}
	return nil, fmt.Errorf("no peer %q in relay state", name)
}

// reachable reports whether an HTTP status code from `curl -w %{http_code}`
// means a web server answered (any status; 000 means no connection).
func reachable(code string) bool {
	return len(code) == 3 && code != "000" && code[0] >= '1' && code[0] <= '5'
}
