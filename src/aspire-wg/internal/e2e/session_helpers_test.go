package e2e

import (
	"encoding/json"
	"slices"
	"time"
)

type stateSession struct {
	Address string    `json:"address"`
	Expires time.Time `json:"expires"`
}

// sessions reads the state file's sessions, keeping the rest as it is.
func sessions(stateJSON []byte) (map[string]json.RawMessage, []stateSession, error) {
	var state map[string]json.RawMessage
	if err := json.Unmarshal(stateJSON, &state); err != nil {
		return nil, nil, err
	}
	var list []stateSession
	if raw, ok := state["sessions"]; ok {
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, nil, err
		}
	}
	return state, list, nil
}

// sessionExpiry reads, from the relay's state.json, when the address's session
// ends.
func sessionExpiry(stateJSON []byte, address string) (time.Time, bool, error) {
	_, list, err := sessions(stateJSON)
	for _, s := range list {
		if s.Address == address {
			return s.Expires, true, err
		}
	}
	return time.Time{}, false, err
}

// withSession returns the state with the address's session ending at expires,
// or without one if expires is zero.
func withSession(stateJSON []byte, address string, expires time.Time) ([]byte, error) {
	state, list, err := sessions(stateJSON)
	if err != nil {
		return nil, err
	}
	list = slices.DeleteFunc(list, func(s stateSession) bool { return s.Address == address })
	if !expires.IsZero() {
		list = append(list, stateSession{address, expires})
	}
	if state["sessions"], err = json.Marshal(list); err != nil {
		return nil, err
	}
	return json.Marshal(state)
}
