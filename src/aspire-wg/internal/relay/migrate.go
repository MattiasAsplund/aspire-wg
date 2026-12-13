package relay

import (
	"encoding/json"
	"fmt"

	"aspirewg/internal/wgconf"
)

const (
	stateVersion = 2
	peersNote    = "moved to devices and memberships"
	// BackupSuffix is appended to the state file's name for the copy of the
	// pre-relay state that migration keeps.
	BackupSuffix = ".v1"
)

// migrate turns the pre-relay state in b into version 2, with every peer and
// invite in the default relay. The original is copied aside first; if anything
// fails the file is left as it was.
func (s *Store) migrate(b []byte) error {
	var old struct {
		Peers   []wgconf.Peer `json:"peers"`
		Invites []invite      `json:"invites"`
	}
	if err := json.Unmarshal(b, &old); err != nil {
		return err
	}
	s.st = state{}
	r, err := s.addRelay(defaultLabel)
	if err != nil {
		return err
	}
	s.st.DefaultRelay = r.ID
	for _, p := range old.Peers {
		s.st.Devices = append(s.st.Devices, device{PublicKey: p.PublicKey, Address: p.Address})
		s.st.Memberships = append(s.st.Memberships, membership{
			RelayID: r.ID, Address: p.Address, Role: p.Role, Name: p.Name, Ports: p.Ports,
		})
	}
	for _, inv := range old.Invites {
		inv.RelayID = r.ID
		s.st.Invites = append(s.st.Invites, inv)
	}
	if err := replaceFile(s.path+BackupSuffix, b); err != nil {
		return fmt.Errorf("relay: cannot back up the state before migrating it: %w", err)
	}
	return s.save()
}
