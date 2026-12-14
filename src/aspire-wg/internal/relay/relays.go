package relay

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"

	"aspirewg/internal/wgconf"
)

const (
	maxLabel     = 64
	defaultLabel = "default"
)

// Relay is one isolated sharing space.
type Relay struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// Managed marks a relay created through the agent, the only ones it acts on.
	Managed bool `json:"managed,omitempty"`
}

// Member is a device as seen from one relay.
type Member = wgconf.Member

// newID returns a random (version 4) UUID.
func (s *Store) newID() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(s.rnd, b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

func (s *Store) addRelay(label string) (Relay, error) {
	id, err := s.newID()
	if err != nil {
		return Relay{}, err
	}
	r := Relay{ID: id, Label: label}
	s.st.Relays = append(s.st.Relays, r)
	return r, nil
}

func (s *Store) CreateRelay(label string) (Relay, error) {
	if !validLabel(label) {
		return Relay{}, ErrInvalidName
	}
	unlock, err := s.lock()
	if err != nil {
		return Relay{}, err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return Relay{}, err
	}
	r, err := s.addRelay(label)
	if err != nil {
		return Relay{}, err
	}
	return r, s.save()
}

func (s *Store) Relays() []Relay {
	unlock, err := s.lock()
	if err != nil {
		return nil
	}
	defer unlock()
	if s.load() != nil {
		return nil
	}
	return slices.Clone(s.st.Relays)
}

// DefaultRelay returns the relay used by commands that do not name one,
// creating it on first use.
func (s *Store) DefaultRelay() (string, error) {
	unlock, err := s.lock()
	if err != nil {
		return "", err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return "", err
	}
	if s.st.DefaultRelay != "" {
		return s.st.DefaultRelay, nil
	}
	r, err := s.addRelay(defaultLabel)
	if err != nil {
		return "", err
	}
	s.st.DefaultRelay = r.ID
	return r.ID, s.save()
}

func (s *Store) Members(relayID string) []Member {
	unlock, err := s.lock()
	if err != nil {
		return nil
	}
	defer unlock()
	if s.load() != nil {
		return nil
	}
	return s.st.members(relayID)
}

func (st *state) hasRelay(id string) bool {
	return slices.ContainsFunc(st.Relays, func(r Relay) bool { return r.ID == id })
}

func (st *state) nameTaken(relayID, name string) bool {
	return slices.ContainsFunc(st.Memberships, func(m membership) bool {
		return m.RelayID == relayID && m.Name == name
	})
}

func (st *state) publicKey(addr netip.Addr) string {
	for _, d := range st.Devices {
		if d.Address == addr {
			return d.PublicKey
		}
	}
	return ""
}

func (st *state) member(m membership) Member {
	return Member{RelayID: m.RelayID, Peer: wgconf.Peer{
		Name: m.Name, Role: m.Role, PublicKey: st.publicKey(m.Address), Address: m.Address, Ports: slices.Clone(m.Ports),
		Resources: slices.Clone(m.Resources),
	}}
}

func (st *state) members(relayID string) []Member {
	var out []Member
	for _, m := range st.Memberships {
		if m.RelayID == relayID {
			out = append(out, st.member(m))
		}
	}
	return out
}

// dropUnusedDevices removes devices without a membership, freeing their
// addresses, and ends their sessions so that the next owner starts without one.
func (st *state) dropUnusedDevices() {
	st.Devices = slices.DeleteFunc(st.Devices, func(d device) bool {
		unused := !slices.ContainsFunc(st.Memberships, func(m membership) bool { return m.Address == d.Address })
		if unused {
			st.dropSession(d.Address)
		}
		return unused
	})
}

var ErrAlreadyMember = errors.New("relay: device is already a member of this relay")

// AddMembership consumes the token and makes an enrolled device, identified by
// its address, a member of the invite's relay. The caller must have
// authenticated the address. A refusal leaves the token usable.
func (s *Store) AddMembership(token string, addr netip.Addr, name string, want wgconf.Role) (Member, error) {
	unlock, err := s.lock()
	if err != nil {
		return Member{}, err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return Member{}, err
	}
	idx := s.findInvite(token)
	if idx < 0 {
		return Member{}, ErrInvalidToken
	}
	if s.st.publicKey(addr) == "" {
		return Member{}, ErrNotFound
	}
	if !nameRE.MatchString(name) {
		return Member{}, ErrInvalidName
	}
	inv := s.st.Invites[idx]
	if want != "" && inv.Role != want {
		return Member{}, ErrRoleMismatch
	}
	if slices.ContainsFunc(s.st.Memberships, func(m membership) bool { return m.RelayID == inv.RelayID && m.Address == addr }) {
		return Member{}, ErrAlreadyMember
	}
	if s.st.nameTaken(inv.RelayID, name) {
		return Member{}, ErrNameTaken
	}
	m := membership{RelayID: inv.RelayID, Address: addr, Role: inv.Role, Name: name}
	s.st.Memberships = append(s.st.Memberships, m)
	s.st.Invites = slices.Delete(s.st.Invites, idx, idx+1)
	return s.st.member(m), s.save()
}

// DeleteRelay removes the relay, its memberships and invites, and any device
// that was in no other relay.
func (s *Store) DeleteRelay(id string) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return err
	}
	if !s.st.hasRelay(id) {
		return ErrNotFound
	}
	s.st.deleteRelay(id)
	return s.save()
}

// deleteRelay removes the relay, its memberships and invites, and any device
// that was in no other relay.
func (st *state) deleteRelay(id string) {
	st.Relays = slices.DeleteFunc(st.Relays, func(r Relay) bool { return r.ID == id })
	st.Memberships = slices.DeleteFunc(st.Memberships, func(m membership) bool { return m.RelayID == id })
	st.Invites = slices.DeleteFunc(st.Invites, func(i invite) bool { return i.RelayID == id })
	if st.DefaultRelay == id {
		st.DefaultRelay = ""
	}
	st.dropUnusedDevices()
}

var ErrAmbiguousRelay = errors.New("relay: the device serves several relays; name one")

// serving returns the index of the server membership of addr in relayID, or of
// its only server membership if relayID is empty.
func (st *state) serving(addr netip.Addr, relayID string) (int, error) {
	found := -1
	for i, m := range st.Memberships {
		if m.Address != addr || m.Role != wgconf.RoleServer || (relayID != "" && m.RelayID != relayID) {
			continue
		}
		if found >= 0 {
			return 0, ErrAmbiguousRelay
		}
		found = i
	}
	if found < 0 {
		return 0, ErrNotFound
	}
	return found, nil
}

// WithMembers calls fn with every membership of every relay, and holds the
// store's lock until fn returns: nothing changes while fn applies what it was
// given, so an older state can never be applied after a newer one. fn must not
// call the store.
func (s *Store) WithMembers(fn func([]Member) error) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return err
	}
	var members []Member
	for _, m := range s.st.Memberships {
		members = append(members, s.st.member(m))
	}
	return fn(members)
}

var ErrRoleMismatch = errors.New("relay: the invite is for another role")
