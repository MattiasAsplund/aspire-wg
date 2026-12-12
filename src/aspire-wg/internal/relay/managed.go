package relay

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"aspirewg/internal/wgconf"
)

// The managed operations are what `aspire-wg agent` offers another program.
// They act only on relays they created, so that program can neither see nor
// change the relays the operator made on the relay host. Devices are named by
// public key, since addresses are reused, and every operation can be repeated:
// a caller that lost the answer just asks again.

var (
	ErrNotManaged  = errors.New("relay: the relay is not managed by the agent")
	ErrInvalidRole = errors.New("relay: invalid role")
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// locked runs fn on the freshly loaded state while holding the lock.
func (s *Store) locked(fn func() error) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return err
	}
	return fn()
}

// relayIndex returns the position of the relay, or -1.
func (st *state) relayIndex(id string) int {
	return slices.IndexFunc(st.Relays, func(r Relay) bool { return r.ID == id })
}

func (st *state) managed(id string) bool {
	i := st.relayIndex(id)
	return i >= 0 && st.Relays[i].Managed
}

func (st *state) address(publicKey string) (netip.Addr, bool) {
	for _, d := range st.Devices {
		if d.PublicKey == publicKey {
			return d.Address, true
		}
	}
	return netip.Addr{}, false
}

func validKey(publicKey string) bool {
	b, err := base64.StdEncoding.DecodeString(publicKey)
	return err == nil && len(b) == 32
}

func validLabel(label string) bool {
	return strings.TrimSpace(label) != "" && len(label) <= maxLabel && !strings.ContainsFunc(label, unicode.IsControl)
}

// CreateManaged creates a managed relay with the caller's ID, or renames it.
func (s *Store) CreateManaged(id, label string) error {
	if !uuidPattern.MatchString(id) || !validLabel(label) {
		return ErrInvalidName
	}
	return s.locked(func() error {
		switch i := s.st.relayIndex(id); {
		case i < 0:
			s.st.Relays = append(s.st.Relays, Relay{ID: id, Label: label, Managed: true})
		case !s.st.Relays[i].Managed:
			return ErrNotManaged
		default:
			s.st.Relays[i].Label = label
		}
		return s.save()
	})
}

// DeleteManaged removes a managed relay, if there is one.
func (s *Store) DeleteManaged(id string) error {
	return s.locked(func() error {
		i := s.st.relayIndex(id)
		if i < 0 {
			return nil
		}
		if !s.st.Relays[i].Managed {
			return ErrNotManaged
		}
		s.st.deleteRelay(id)
		return s.save()
	})
}

// EnsureDevice makes the device with publicKey a member of a managed relay. A
// device new to the host gets an address, which prepare sees before anything is
// stored.
func (s *Store) EnsureDevice(relayID, publicKey, name string, role wgconf.Role, prepare func(netip.Addr) error) (Member, error) {
	switch {
	case !validKey(publicKey):
		return Member{}, ErrInvalidKey
	case !nameRE.MatchString(name):
		return Member{}, ErrInvalidName
	case role != wgconf.RoleServer && role != wgconf.RoleConsumer:
		return Member{}, ErrInvalidRole
	}
	var out Member
	err := s.locked(func() error {
		if !s.st.managed(relayID) {
			return ErrNotFound
		}
		addr, known := s.st.address(publicKey)
		if known && !s.st.enrolledByUs(publicKey) {
			return ErrForeignKey
		}
		if known {
			for _, m := range s.st.Memberships {
				if m.RelayID == relayID && m.Address == addr {
					if m.Role != role || m.Name != name {
						return ErrAlreadyMember
					}
					out = s.st.member(m)
					return nil
				}
			}
		}
		if s.st.nameTaken(relayID, name) {
			return ErrNameTaken
		}
		if !known {
			used := make([]netip.Addr, 0, len(s.st.Devices))
			for _, d := range s.st.Devices {
				used = append(used, d.Address)
			}
			var err error
			if addr, err = wgconf.Allocate(s.subnet, used); err != nil {
				return err
			}
			if err := prepare(addr); err != nil {
				return err
			}
			s.st.Devices = append(s.st.Devices, device{PublicKey: publicKey, Address: addr, Managed: true})
		}
		m := membership{RelayID: relayID, Address: addr, Role: role, Name: name}
		s.st.Memberships = append(s.st.Memberships, m)
		out = s.st.member(m)
		return s.save()
	})
	if err != nil {
		return Member{}, err
	}
	return out, nil
}

// RemoveDevice ends the device's membership of a managed relay, if it has one.
func (s *Store) RemoveDevice(relayID, publicKey string) error {
	return s.locked(func() error {
		i := s.st.relayIndex(relayID)
		if i < 0 {
			return nil
		}
		if !s.st.Relays[i].Managed {
			return ErrNotManaged
		}
		addr, known := s.st.address(publicKey)
		if !known {
			return nil
		}
		s.st.Memberships = slices.DeleteFunc(s.st.Memberships, func(m membership) bool {
			return m.RelayID == relayID && m.Address == addr
		})
		s.st.dropUnusedDevices()
		return s.save()
	})
}

// ManagedRelays lists the relays the managed operations created.
func (s *Store) ManagedRelays() ([]Relay, error) {
	var out []Relay
	err := s.locked(func() error {
		for _, r := range s.st.Relays {
			if r.Managed {
				out = append(out, r)
			}
		}
		return nil
	})
	return out, err
}

// ManagedMembers lists the members of a managed relay.
func (s *Store) ManagedMembers(relayID string) ([]Member, error) {
	var out []Member
	err := s.locked(func() error {
		if !s.st.managed(relayID) {
			return ErrNotFound
		}
		out = s.st.members(relayID)
		return nil
	})
	return out, err
}

// ManagedConsumer returns the address of a device that is a consumer in some
// managed relay.
func (s *Store) ManagedConsumer(publicKey string) (netip.Addr, error) {
	var out netip.Addr
	err := s.locked(func() error {
		addr, known := s.st.address(publicKey)
		for _, m := range s.st.Memberships {
			if known && m.Address == addr && m.Role == wgconf.RoleConsumer && s.st.managed(m.RelayID) {
				out = addr
				return nil
			}
		}
		return ErrNotFound
	})
	return out, err
}

// ErrForeignKey refuses a public key the operator enrolled: keys are not
// secret, so knowing one must not give any say over its machine.
var ErrForeignKey = errors.New("relay: this key belongs to a machine enrolled on the command line")

func (st *state) enrolledByUs(publicKey string) bool {
	return slices.ContainsFunc(st.Devices, func(d device) bool { return d.PublicKey == publicKey && d.Managed })
}
