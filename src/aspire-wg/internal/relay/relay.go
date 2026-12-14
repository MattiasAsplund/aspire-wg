// Package relay holds the relay host's persistent state: devices, the relays
// they are members of, and pending invites. Invite tokens are stored only as
// SHA-256 hashes.
package relay

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"aspirewg/internal/wgconf"
)

var (
	ErrInvalidToken = errors.New("relay: invalid, used or expired token")
	ErrInvalidKey   = errors.New("relay: invalid public key")
	ErrInvalidName  = errors.New("relay: invalid name")
	ErrNameTaken    = errors.New("relay: name or key already registered")
	ErrNotFound     = errors.New("relay: peer not found")
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type invite struct {
	Hash    string      `json:"hash"`
	RelayID string      `json:"relay_id"`
	Role    wgconf.Role `json:"role"`
	Expires time.Time   `json:"expires"`
}

// device is one machine: one key, one address, one tunnel.
type device struct {
	PublicKey string     `json:"public_key"`
	Address   netip.Addr `json:"address"`
	// Managed marks a device the managed operations enrolled. Only those can
	// they add to a relay.
	Managed bool `json:"managed,omitempty"`
}

// membership gives a device a role in one relay. Names are unique per relay.
type membership struct {
	RelayID string      `json:"relay_id"`
	Address netip.Addr  `json:"address"` // identifies the device
	Role    wgconf.Role `json:"role"`
	Name    string      `json:"name"`
	Ports   []int       `json:"ports,omitempty"` // announced by a server (AutoPorts mode)
	// Resources is what the server says it runs, for display only.
	Resources []wgconf.Resource `json:"resources,omitempty"`
}

type state struct {
	Version int `json:"version"`
	// Peers holds only a note. It was a list before relays existed, so an older
	// aspire-wg fails to parse this file instead of reading it as empty and
	// overwriting it.
	Peers        string       `json:"peers"`
	DefaultRelay string       `json:"default_relay,omitempty"`
	Relays       []Relay      `json:"relays"`
	Devices      []device     `json:"devices"`
	Memberships  []membership `json:"memberships"`
	Invites      []invite     `json:"invites"`
	Sessions     []session    `json:"sessions,omitempty"`
}

type Store struct {
	mu     sync.Mutex
	path   string
	subnet netip.Prefix
	now    func() time.Time
	rnd    io.Reader
	st     state
}

// New loads the state at path, or starts empty if the file does not exist.
func New(path string, subnet netip.Prefix, now func() time.Time, rnd io.Reader) (*Store, error) {
	s := &Store{path: path, subnet: subnet, now: now, rnd: rnd}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return s, s.load()
}

// lock serialises access across goroutines and processes (serve, invite and
// revoke all share one state file). Call load after locking: the file, not
// memory, is the source of truth.
func (s *Store) lock() (unlock func(), err error) {
	s.mu.Lock()
	f, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err == nil {
		err = lockFile(f)
	}
	if err != nil {
		if f != nil {
			f.Close()
		}
		s.mu.Unlock()
		return nil, err
	}
	return func() { f.Close(); s.mu.Unlock() }, nil
}

// load reads the state file, migrating one written before relays existed.
// The caller holds the lock.
func (s *Store) load() error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.st = state{}
		return nil
	}
	if err != nil {
		return err
	}
	var file struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		return err
	}
	switch file.Version {
	case 0:
		return s.migrate(b)
	case stateVersion:
		s.st = state{}
		return json.Unmarshal(b, &s.st)
	}
	return fmt.Errorf("relay: %s has version %d, which this aspire-wg does not know", s.path, file.Version)
}

func hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// Invite creates a single-use token valid for ttl. The token is returned
// once; only its hash is kept.
func (s *Store) Invite(relayID string, role wgconf.Role, ttl time.Duration) (string, error) {
	if role != wgconf.RoleServer && role != wgconf.RoleConsumer {
		return "", errors.New("relay: invalid role")
	}
	unlock, err := s.lock()
	if err != nil {
		return "", err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return "", err
	}
	if !s.st.hasRelay(relayID) {
		return "", ErrNotFound
	}
	// A leading '-' would make `join <token>` read the token as a flag, so
	// draw again in that case (1 in 64).
	var tok string
	for tok == "" || strings.HasPrefix(tok, "-") {
		raw := make([]byte, 32)
		if _, err := io.ReadFull(s.rnd, raw); err != nil {
			return "", err
		}
		tok = base64.RawURLEncoding.EncodeToString(raw)
	}
	s.st.Invites = append(s.st.Invites, invite{Hash: hash(tok), RelayID: relayID, Role: role, Expires: s.now().Add(ttl)})
	return tok, s.save()
}

// Redeem consumes the token, registers a new device and makes it a member of
// the invite's relay. A rejected key or name leaves the token usable.
func (s *Store) Redeem(token, name, publicKey string) (Member, error) {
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
	if b, err := base64.StdEncoding.DecodeString(publicKey); err != nil || len(b) != 32 {
		return Member{}, ErrInvalidKey
	}
	if !nameRE.MatchString(name) {
		return Member{}, ErrInvalidName
	}
	inv := s.st.Invites[idx]
	if s.st.nameTaken(inv.RelayID, name) {
		return Member{}, ErrNameTaken
	}
	used := make([]netip.Addr, 0, len(s.st.Devices))
	for _, d := range s.st.Devices {
		if d.PublicKey == publicKey {
			return Member{}, ErrNameTaken
		}
		used = append(used, d.Address)
	}
	addr, err := wgconf.Allocate(s.subnet, used)
	if err != nil {
		return Member{}, err
	}
	m := membership{RelayID: inv.RelayID, Address: addr, Role: inv.Role, Name: name}
	s.st.Devices = append(s.st.Devices, device{PublicKey: publicKey, Address: addr})
	s.st.Memberships = append(s.st.Memberships, m)
	s.st.Invites = slices.Delete(s.st.Invites, idx, idx+1)
	return s.st.member(m), s.save()
}

// findInvite returns the index of the unexpired invite for token, or -1.
func (s *Store) findInvite(token string) int {
	h := hash(token)
	return slices.IndexFunc(s.st.Invites, func(inv invite) bool {
		return inv.Hash == h && s.now().Before(inv.Expires)
	})
}

// Revoke removes the named member from the relay.
func (s *Store) Revoke(relayID, name string) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return err
	}
	i := slices.IndexFunc(s.st.Memberships, func(m membership) bool {
		return m.RelayID == relayID && m.Name == name
	})
	if i < 0 {
		return ErrNotFound
	}
	s.st.Memberships = slices.Delete(s.st.Memberships, i, i+1)
	s.st.dropUnusedDevices()
	return s.save()
}

func (s *Store) save() error {
	s.st.Version, s.st.Peers = stateVersion, peersNote
	b, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	return replaceFile(s.path, b)
}

// replaceFile atomically writes a file only its owner can read.
func replaceFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

var ErrInvalidPorts = errors.New("relay: invalid port list")

const maxPorts = 256

// SetPorts records the TCP ports the server at addr announced for a relay,
// replacing that relay's previous list. relayID may be empty when the device is
// a server in exactly one relay. It reports whether the stored list changed.
// Only servers can announce; anything else is ErrNotFound.
func (s *Store) SetPorts(addr netip.Addr, relayID string, ports []int) (bool, error) {
	return s.SetShared(addr, relayID, ports, nil)
}

// SetShared is SetPorts with what the server says about its resources, which
// consumers are shown. It grants nothing.
func (s *Store) SetShared(addr netip.Addr, relayID string, ports []int, resources []wgconf.Resource) (bool, error) {
	if len(ports) > maxPorts || !wgconf.ValidResources(resources) {
		return false, ErrInvalidPorts
	}
	clean := slices.Clone(ports)
	for _, p := range clean {
		if p < 1 || p > 65535 {
			return false, ErrInvalidPorts
		}
	}
	slices.Sort(clean)
	clean = slices.Compact(clean)
	if len(clean) == 0 {
		clean = nil
	}
	unlock, err := s.lock()
	if err != nil {
		return false, err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return false, err
	}
	i, err := s.st.serving(addr, relayID)
	if err != nil {
		return false, err
	}
	if len(resources) == 0 {
		resources = nil
	}
	if slices.Equal(s.st.Memberships[i].Ports, clean) && reflect.DeepEqual(s.st.Memberships[i].Resources, resources) {
		return false, nil
	}
	s.st.Memberships[i].Ports, s.st.Memberships[i].Resources = clean, resources
	return true, s.save()
}
