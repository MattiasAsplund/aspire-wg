// Package relay holds the relay's persistent state: registered peers and
// pending invites. Invite tokens are stored only as SHA-256 hashes.
package relay

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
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
	Role    wgconf.Role `json:"role"`
	Expires time.Time   `json:"expires"`
}

type state struct {
	Peers   []wgconf.Peer `json:"peers"`
	Invites []invite      `json:"invites"`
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
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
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

func (s *Store) load() error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.st = state{}
		return nil
	}
	if err != nil {
		return err
	}
	s.st = state{}
	return json.Unmarshal(b, &s.st)
}

func hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// Invite creates a single-use token valid for ttl. The token is returned
// once; only its hash is kept.
func (s *Store) Invite(role wgconf.Role, ttl time.Duration) (string, error) {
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
	s.st.Invites = append(s.st.Invites, invite{Hash: hash(tok), Role: role, Expires: s.now().Add(ttl)})
	return tok, s.save()
}

// Redeem consumes the token and registers the peer. A rejected key or name
// leaves the token usable.
func (s *Store) Redeem(token, name, publicKey string) (wgconf.Peer, error) {
	unlock, err := s.lock()
	if err != nil {
		return wgconf.Peer{}, err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return wgconf.Peer{}, err
	}
	idx := -1
	h := hash(token)
	for i, inv := range s.st.Invites {
		if inv.Hash == h && s.now().Before(inv.Expires) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return wgconf.Peer{}, ErrInvalidToken
	}
	if b, err := base64.StdEncoding.DecodeString(publicKey); err != nil || len(b) != 32 {
		return wgconf.Peer{}, ErrInvalidKey
	}
	if !nameRE.MatchString(name) {
		return wgconf.Peer{}, ErrInvalidName
	}
	used := make([]netip.Addr, 0, len(s.st.Peers))
	for _, p := range s.st.Peers {
		if p.Name == name || p.PublicKey == publicKey {
			return wgconf.Peer{}, ErrNameTaken
		}
		used = append(used, p.Address)
	}
	addr, err := wgconf.Allocate(s.subnet, used)
	if err != nil {
		return wgconf.Peer{}, err
	}
	peer := wgconf.Peer{Name: name, Role: s.st.Invites[idx].Role, PublicKey: publicKey, Address: addr}
	s.st.Peers = append(s.st.Peers, peer)
	s.st.Invites = append(s.st.Invites[:idx], s.st.Invites[idx+1:]...)
	return peer, s.save()
}

func (s *Store) Revoke(name string) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.load(); err != nil {
		return err
	}
	for i, p := range s.st.Peers {
		if p.Name == name {
			s.st.Peers = append(s.st.Peers[:i], s.st.Peers[i+1:]...)
			return s.save()
		}
	}
	return ErrNotFound
}

func (s *Store) Peers() []wgconf.Peer {
	unlock, err := s.lock()
	if err != nil {
		return nil
	}
	defer unlock()
	if s.load() != nil {
		return nil
	}
	return append([]wgconf.Peer(nil), s.st.Peers...)
}

func (s *Store) save() error {
	b, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

var ErrInvalidPorts = errors.New("relay: invalid port list")

const maxPorts = 256

// SetPorts records the TCP ports the server at addr announced, replacing the
// previous list. It reports whether the stored list changed. Only servers can
// announce; anything else is ErrNotFound.
func (s *Store) SetPorts(addr netip.Addr, ports []int) (bool, error) {
	if len(ports) > maxPorts {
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
	for i, p := range s.st.Peers {
		if p.Address != addr || p.Role != wgconf.RoleServer {
			continue
		}
		if slices.Equal(p.Ports, clean) {
			return false, nil
		}
		s.st.Peers[i].Ports = clean
		return true, s.save()
	}
	return false, ErrNotFound
}
