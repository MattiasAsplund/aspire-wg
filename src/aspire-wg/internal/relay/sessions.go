package relay

import (
	"net/netip"
	"slices"
	"time"
)

// SessionTimeout is how long a consumer keeps its access without using it.
const SessionTimeout = time.Hour

// touchStep is how far a session must be from full before use writes it anew,
// so that traffic does not rewrite the state file all the time.
const touchStep = 10 * time.Second

// session is a consumer's right to use its grants until it expires.
type session struct {
	Address netip.Addr `json:"address"`
	Expires time.Time  `json:"expires"`
}

func (st *state) sessionIndex(a netip.Addr) int {
	return slices.IndexFunc(st.Sessions, func(s session) bool { return s.Address == a })
}

func (st *state) dropSession(a netip.Addr) {
	st.Sessions = slices.DeleteFunc(st.Sessions, func(s session) bool { return s.Address == a })
}

// StartSession gives the device a full session, whether or not it has one.
func (s *Store) StartSession(a netip.Addr) error {
	return s.locked(func() error {
		if s.st.publicKey(a) == "" {
			return ErrNotFound
		}
		now := s.now()
		s.st.dropSession(a)
		s.st.Sessions = slices.DeleteFunc(s.st.Sessions, func(x session) bool { return !now.Before(x.Expires) })
		s.st.Sessions = append(s.st.Sessions, session{Address: a, Expires: now.Add(SessionTimeout)})
		return s.save()
	})
}

// EndSession leaves the device without a session.
func (s *Store) EndSession(a netip.Addr) error {
	return s.locked(func() error {
		if s.st.sessionIndex(a) < 0 {
			return nil
		}
		s.st.dropSession(a)
		return s.save()
	})
}

// TouchSession records use: a live session starts over, an ended one stays
// ended. It reports whether the session was live.
func (s *Store) TouchSession(a netip.Addr) (live bool, err error) {
	err = s.locked(func() error {
		now := s.now()
		i := s.st.sessionIndex(a)
		if i < 0 || !now.Before(s.st.Sessions[i].Expires) {
			return nil
		}
		live = true
		until := now.Add(SessionTimeout)
		if until.Sub(s.st.Sessions[i].Expires) < touchStep {
			return nil
		}
		s.st.Sessions[i].Expires = until
		return s.save()
	})
	return live, err
}

// Sessions returns the time each device with a live session has left.
func (s *Store) Sessions() (map[netip.Addr]time.Duration, error) {
	out := map[netip.Addr]time.Duration{}
	err := s.locked(func() error {
		now := s.now()
		for _, x := range s.st.Sessions {
			if left := x.Expires.Sub(now); left > 0 {
				out[x.Address] = left
			}
		}
		return nil
	})
	return out, err
}
