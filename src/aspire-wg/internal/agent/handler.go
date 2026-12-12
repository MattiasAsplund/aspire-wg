// Package agent is the interface another program on the relay host, such as a
// web service, uses to change the relays without running as root. It serves
// HTTP on a unix socket that only that program's user can use. It knows nothing
// about people: the caller decides who may do what.
//
// The agent acts only on relays it created (see relay.Store's managed
// operations), and every request that changes something can be repeated.
//
//	GET    /v1/relays
//	PUT    /v1/relays/{id}           {"label"}
//	DELETE /v1/relays/{id}
//	GET    /v1/relays/{id}/devices
//	PUT    /v1/relays/{id}/devices   {"public_key", "name", "role"}
//	DELETE /v1/relays/{id}/devices   {"public_key"}
//	PUT    /v1/sessions              {"public_key"}
package agent

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

// Host applies changes to the running system.
type Host interface {
	// Apply brings the firewall and WireGuard up to date with the store.
	Apply() error
	StartSession(netip.Addr) error
	EndSession(netip.Addr) error
	// Sessions returns the time each consumer has left.
	Sessions() (map[netip.Addr]time.Duration, error)
}

const maxBody = 4096

type relayJSON struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Device is a member of a relay as the agent reports it.
type Device struct {
	PublicKey      string      `json:"public_key"`
	Name           string      `json:"name"`
	Role           wgconf.Role `json:"role"`
	Address        netip.Addr  `json:"address"`
	Ports          []int       `json:"ports"`
	SessionSeconds int         `json:"session_seconds"`
}

// Enrolment is what a device needs to configure its tunnel.
type Enrolment struct {
	Address        netip.Addr  `json:"address"`
	Role           wgconf.Role `json:"role"`
	Subnet         string      `json:"subnet"`
	Endpoint       string      `json:"endpoint"`
	RelayPublicKey string      `json:"relay_public_key"`
}

type keyRequest struct {
	PublicKey string `json:"public_key"`
}

func Handler(s *relay.Store, n wgconf.Network, host Host) http.Handler {
	mux := http.NewServeMux()
	// changed applies a stored change and answers 204. It applies even when
	// nothing changed: the earlier attempt may have failed exactly here.
	changed := func(w http.ResponseWriter, err error) {
		if err == nil {
			err = host.Apply()
		}
		reply(w, err, nil)
	}
	mux.HandleFunc("GET /v1/relays", func(w http.ResponseWriter, _ *http.Request) {
		relays, err := s.ManagedRelays()
		out := []relayJSON{}
		for _, r := range relays {
			out = append(out, relayJSON{r.ID, r.Label})
		}
		reply(w, err, map[string]any{"relays": out})
	})
	mux.HandleFunc("PUT /v1/relays/{id}", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Label string `json:"label"`
		}
		if decode(w, r, &req) {
			changed(w, s.CreateManaged(r.PathValue("id"), req.Label))
		}
	})
	mux.HandleFunc("DELETE /v1/relays/{id}", func(w http.ResponseWriter, r *http.Request) {
		changed(w, s.DeleteManaged(r.PathValue("id")))
	})
	mux.HandleFunc("GET /v1/relays/{id}/devices", func(w http.ResponseWriter, r *http.Request) {
		members, err := s.ManagedMembers(r.PathValue("id"))
		if err != nil {
			reply(w, err, nil)
			return
		}
		left, err := host.Sessions()
		out := []Device{}
		for _, m := range members {
			d := Device{PublicKey: m.PublicKey, Name: m.Name, Role: m.Role, Address: m.Address, Ports: append([]int{}, m.Ports...)}
			if m.Role == wgconf.RoleConsumer {
				d.SessionSeconds = int(left[m.Address] / time.Second)
			}
			out = append(out, d)
		}
		reply(w, err, map[string]any{"devices": out})
	})
	mux.HandleFunc("PUT /v1/relays/{id}/devices", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			PublicKey string      `json:"public_key"`
			Name      string      `json:"name"`
			Role      wgconf.Role `json:"role"`
		}
		if !decode(w, r, &req) {
			return
		}
		m, err := s.EnsureDevice(r.PathValue("id"), req.PublicKey, req.Name, req.Role, host.EndSession)
		if err == nil {
			err = host.Apply()
		}
		reply(w, err, Enrolment{Address: m.Address, Role: m.Role, Subnet: n.Subnet.Masked().String(), Endpoint: n.Endpoint, RelayPublicKey: n.RelayKey})
	})
	mux.HandleFunc("DELETE /v1/relays/{id}/devices", func(w http.ResponseWriter, r *http.Request) {
		var req keyRequest
		if decode(w, r, &req) {
			changed(w, s.RemoveDevice(r.PathValue("id"), req.PublicKey))
		}
	})
	mux.HandleFunc("PUT /v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		var req keyRequest
		if !decode(w, r, &req) {
			return
		}
		addr, err := s.ManagedConsumer(req.PublicKey)
		if err == nil {
			err = host.StartSession(addr)
		}
		reply(w, err, nil)
	})
	return mux
}

// reply answers with body, or 204 without one, or with the status for err. The
// caller is a local service, so errors of its own making are spelled out.
func reply(w http.ResponseWriter, err error, body any) {
	status := 0
	switch {
	case err == nil && body == nil:
		w.WriteHeader(http.StatusNoContent)
		return
	case err == nil:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(body)
		return
	case errors.Is(err, relay.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, relay.ErrNotManaged), errors.Is(err, relay.ErrForeignKey):
		status = http.StatusForbidden
	case errors.Is(err, relay.ErrNameTaken), errors.Is(err, relay.ErrAlreadyMember):
		status = http.StatusConflict
	case errors.Is(err, relay.ErrInvalidName), errors.Is(err, relay.ErrInvalidKey), errors.Is(err, relay.ErrInvalidRole):
		status = http.StatusBadRequest
	default:
		status = http.StatusInternalServerError
	}
	http.Error(w, err.Error(), status)
}

// decode reads a small JSON request into v, or refuses it.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		status := http.StatusBadRequest
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "malformed request", status)
		return false
	}
	return true
}
