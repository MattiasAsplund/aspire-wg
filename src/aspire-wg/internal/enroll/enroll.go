// Package enroll implements the protocol between clients and the relay host. A
// new device presents an invite token and its public key and receives its
// address and the relay details. An enrolled device can, over the VPN, join
// further relays and announce its ports.
package enroll

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

const maxBody = 4096

// maxAnnouncement bounds what a server says about its ports and resources.
const maxAnnouncement = 128 << 10

type JoinRequest struct {
	Token     string `json:"token"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
}

type JoinResponse struct {
	Address        string      `json:"address"`
	Role           wgconf.Role `json:"role"`
	Subnet         string      `json:"subnet"`
	Endpoint       string      `json:"endpoint"`
	RelayPublicKey string      `json:"relay_public_key"`
	RelayID        string      `json:"relay_id"`
}

// MembershipRequest adds an enrolled device to the relay of the invite.
type MembershipRequest struct {
	Token string      `json:"token"`
	Name  string      `json:"name"`
	Role  wgconf.Role `json:"role,omitempty"` // refuse an invite for another role
}

type MembershipResponse struct {
	RelayID string      `json:"relay_id"`
	Role    wgconf.Role `json:"role"`
}

// Handler serves POST /v1/join for new devices and, for enrolled devices over
// the VPN, POST /v1/memberships and /v1/ports. onChange runs after the state
// changed (typically: apply the firewall and reload WireGuard). After a consumer
// joined a relay, startSession gives it its first session: redeeming the
// single-use invite stands for signing in. It reports its own failures, since
// the join has already happened.
func Handler(s *relay.Store, n wgconf.Network, onChange func() error, startSession func(netip.Addr)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		var req JoinRequest
		if !decode(w, r, &req) {
			return
		}
		peer, err := s.Redeem(req.Token, req.Name, req.PublicKey)
		switch {
		case errors.Is(err, relay.ErrInvalidToken):
			http.Error(w, "invalid token", http.StatusForbidden)
			return
		case errors.Is(err, relay.ErrInvalidKey), errors.Is(err, relay.ErrInvalidName):
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		case errors.Is(err, relay.ErrNameTaken):
			http.Error(w, "name or key already registered", http.StatusConflict)
			return
		case err != nil:
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if err := onChange(); err != nil {
			http.Error(w, "peer registered but relay reload failed", http.StatusInternalServerError)
			return
		}
		if peer.Role == wgconf.RoleConsumer {
			startSession(peer.Address)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(JoinResponse{
			Address:        peer.Address.String(),
			Role:           peer.Role,
			Subnet:         n.Subnet.Masked().String(),
			Endpoint:       n.Endpoint,
			RelayPublicKey: n.RelayKey,
			RelayID:        peer.RelayID,
		})
	})
	mux.HandleFunc("POST /v1/memberships", func(w http.ResponseWriter, r *http.Request) {
		addr, ok := VPNPeer(w, r, n)
		if !ok {
			return
		}
		var req MembershipRequest
		if !decode(w, r, &req) {
			return
		}
		m, err := s.AddMembership(req.Token, addr, req.Name, req.Role)
		switch {
		case errors.Is(err, relay.ErrInvalidToken):
			http.Error(w, "invalid token", http.StatusForbidden)
			return
		case errors.Is(err, relay.ErrNotFound):
			http.Error(w, "not an enrolled device", http.StatusForbidden)
			return
		case errors.Is(err, relay.ErrInvalidName):
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		case errors.Is(err, relay.ErrAlreadyMember), errors.Is(err, relay.ErrNameTaken), errors.Is(err, relay.ErrRoleMismatch):
			http.Error(w, err.Error(), http.StatusConflict)
			return
		case err != nil:
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if err := onChange(); err != nil {
			http.Error(w, "joined but relay reload failed", http.StatusInternalServerError)
			return
		}
		if m.Role == wgconf.RoleConsumer {
			startSession(m.Address)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(MembershipResponse{RelayID: m.RelayID, Role: m.Role})
	})
	mux.HandleFunc("POST /v1/ports", func(w http.ResponseWriter, r *http.Request) {
		addr, ok := VPNPeer(w, r, n)
		if !ok {
			return
		}
		var req portsRequest
		if !decodeUpTo(w, r, &req, maxAnnouncement) {
			return
		}
		changed, err := s.SetShared(addr, req.RelayID, req.Ports, req.Resources)
		switch {
		case errors.Is(err, relay.ErrNotFound):
			// The same answer for a relay that does not exist, so that relay
			// IDs cannot be probed.
			http.Error(w, "not a registered server", http.StatusForbidden)
			return
		case errors.Is(err, relay.ErrAmbiguousRelay):
			http.Error(w, err.Error(), http.StatusConflict)
			return
		case errors.Is(err, relay.ErrInvalidPorts):
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		case err != nil:
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if changed {
			if err := onChange(); err != nil {
				http.Error(w, "ports stored but relay reload failed", http.StatusInternalServerError)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

// VPNPeer returns the VPN address a request came from, or refuses it.
// Authentication is that address: only a tunnel carrying a device's key can
// originate it. Anything that did not arrive on the relay's own VPN address is
// refused, so the public listener cannot be used to claim a VPN address.
func VPNPeer(w http.ResponseWriter, r *http.Request, n wgconf.Network) (netip.Addr, bool) {
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if ap, err := netip.ParseAddrPort(la.String()); err != nil || ap.Addr().Unmap() != wgconf.RelayAddr(n.Subnet) {
			http.Error(w, "not available here", http.StatusForbidden)
			return netip.Addr{}, false
		}
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !n.Subnet.Contains(ap.Addr().Unmap()) {
		http.Error(w, "not a VPN peer", http.StatusForbidden)
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// decode reads a small JSON request into v, or refuses it.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeUpTo(w, r, v, maxBody)
}

func decodeUpTo(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "malformed request", http.StatusBadRequest)
		return false
	}
	return true
}

type portsRequest struct {
	RelayID string `json:"relay_id,omitempty"`
	Ports   []int  `json:"ports"`
	// Resources is for display only.
	Resources []wgconf.Resource `json:"resources,omitempty"`
}

// send posts body to the relay. A status other than 200 is an error that
// starts with refusal; otherwise the response is decoded into out, if given.
func send(ctx context.Context, baseURL, path, refusal string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := client(ctx).Do(hr)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s (%d): %s", refusal, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out)
}

// Join calls the relay's enrolment endpoint.
func Join(ctx context.Context, baseURL string, req JoinRequest) (JoinResponse, error) {
	var out JoinResponse
	if err := send(ctx, baseURL, "/v1/join", "enrolment refused", req, &out); err != nil {
		return JoinResponse{}, err
	}
	return out, nil
}

// AddMembership joins another relay. It must be sent over the VPN to the
// relay's VPN address: the relay identifies the device by its source address.
func AddMembership(ctx context.Context, baseURL string, req MembershipRequest) (MembershipResponse, error) {
	var out MembershipResponse
	if err := send(ctx, baseURL, "/v1/memberships", "relay refused to add this machine", req, &out); err != nil {
		return MembershipResponse{}, err
	}
	return out, nil
}

// AnnouncePorts tells the relay which TCP ports this server publishes for a
// relay; relayID may be empty if it is a server in only one. Like
// AddMembership, it must be sent over the VPN.
func AnnouncePorts(ctx context.Context, baseURL, relayID string, ports []int, resources ...wgconf.Resource) error {
	if ports == nil {
		ports = []int{}
	}
	return send(ctx, baseURL, "/v1/ports", "relay refused the port list", portsRequest{RelayID: relayID, Ports: ports, Resources: resources}, nil)
}
