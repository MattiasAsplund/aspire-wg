// Package enroll implements the join protocol: a client presents an invite
// token and its public key and receives its address and the relay details.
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
	"time"

	"aspirewg/internal/relay"
	"aspirewg/internal/wgconf"
)

const maxBody = 4096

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
}

// Handler serves POST /v1/join. onChange runs after a peer is registered
// (typically: rewrite the relay config and reload WireGuard).
func Handler(s *relay.Store, n wgconf.Network, onChange func() error) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var req JoinRequest
		if err := dec.Decode(&req); err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "malformed request", http.StatusBadRequest)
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
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(JoinResponse{
			Address:        peer.Address.String(),
			Role:           peer.Role,
			Subnet:         n.Subnet.Masked().String(),
			Endpoint:       n.Endpoint,
			RelayPublicKey: n.RelayKey,
		})
	})
	mux.HandleFunc("POST /v1/ports", func(w http.ResponseWriter, r *http.Request) {
		// Authentication is the WireGuard source address: only a tunnel
		// carrying a peer's key can originate it. Refuse anything that did not
		// arrive on the relay's own VPN address, so the public listener cannot
		// be used to claim a VPN address.
		if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			if ap, err := netip.ParseAddrPort(la.String()); err != nil || ap.Addr().Unmap() != wgconf.RelayAddr(n.Subnet) {
				http.Error(w, "not available here", http.StatusForbidden)
				return
			}
		}
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !n.Subnet.Contains(ap.Addr().Unmap()) {
			http.Error(w, "not a VPN peer", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var req portsRequest
		if err := dec.Decode(&req); err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "malformed request", http.StatusBadRequest)
			return
		}
		changed, err := s.SetPorts(ap.Addr().Unmap(), "", req.Ports)
		switch {
		case errors.Is(err, relay.ErrNotFound):
			http.Error(w, "not a registered server", http.StatusForbidden)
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

type portsRequest struct {
	Ports []int `json:"ports"`
}

// Join calls the relay's enrolment endpoint.
func Join(ctx context.Context, baseURL string, req JoinRequest) (JoinResponse, error) {
	body, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/v1/join", bytes.NewReader(body))
	if err != nil {
		return JoinResponse{}, err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(hr)
	if err != nil {
		return JoinResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return JoinResponse{}, fmt.Errorf("enrolment refused (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var out JoinResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&out); err != nil {
		return JoinResponse{}, err
	}
	return out, nil
}

// AnnouncePorts tells the relay which TCP ports this server publishes. It
// must be sent over the VPN to the relay's VPN address: the relay identifies
// the server by its (WireGuard-authenticated) source address.
func AnnouncePorts(ctx context.Context, baseURL string, ports []int) error {
	if ports == nil {
		ports = []int{}
	}
	body, _ := json.Marshal(portsRequest{Ports: ports})
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/v1/ports", bytes.NewReader(body))
	if err != nil {
		return err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(hr)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("relay refused the port list (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}
