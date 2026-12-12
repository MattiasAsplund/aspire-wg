// Package relayapi is the client of the FolkID Relay API: it signs a person in
// with FolkID through the API's identity provider and calls the API as them.
package relayapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Person struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Relay struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Role  string `json:"role"`
}

// Enrolment is what this machine needs to set up its tunnel.
type Enrolment struct {
	RelayID        string `json:"relay_id"`
	Role           string `json:"role"`
	Address        string `json:"address"`
	Subnet         string `json:"subnet"`
	Endpoint       string `json:"endpoint"`
	RelayPublicKey string `json:"relay_public_key"`
}

type Client struct {
	base string
	http *http.Client
}

const maxAnswer = 1 << 20

// protected refuses addresses that would send tokens over a network unencrypted.
func protected(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("%q is not a URL", address)
	}
	local := u.Hostname() == "localhost"
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		local = ip.IsLoopback()
	}
	if u.Host == "" || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && local)) {
		return nil, fmt.Errorf("%q must be an https:// address", address)
	}
	return u, nil
}

// New makes a client of the API at base. A nil client means a default one.
func New(base string, client *http.Client) (*Client, error) {
	u, err := protected(base)
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%q has more than an address and a path", base)
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{strings.TrimRight(base, "/"), client}, nil
}

func random() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// SignIn has the person sign in afresh with FolkID and returns an access token.
// show is given the page to open; the browser must run on this machine, or
// reach its loopback port.
func (c *Client) SignIn(ctx context.Context, show func(page string)) (string, error) {
	var config struct {
		Issuer   string `json:"issuer"`
		ClientID string `json:"client_id"`
	}
	if err := c.call(ctx, http.MethodGet, c.base+"/v1/config", "", nil, &config); err != nil {
		return "", err
	}
	if _, err := protected(config.Issuer); err != nil {
		return "", fmt.Errorf("sign-in address: %w", err)
	}
	var endpoints struct {
		Authorize string `json:"authorization_endpoint"`
		Token     string `json:"token_endpoint"`
	}
	if err := c.call(ctx, http.MethodGet, strings.TrimRight(config.Issuer, "/")+"/.well-known/openid-configuration", "", nil, &endpoints); err != nil {
		return "", err
	}
	authorize, err := protected(endpoints.Authorize)
	if err != nil {
		return "", fmt.Errorf("sign-in address: %w", err)
	}
	if _, err := protected(endpoints.Token); err != nil {
		return "", fmt.Errorf("sign-in address: %w", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	answer := make(chan url.Values, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "Back to the terminal. You can close this window.\n")
		select {
		case answer <- r.URL.Query():
		default:
		}
	})}
	go srv.Serve(l)
	// Lets the browser get its page before the listener goes.
	defer func() {
		done, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if srv.Shutdown(done) != nil {
			srv.Close()
		}
	}()

	redirect := "http://" + l.Addr().String() + "/callback"
	state, verifier := random(), random()
	challenge := sha256.Sum256([]byte(verifier))
	q := authorize.Query()
	for k, v := range map[string]string{
		"client_id": config.ClientID, "response_type": "code", "scope": "openid", "redirect_uri": redirect, "state": state,
		// A new sign-in even if the browser is still signed in, straight to FolkID.
		"prompt": "login", "kc_idp_hint": "folkid",
		"code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]), "code_challenge_method": "S256",
	} {
		q.Set(k, v)
	}
	authorize.RawQuery = q.Encode()
	// Not awaited: the answer comes to the listener.
	go show(authorize.String())

	var back url.Values
	select {
	case back = <-answer:
	case <-ctx.Done():
		return "", fmt.Errorf("no sign-in: %w", ctx.Err())
	}
	if back.Get("state") != state {
		return "", errors.New("sign-in: the answer has the wrong state, so it is not to this sign-in")
	}
	if back.Get("code") == "" {
		return "", fmt.Errorf("sign-in refused: %s %s", back.Get("error"), back.Get("error_description"))
	}

	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {config.ClientID}, "code": {back.Get("code")},
		"redirect_uri": {redirect}, "code_verifier": {verifier}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoints.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := c.do(req, &token); err != nil {
		return "", fmt.Errorf("sign-in: %w", err)
	}
	return token.AccessToken, nil
}

func (c *Client) Me(ctx context.Context, token string) (Person, error) {
	var p Person
	err := c.call(ctx, http.MethodGet, c.base+"/v1/me", token, nil, &p)
	return p, err
}

// Relays lists the relays the person owns or has joined.
func (c *Client) Relays(ctx context.Context, token string) ([]Relay, error) {
	var out struct {
		Relays []Relay `json:"relays"`
	}
	err := c.call(ctx, http.MethodGet, c.base+"/v1/relays", token, nil, &out)
	return out.Relays, err
}

// Device is one of the person's own machines.
type Device struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
}

// Devices lists the person's own machines.
func (c *Client) Devices(ctx context.Context, token string) ([]Device, error) {
	var out struct {
		Devices []Device `json:"devices"`
	}
	err := c.call(ctx, http.MethodGet, c.base+"/v1/me/devices", token, nil, &out)
	return out.Devices, err
}

// Renew starts a consumer device's hour of access again. It needs a fresh sign-in.
func (c *Client) Renew(ctx context.Context, token, deviceID string) error {
	return c.call(ctx, http.MethodPost, c.base+"/v1/me/devices/"+url.PathEscape(deviceID)+"/session", token, nil, nil)
}

// Join uses a join link's code.
func (c *Client) Join(ctx context.Context, token, code string) (Relay, error) {
	var r Relay
	err := c.call(ctx, http.MethodPost, c.base+"/v1/join", token, map[string]string{"code": code}, &r)
	return r, err
}

// Enrol adds the machine with publicKey to a relay. It needs a fresh sign-in.
func (c *Client) Enrol(ctx context.Context, token, relayID, publicKey, name, role string) (Enrolment, error) {
	var e Enrolment
	err := c.call(ctx, http.MethodPost, c.base+"/v1/relays/"+url.PathEscape(relayID)+"/devices", token,
		map[string]string{"public_key": publicKey, "name": name, "role": role}, &e)
	return e, err
}

func (c *Client) call(ctx context.Context, method, address, token string, body, answer any) error {
	var content io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		content = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, address, content)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return c.do(req, answer)
}

func (c *Client) do(req *http.Request, answer any) error {
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		var why struct {
			Error string `json:"error"`
		}
		json.NewDecoder(io.LimitReader(res.Body, 512)).Decode(&why)
		return fmt.Errorf("%s %s: %s %s", req.Method, req.URL.Path, res.Status, why.Error)
	}
	if answer == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxAnswer)).Decode(answer); err != nil {
		return fmt.Errorf("%s %s: %w", req.Method, req.URL.Path, err)
	}
	return nil
}
