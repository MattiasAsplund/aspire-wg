// Package discover turns `aspire describe --format Json` output into the list
// of local HTTP endpoints that can be exposed over the VPN.
//
// Only the fields needed are decoded. The describe output also carries
// environment variables (API keys) and URLs with login tokens; none of that
// is kept: only resource name, type and state, and the scheme and port of each
// endpoint, never a URL.
package discover

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
)

type Endpoint struct {
	Resource string // display name, e.g. "web"
	Name     string // endpoint name, e.g. "http"
	Scheme   string // "http" or "https"
	Port     int
}

type describe struct {
	Resources []struct {
		DisplayName  string `json:"displayName"`
		ResourceType string `json:"resourceType"`
		State        string `json:"state"`
		URLs         []struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		} `json:"urls"`
	} `json:"resources"`
}

// Parse extracts the exposable endpoints: running resources' http(s) URLs on
// a loopback host, deduplicated by port, sorted by port. Empty output means
// no AppHost is running (that is how `aspire describe` reports it) and is not
// an error. Anything before the first '{' (banners) is ignored.
func Parse(out []byte) ([]Endpoint, error) {
	d, err := decode(out)
	if err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	var eps []Endpoint
	for _, r := range d.Resources {
		if r.State != "Running" {
			continue
		}
		for _, u := range r.URLs {
			scheme, port, ok := local(u.URL)
			if !ok || seen[port] {
				continue
			}
			seen[port] = true
			eps = append(eps, Endpoint{Resource: r.DisplayName, Name: u.Name, Scheme: scheme, Port: port})
		}
	}
	slices.SortFunc(eps, func(a, b Endpoint) int { return a.Port - b.Port })
	return eps, nil
}

// decode reads the describe output; empty output is no resources.
func decode(out []byte) (describe, error) {
	var d describe
	if len(bytes.TrimSpace(out)) == 0 {
		return d, nil
	}
	i := bytes.IndexByte(out, '{')
	if i < 0 {
		return d, errors.New("discover: no JSON in aspire describe output")
	}
	err := json.NewDecoder(bytes.NewReader(out[i:])).Decode(&d)
	return d, err
}

// local is the scheme and port of a web URL on this machine; nothing else of
// the URL is kept.
func local(raw string) (scheme string, port int, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", 0, false
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
	default:
		return "", 0, false
	}
	port, err = strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	return u.Scheme, port, true
}
