// Package discover turns `aspire describe --format Json` output into the list
// of local HTTP endpoints that can be exposed over the VPN.
//
// Only the fields needed are decoded. The describe output also carries
// environment variables (API keys) and URLs with login tokens; none of that
// is kept: an Endpoint holds a resource name, scheme and port, never a URL.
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
		DisplayName string `json:"displayName"`
		State       string `json:"state"`
		URLs        []struct {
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
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, nil
	}
	i := bytes.IndexByte(out, '{')
	if i < 0 {
		return nil, errors.New("discover: no JSON in aspire describe output")
	}
	var d describe
	if err := json.NewDecoder(bytes.NewReader(out[i:])).Decode(&d); err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	var eps []Endpoint
	for _, r := range d.Resources {
		if r.State != "Running" {
			continue
		}
		for _, u := range r.URLs {
			pu, err := url.Parse(u.URL)
			if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") {
				continue
			}
			switch pu.Hostname() {
			case "localhost", "127.0.0.1", "::1":
			default:
				continue
			}
			port, err := strconv.Atoi(pu.Port())
			if err != nil || port < 1 || port > 65535 || seen[port] {
				continue
			}
			seen[port] = true
			eps = append(eps, Endpoint{Resource: r.DisplayName, Name: u.Name, Scheme: pu.Scheme, Port: port})
		}
	}
	slices.SortFunc(eps, func(a, b Endpoint) int { return a.Port - b.Port })
	return eps, nil
}
