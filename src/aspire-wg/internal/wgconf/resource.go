package wgconf

import "unicode"

// Resource is what consumers are told about one resource of a shared AppHost.
// It is for display only: access follows the announced ports, never this.
type Resource struct {
	Name      string     `json:"name"`
	Type      string     `json:"type,omitempty"`
	State     string     `json:"state,omitempty"`
	Endpoints []Endpoint `json:"endpoints,omitempty"`
}

// Endpoint is one web endpoint of a resource.
type Endpoint struct {
	Port   int    `json:"port"`
	Scheme string `json:"scheme"` // "http" or "https"
}

// Limits on what is told about one server.
const (
	MaxResources = 128
	MaxEndpoints = 256 // of all resources together
	maxText      = 64
)

// CleanText makes a string from elsewhere safe to print: no control
// characters, which a terminal would obey, and no longer than maxText.
func CleanText(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if unicode.IsPrint(r) && len(out) < maxText {
			out = append(out, r)
		}
	}
	return string(out)
}

// ValidResources reports whether r is within the limits and safe to print.
func ValidResources(r []Resource) bool {
	if len(r) > MaxResources {
		return false
	}
	endpoints := 0
	for _, res := range r {
		if res.Name == "" || res.Name != CleanText(res.Name) || res.Type != CleanText(res.Type) || res.State != CleanText(res.State) {
			return false
		}
		for _, e := range res.Endpoints {
			if e.Port < 1 || e.Port > 65535 || (e.Scheme != "http" && e.Scheme != "https") {
				return false
			}
		}
		endpoints += len(res.Endpoints)
	}
	return endpoints <= MaxEndpoints
}
