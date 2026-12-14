package discover

import "aspirewg/internal/wgconf"

// Resources lists every resource with its type, state and, if it is running,
// its web endpoints: what consumers are shown.
func Resources(out []byte) ([]wgconf.Resource, error) {
	d, err := decode(out)
	if err != nil {
		return nil, err
	}
	var list []wgconf.Resource
	endpoints := 0
	for _, r := range d.Resources {
		res := wgconf.Resource{Name: wgconf.CleanText(r.DisplayName), Type: wgconf.CleanText(r.ResourceType), State: wgconf.CleanText(r.State)}
		if res.Name == "" || len(list) == wgconf.MaxResources {
			continue
		}
		seen := map[int]bool{}
		for _, u := range r.URLs {
			scheme, port, ok := local(u.URL)
			if ok && r.State == "Running" && !seen[port] && endpoints < wgconf.MaxEndpoints {
				seen[port] = true
				endpoints++
				res.Endpoints = append(res.Endpoints, wgconf.Endpoint{Port: port, Scheme: scheme})
			}
		}
		list = append(list, res)
	}
	return list, nil
}
