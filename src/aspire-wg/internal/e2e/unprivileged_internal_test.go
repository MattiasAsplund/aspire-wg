package e2e

import "testing"

func TestCheckUnprivileged(t *testing.T) {
	const user = "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\n"
	clean := user + user + "links:\nlo\neth0@if12\neth1@if14\nrules:\n"
	if err := checkUnprivileged(clean); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"no process":        "links:\nlo\neth0@if12\nrules:\n",
		"root":              "Uid:\t0\t0\t0\t0\nCapEff:\t0000000000000000\nlinks:\nlo\nrules:\n",
		"effective root":    "Uid:\t1000\t0\t0\t0\nCapEff:\t0000000000000000\nlinks:\nlo\nrules:\n",
		"a capability":      "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000001000\nlinks:\nlo\nrules:\n",
		"one of two is not": user + "Uid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\nlinks:\nlo\nrules:\n",
		"an interface":      user + "links:\nlo\nwg0\nrules:\n",
		"a firewall rule":   user + "links:\nlo\nrules:\ntable inet aspire_wg {\n}\n",
		"cut short":         user,
	} {
		if checkUnprivileged(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
