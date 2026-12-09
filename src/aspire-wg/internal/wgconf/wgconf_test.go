package wgconf

import (
	"net/netip"
	"strings"
	"testing"
)

var testNet = Network{
	Subnet:     netip.MustParsePrefix("10.88.0.0/24"),
	Endpoint:   "relay.example.com:51820",
	ListenPort: 51820,
	RelayKey:   "RELAYPUB=",
}

func TestRelayAddrIsDotOne(t *testing.T) {
	if got := RelayAddr(testNet.Subnet); got != netip.MustParseAddr("10.88.0.1") {
		t.Fatalf("got %v", got)
	}
}

func TestAllocateSkipsRelayAndUsed(t *testing.T) {
	a, err := Allocate(testNet.Subnet, nil)
	if err != nil || a != netip.MustParseAddr("10.88.0.2") {
		t.Fatalf("first: %v %v", a, err)
	}
	a, err = Allocate(testNet.Subnet, []netip.Addr{netip.MustParseAddr("10.88.0.2"), netip.MustParseAddr("10.88.0.3")})
	if err != nil || a != netip.MustParseAddr("10.88.0.4") {
		t.Fatalf("third: %v %v", a, err)
	}
}

func TestAllocateExhausted(t *testing.T) {
	small := netip.MustParsePrefix("10.88.0.0/30") // .1 relay, .2 free, .3 broadcast
	used := []netip.Addr{netip.MustParseAddr("10.88.0.2")}
	if _, err := Allocate(small, used); err == nil {
		t.Fatal("expected exhaustion error")
	}
}

func TestRenderClient(t *testing.T) {
	out := RenderClient("PRIV=", netip.MustParseAddr("10.88.0.2"), testNet)
	for _, want := range []string{
		"[Interface]", "PrivateKey = PRIV=", "Address = 10.88.0.2/24",
		"[Peer]", "PublicKey = RELAYPUB=", "Endpoint = relay.example.com:51820",
		"AllowedIPs = 10.88.0.0/24", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ListenPort") {
		t.Error("client must not listen")
	}
}

func TestRenderRelayPeersAreSingleHost(t *testing.T) {
	peers := []Peer{
		{Name: "dev", Role: RoleServer, PublicKey: "DEVPUB=", Address: netip.MustParseAddr("10.88.0.2")},
		{Name: "biz", Role: RoleConsumer, PublicKey: "BIZPUB=", Address: netip.MustParseAddr("10.88.0.3")},
	}
	out := RenderRelay("RELAYPRIV=", testNet, peers)
	for _, want := range []string{
		"PrivateKey = RELAYPRIV=", "Address = 10.88.0.1/24", "ListenPort = 51820",
		"PublicKey = DEVPUB=", "AllowedIPs = 10.88.0.2/32",
		"PublicKey = BIZPUB=", "AllowedIPs = 10.88.0.3/32",
		"net.ipv4.ip_forward=1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "[Peer]") != 2 {
		t.Errorf("want 2 peers:\n%s", out)
	}
}

func TestRelayFirewallIsolatesConsumers(t *testing.T) {
	peers := []Peer{
		{Name: "dev", Role: RoleServer, PublicKey: "D=", Address: netip.MustParseAddr("10.88.0.2")},
		{Name: "dev2", Role: RoleServer, PublicKey: "D2=", Address: netip.MustParseAddr("10.88.0.4")},
		{Name: "biz", Role: RoleConsumer, PublicKey: "B=", Address: netip.MustParseAddr("10.88.0.3")},
	}
	n := testNet
	n.Ports = []int{5000, 17000}
	out := RenderRelay("K=", n, peers)
	for _, want := range []string{
		"policy drop",
		"ct state established,related accept",
		"ip saddr { 10.88.0.3 } ip daddr { 10.88.0.2, 10.88.0.4 } tcp dport { 5000, 17000 } accept",
		"PostDown = nft delete table inet aspire_wg",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRelayFirewallNoPortsMeansAllPorts(t *testing.T) {
	peers := []Peer{
		{Name: "dev", Role: RoleServer, PublicKey: "D=", Address: netip.MustParseAddr("10.88.0.2")},
		{Name: "biz", Role: RoleConsumer, PublicKey: "B=", Address: netip.MustParseAddr("10.88.0.3")},
	}
	out := RenderRelay("K=", testNet, peers)
	if strings.Contains(out, "dport") {
		t.Errorf("no ports configured, rule must not filter on dport:\n%s", out)
	}
	if !strings.Contains(out, "ip saddr { 10.88.0.3 } ip daddr { 10.88.0.2 } accept") {
		t.Errorf("missing consumer->server rule:\n%s", out)
	}
}

func TestRelayWithoutBothRolesHasNoAcceptRule(t *testing.T) {
	out := RenderRelay("K=", testNet, []Peer{{Name: "dev", Role: RoleServer, PublicKey: "D=", Address: netip.MustParseAddr("10.88.0.2")}})
	if strings.Contains(out, "ip saddr") {
		t.Errorf("no consumers: no forwarding rule expected:\n%s", out)
	}
}

func TestParseAddressRoundTripsWithRender(t *testing.T) {
	conf := RenderClient("PRIV=", netip.MustParseAddr("10.88.0.7"), testNet)
	got, err := ParseAddress(conf)
	if err != nil || got != netip.MustParseAddr("10.88.0.7") {
		t.Fatalf("%v %v", got, err)
	}
	relay := RenderRelay("K=", testNet, nil)
	if got, err := ParseAddress(relay); err != nil || got != netip.MustParseAddr("10.88.0.1") {
		t.Fatalf("relay: %v %v", got, err)
	}
}

func TestParseAddressErrors(t *testing.T) {
	for _, in := range []string{"", "[Interface]\nPrivateKey = x\n", "[Interface]\nAddress = nonsense\n", "[Interface]\nAddress = \n"} {
		if _, err := ParseAddress(in); err == nil {
			t.Errorf("%q: expected error", in)
		}
	}
}

func TestParseAddressIgnoresPeerSections(t *testing.T) {
	conf := "[Interface]\nPrivateKey = x\n\n[Peer]\nAddress = 10.9.9.9/24\n"
	if _, err := ParseAddress(conf); err == nil {
		t.Fatal("an Address outside [Interface] must not count")
	}
}

func TestFirewallScriptDefaultDropWithoutBothRoles(t *testing.T) {
	peers := []Peer{{Name: "c", Role: RoleConsumer, Address: netip.MustParseAddr("10.88.0.2")}}
	s := FirewallScript(testNet, peers)
	if !strings.Contains(s, "policy drop") || !strings.Contains(s, "established,related accept") {
		t.Fatalf("missing default drop / replies:\n%s", s)
	}
	if strings.Contains(s, "ip saddr") {
		t.Fatalf("no server enrolled, so no access rule expected:\n%s", s)
	}
}

func TestFirewallScriptRestrictsPorts(t *testing.T) {
	n := testNet
	n.Ports = []int{5000, 17000}
	peers := []Peer{
		{Name: "s", Role: RoleServer, Address: netip.MustParseAddr("10.88.0.2")},
		{Name: "c", Role: RoleConsumer, Address: netip.MustParseAddr("10.88.0.3")},
	}
	s := FirewallScript(n, peers)
	if !strings.Contains(s, "ip saddr { 10.88.0.3 } ip daddr { 10.88.0.2 } tcp dport { 5000, 17000 } accept") {
		t.Fatalf("rule missing:\n%s", s)
	}
}

func autoNet() Network {
	n := testNet
	n.AutoPorts = true
	return n
}

func TestAutoPortsOpensOnlyWhatEachServerAnnounced(t *testing.T) {
	peers := []Peer{
		{Name: "s1", Role: RoleServer, Address: netip.MustParseAddr("10.88.0.2"), Ports: []int{43121, 5000}},
		{Name: "s2", Role: RoleServer, Address: netip.MustParseAddr("10.88.0.3"), Ports: []int{6000}},
		{Name: "quiet", Role: RoleServer, Address: netip.MustParseAddr("10.88.0.4")},
		{Name: "c", Role: RoleConsumer, Address: netip.MustParseAddr("10.88.0.5")},
	}
	s := FirewallScript(autoNet(), peers)
	for _, want := range []string{
		"ip saddr { 10.88.0.5 } ip daddr 10.88.0.2 tcp dport { 5000, 43121 } accept",
		"ip saddr { 10.88.0.5 } ip daddr 10.88.0.3 tcp dport { 6000 } accept",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "10.88.0.4") {
		t.Errorf("a server that announced nothing must not be reachable:\n%s", s)
	}
}

func TestAutoPortsWithoutAnnouncementsOpensNothing(t *testing.T) {
	peers := []Peer{
		{Name: "s", Role: RoleServer, Address: netip.MustParseAddr("10.88.0.2")},
		{Name: "c", Role: RoleConsumer, Address: netip.MustParseAddr("10.88.0.3")},
	}
	if s := FirewallScript(autoNet(), peers); strings.Contains(s, "ip saddr") {
		t.Errorf("default-deny expected until a server announces ports:\n%s", s)
	}
	if out := RenderRelay("K=", autoNet(), peers); strings.Contains(out, "ip saddr") {
		t.Errorf("PostUp rules must be default-deny too:\n%s", out)
	}
}

func TestAnnouncedPortsAreIgnoredOutsideAutoMode(t *testing.T) {
	peers := []Peer{
		{Name: "s", Role: RoleServer, Address: netip.MustParseAddr("10.88.0.2"), Ports: []int{43121}},
		{Name: "c", Role: RoleConsumer, Address: netip.MustParseAddr("10.88.0.3")},
	}
	if s := FirewallScript(testNet, peers); strings.Contains(s, "43121") || strings.Contains(s, "dport") {
		t.Errorf("announced ports must not matter when the relay is not in auto mode:\n%s", s)
	}
}

func TestParsePrefixReadsInterfaceAddressWithMask(t *testing.T) {
	conf := RenderClient("K=", netip.MustParseAddr("10.88.0.2"), testNet)
	p, err := ParsePrefix(conf)
	if err != nil || p != netip.MustParsePrefix("10.88.0.2/24") {
		t.Fatalf("got %v, %v", p, err)
	}
	if _, err := ParsePrefix("[Interface]\nPrivateKey = x\n"); err == nil {
		t.Error("missing Address must fail")
	}
}
