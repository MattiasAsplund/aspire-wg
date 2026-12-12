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

// twoRelays is a developer's machine serving relays a and b, each with its own
// consumer, plus a server in a that announced nothing.
func twoRelays() []Member {
	m := func(relay, name string, role Role, key string, n int, ports ...int) Member {
		return Member{RelayID: relay, Peer: Peer{Name: name, Role: role, PublicKey: key, Address: addr(n), Ports: ports}}
	}
	return []Member{
		m("a", "laptop", RoleServer, "LAPTOP=", 2, 5000),
		m("b", "laptop", RoleServer, "LAPTOP=", 2, 6000),
		m("a", "anna", RoleConsumer, "ANNA=", 3),
		m("b", "bo", RoleConsumer, "BO=", 4),
		m("a", "quiet", RoleServer, "QUIET=", 5),
	}
}

func TestRenderRelayHasEachDeviceOnceAsASingleHost(t *testing.T) {
	out := RenderRelay("RELAYPRIV=", testNet, twoRelays())
	for _, want := range []string{
		"PrivateKey = RELAYPRIV=", "Address = 10.88.0.1/24", "ListenPort = 51820",
		"PublicKey = LAPTOP=\nAllowedIPs = 10.88.0.2/32",
		"PublicKey = ANNA=\nAllowedIPs = 10.88.0.3/32",
		"PublicKey = BO=\nAllowedIPs = 10.88.0.4/32",
		"PublicKey = QUIET=\nAllowedIPs = 10.88.0.5/32",
		"net.ipv4.ip_forward=1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "[Peer]") != 4 {
		t.Errorf("want 4 peers, one per device:\n%s", out)
	}
}

// The firewall must be in place before wg0 exists.
func TestRenderRelayLoadsTheFirewallBeforeTheInterface(t *testing.T) {
	out := RenderRelay("K=", testNet, twoRelays())
	var preUp []string
	for _, line := range strings.Split(out, "\n") {
		if cmd, ok := strings.CutPrefix(line, "PreUp = nft '"); ok {
			preUp = append(preUp, strings.TrimSuffix(cmd, "'"))
		}
	}
	if got, want := strings.Join(preUp, "\n")+"\n", FirewallScript(testNet, twoRelays()); got != want {
		t.Errorf("PreUp commands:\n%s\nwant the reload script:\n%s", got, want)
	}
	if strings.Contains(out, "PostUp = nft") {
		t.Errorf("firewall rules must not wait for PostUp:\n%s", out)
	}
	if !strings.Contains(out, "PostDown = nft delete table inet aspire_wg") {
		t.Errorf("missing PostDown:\n%s", out)
	}
	// wg-quick drops everything after a '#'.
	for _, line := range preUp {
		if strings.ContainsAny(line, "#'") {
			t.Errorf("command would be cut short: %s", line)
		}
	}
}

func TestFirewallScript(t *testing.T) {
	want := `table inet aspire_wg { set access { type ipv4_addr . ipv4_addr . inet_service; }; set session { type ipv4_addr; flags dynamic, timeout; timeout 1h; }; chain forward { type filter hook forward priority 0; policy accept; }; chain peers { }; chain input { type filter hook input priority 0; policy accept; }; }
flush chain inet aspire_wg forward
flush chain inet aspire_wg peers
flush chain inet aspire_wg input
flush set inet aspire_wg access
add rule inet aspire_wg forward iifname "wg0" oifname "wg0" jump peers
add rule inet aspire_wg forward iifname "wg0" drop
add rule inet aspire_wg forward oifname "wg0" drop
add rule inet aspire_wg peers ip saddr . ip daddr . tcp dport @access ip saddr @session update @session { ip saddr timeout 1h } accept
add rule inet aspire_wg peers ip daddr . ip saddr . tcp sport @access ip daddr @session ct state established accept
add rule inet aspire_wg peers drop
add rule inet aspire_wg input iifname "wg0" ct state established,related accept
add rule inet aspire_wg input iifname "wg0" tcp dport 51821 accept
add rule inet aspire_wg input iifname "wg0" icmp type echo-request accept
add rule inet aspire_wg input iifname "wg0" drop
add element inet aspire_wg access { 10.88.0.3 . 10.88.0.2 . 5000, 10.88.0.4 . 10.88.0.2 . 6000 }
`
	if got := FirewallScript(testNet, twoRelays()); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestFirewallScriptWithoutGrantsAddsNoElements(t *testing.T) {
	s := FirewallScript(testNet, nil)
	if strings.Contains(s, "add element") || !strings.Contains(s, "flush set inet aspire_wg access") || !strings.Contains(s, "peers drop") {
		t.Errorf("want everything closed:\n%s", s)
	}
}

func TestFirewallScriptOpensTheEnrolmentPortTheRelayUses(t *testing.T) {
	n := testNet
	n.EnrolPort = 8443
	s := FirewallScript(n, nil)
	if !strings.Contains(s, "tcp dport 8443 accept") || strings.Contains(s, "51821") {
		t.Errorf("got:\n%s", s)
	}
}

// One command-line argument is limited in size, so elements are added in batches.
func TestFirewallScriptSplitsManyGrants(t *testing.T) {
	members := []Member{member("a", RoleConsumer, 3)}
	var ports []int
	for p := range 1201 {
		ports = append(ports, 1000+p)
	}
	s := FirewallScript(testNet, append(members, member("a", RoleServer, 2, ports...)))
	if n := strings.Count(s, "add element"); n != 3 {
		t.Errorf("%d add element commands, want 3", n)
	}
	if n := strings.Count(s, " . 10.88.0.2 . "); n != 1201 {
		t.Errorf("%d elements, want 1201", n)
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

func TestParseRelayKeyReadsThePeersKeyFromAClientConfig(t *testing.T) {
	conf := RenderClient("PRIV=", netip.MustParseAddr("10.88.0.2"), testNet)
	if got, err := ParseRelayKey(conf); err != nil || got != "RELAYPUB=" {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"", "keep", "[Interface]\nPublicKey = x\n", "[Peer]\nPublicKey =\n"} {
		if _, err := ParseRelayKey(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

// Sessions exist only in the kernel, and the relay reloads every 30 seconds:
// a reload that emptied or re-added them would end or renew everyone's.
func TestFirewallScriptLeavesSessionsAlone(t *testing.T) {
	for _, line := range strings.Split(FirewallScript(testNet, twoRelays()), "\n") {
		for _, bad := range []string{"flush set inet aspire_wg session", "add element inet aspire_wg session", "delete table", "flush table", "flush ruleset"} {
			if strings.Contains(line, bad) {
				t.Errorf("a reload must not touch sessions: %s", line)
			}
		}
	}
}

// Adding first makes the delete safe when there is no session yet; deleting
// and adding restarts the hour when there is one.
func TestSessionScriptRestartsTheSession(t *testing.T) {
	want := `add element inet aspire_wg session { 10.88.0.3 }
delete element inet aspire_wg session { 10.88.0.3 }
add element inet aspire_wg session { 10.88.0.3 }
`
	if got := SessionScript(netip.MustParseAddr("10.88.0.3")); got != want {
		t.Errorf("got:\n%s", got)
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
