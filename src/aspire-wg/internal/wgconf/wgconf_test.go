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

func TestParseAddressRoundTripsWithRender(t *testing.T) {
	conf := RenderClient("PRIV=", netip.MustParseAddr("10.88.0.7"), testNet)
	got, err := ParseAddress(conf)
	if err != nil || got != netip.MustParseAddr("10.88.0.7") {
		t.Fatalf("%v %v", got, err)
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

func TestParseEndpointReadsThePeers(t *testing.T) {
	conf := RenderClient("priv", netip.MustParseAddr("10.88.0.2"), Network{Subnet: netip.MustParsePrefix("10.88.0.0/24"), Endpoint: "relay.example.com:51820", RelayKey: "K="})
	if got, err := ParseEndpoint(conf); err != nil || got != "relay.example.com:51820" {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"", "[Interface]\nEndpoint = a:1\n", "[Peer]\nEndpoint =\n"} {
		if got, err := ParseEndpoint(bad); err == nil {
			t.Errorf("%q: got %q", bad, got)
		}
	}
}
