package wgkey

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func b64(t *testing.T, h string) string {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// RFC 7748 section 6.1.
func TestPublicMatchesRFC7748(t *testing.T) {
	got, err := Public(b64(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
	if err != nil {
		t.Fatal(err)
	}
	if want := b64(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestGenerateMakesAClampedKeyFromTheSource(t *testing.T) {
	priv, pub, err := Generate(bytes.NewReader(bytes.Repeat([]byte{0xff}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := base64.StdEncoding.DecodeString(priv)
	if len(b) != 32 || b[0] != 0xf8 || b[31] != 0x7f {
		t.Fatalf("not clamped like `wg genkey`: %x", b)
	}
	if want, _ := Public(priv); pub != want || pub == "" {
		t.Fatalf("public key %q, want %q", pub, want)
	}
}

func TestBadInputIsRefused(t *testing.T) {
	if _, _, err := Generate(bytes.NewReader(make([]byte, 31))); err == nil {
		t.Error("made a key from too little randomness")
	}
	for _, k := range []string{"", "nonsense!", base64.StdEncoding.EncodeToString(make([]byte, 31))} {
		if _, err := Public(k); err == nil {
			t.Errorf("accepted %q", k)
		}
		if _, err := Hex(k); err == nil {
			t.Errorf("Hex accepted %q", k)
		}
	}
}

func TestHexIsTheUAPIForm(t *testing.T) {
	got, err := Hex(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 32)))
	if err != nil || got != hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32)) {
		t.Fatalf("%q %v", got, err)
	}
}
