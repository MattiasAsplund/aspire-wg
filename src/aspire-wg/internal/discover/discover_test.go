package discover

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/describe.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseKeepsRunningLoopbackHTTPEndpoints(t *testing.T) {
	got, err := Parse(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	var ports []int
	for _, e := range got {
		ports = append(ports, e.Port)
	}
	// 12172 (dashboard) is included here: hiding it is aspire's job (describe omits hidden
	// resources unless asked); this package only filters on scheme, host, state.
	want := []int{12172, 12175, 12176, 12180, 12181}
	if !reflect.DeepEqual(ports, want) {
		t.Fatalf("ports %v, want %v\n%+v", ports, want, got)
	}
}

func TestParseFieldsAndDedupe(t *testing.T) {
	got, _ := Parse(fixture(t))
	var web Endpoint
	n := 0
	for _, e := range got {
		if e.Port == 12175 {
			web, n = e, n+1
		}
	}
	if n != 1 {
		t.Fatalf("port 12175 appears %d times", n)
	}
	if web.Resource != "web" || web.Name != "http" || web.Scheme != "http" {
		t.Fatalf("%+v", web)
	}
}

func TestParseNeverLeaksSecrets(t *testing.T) {
	got, _ := Parse(fixture(t))
	dump := fmt.Sprintf("%+v %#v", got, got)
	for _, secret := range []string{"SECRETTOKEN", "SECRETQUERY", "SECRETENV"} {
		if strings.Contains(dump, secret) {
			t.Errorf("%s leaked: %s", secret, dump)
		}
	}
}

func TestParseRejectsNonHTTPStoppedExternalAndInvalid(t *testing.T) {
	got, _ := Parse(fixture(t))
	for _, e := range got {
		switch e.Port {
		case 5432, 12190, 443, 0, 70000:
			t.Errorf("must not be exposed: %+v", e)
		}
	}
}

func TestParseToleratesLeadingBanner(t *testing.T) {
	in := append([]byte("Scanning for running AppHosts...\n"), fixture(t)...)
	got, err := Parse(in)
	if err != nil || len(got) == 0 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestParseEmptyOutputMeansNoAppHost(t *testing.T) {
	for _, in := range []string{"", "  \n"} {
		got, err := Parse([]byte(in))
		if err != nil || len(got) != 0 {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
}

func TestParseGarbageIsAnError(t *testing.T) {
	for _, in := range []string{"{", "not json", `{"resources": 5}`} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%q: expected error", in)
		}
	}
}
