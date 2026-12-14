package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"aspirewg/internal/wgconf"
)

func TestExposeAnnouncesTheResourcesAndAgainWhenAStateChanges(t *testing.T) {
	describe := func(state string) step {
		return step{out: `{"resources":[{"displayName":"web","resourceType":"Executable","state":"Running","urls":[{"url":"http://localhost:43121/?t=SECRET"},{"url":"http://localhost:43122"}]},` +
			`{"displayName":"job","resourceType":"Executable","state":"` + state + `"}]}`}
	}
	e := exposeEnv(t, 3, describe("Running"), describe("Finished"))
	e.fwd.failed = map[int]error{43122: fmt.Errorf("address in use")}
	var got [][]wgconf.Resource
	e.env.AnnouncePorts = func(_ context.Context, _, _ string, _ []int, r []wgconf.Resource) error {
		got = append(got, slices.Clone(r))
		return nil
	}
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	// Running, then Finished, then nothing on shutdown; the third poll repeats nothing.
	if len(got) != 3 || got[0][1].State != "Running" || got[1][1].State != "Finished" || got[2] != nil {
		t.Fatalf("announced %+v", got)
	}
	web := got[0][0]
	if web.Name != "web" || web.Type != "Executable" || !slices.Equal(web.Endpoints, []wgconf.Endpoint{{Port: 43121, Scheme: "http"}}) {
		t.Errorf("a port that is not forwarded must not be described: %+v", web)
	}
}

func connectOutput(t *testing.T, body string) string {
	t.Helper()
	c := connectEnv(t, oneMapping)
	c.answer = func(w http.ResponseWriter) { fmt.Fprint(w, body) }
	stopAfter(&c.env, 2, nil)
	if err := Run(context.Background(), c.env, []string{"connect"}); err != nil {
		t.Fatal(err)
	}
	return c.out.String()
}

func TestConnectShowsResourcesWithClickableLinks(t *testing.T) {
	out := connectOutput(t, `{"session_seconds":60,"mappings":[`+
		`{"server":"dev","address":"10.88.0.3","port":80},{"server":"dev","address":"10.88.0.3","port":81},{"server":"dev","address":"10.88.0.3","port":82}],`+
		`"resources":[{"server":"dev","address":"10.88.0.3","name":"frontend","type":"Executable","state":"Running","endpoints":[{"port":80,"scheme":"http"}]},`+
		`{"server":"dev","address":"10.88.0.3","name":"secure","type":"Project","state":"Running","endpoints":[{"port":81,"scheme":"https"}]},`+
		`{"server":"dev","address":"10.88.0.3","name":"job\u001b[2J","type":"Executable","state":"Finished"}]}`)
	for _, want := range []string{
		`NAME +TYPE +STATE +LINK`,
		`frontend +Executable +Running +http://127\.0\.0\.1:\d+ +-> +dev:80\n`,
		// The certificate is issued for localhost.
		`secure +Project +Running +https://localhost:\d+ +-> +dev:81\n`,
		`job\[2J +Executable +Finished +-\n`,
		// A shared port that no resource describes is still shown.
		`http://127\.0\.0\.1:\d+ +-> +dev:82\n`,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("printed an escape character:\n%q", out)
	}
	if strings.Count(out, "dev:80\n") != 1 {
		t.Errorf("a described port is listed twice:\n%s", out)
	}
}

func TestConnectLinksAreClickableWithoutResources(t *testing.T) {
	out := connectOutput(t, `{"session_seconds":60,"mappings":[{"server":"dev","address":"10.88.0.3","port":80}]}`)
	if !regexp.MustCompile(`http://127\.0\.0\.1:\d+ +-> +dev:80\n`).MatchString(out) {
		t.Errorf("output:\n%s", out)
	}
}

func TestExposeSaysToUpdateARelayThatDoesNotUnderstandTheAnnouncement(t *testing.T) {
	e := exposeEnv(t, 1, step{out: describeJSON("s", 43121)})
	withAnnouncer(&e.env, map[int]error{0: errors.New("relay refused the port list (400): malformed request")})
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.out.String(), "update aspire-wg on the relay") {
		t.Errorf("output:\n%s", e.out)
	}
}
