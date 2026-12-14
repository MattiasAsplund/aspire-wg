package cli

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func joinLink(api, code string) string {
	return "aspire-wg://join?relay-api=" + url.QueryEscape(api) + "#" + code
}

func TestOpenJoinsAfterThePersonAgrees(t *testing.T) {
	f := newFakeRelayAPI(t)
	env, _, out := relayEnv(t)
	env.In = strings.NewReader("y\n\n")
	if err := runCLI(env, "open", joinLink(f.url, "THE-CODE")); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 2 || f.calls[0] != `POST /v1/join {"code":"THE-CODE"}` || !strings.Contains(f.calls[1], `"role":"consumer"`) {
		t.Fatalf("calls: %q", f.calls)
	}
	asked, signIn := strings.Index(out(), f.url), strings.Index(out(), "sign in with FolkID")
	if asked < 0 || signIn < asked {
		t.Errorf("the relay API is not named before the sign-in:\n%s", out())
	}
	if !exists(env.path("wg0.conf")) {
		t.Error("no configuration written")
	}
}

func TestOpenDoesNothingUnlessThePersonAgrees(t *testing.T) {
	for _, answer := range []string{"", "\n", "n\n", "no\n", "yes please\n", "maybe\n"} {
		f := newFakeRelayAPI(t)
		env, _, out := relayEnv(t)
		env.In = strings.NewReader(answer)
		if err := runCLI(env, "open", joinLink(f.url, "THE-CODE")); err == nil {
			t.Errorf("answer %q: joined", answer)
		}
		if len(f.calls) != 0 || f.signIns != 0 || exists(env.path("private.key")) {
			t.Errorf("answer %q: calls %q, %d sign-ins", answer, f.calls, f.signIns)
		}
		if !strings.Contains(out(), f.url) {
			t.Errorf("answer %q: the relay API was not named:\n%s", answer, out())
		}
	}
	// Nobody to ask at all.
	f := newFakeRelayAPI(t)
	env, _, _ := relayEnv(t)
	if err := runCLI(env, "open", joinLink(f.url, "THE-CODE")); err == nil || f.signIns != 0 {
		t.Errorf("joined without asking: %v", err)
	}
}

func TestOpenRefusesWhatIsNotAJoinLink(t *testing.T) {
	f := newFakeRelayAPI(t)
	api := url.QueryEscape(f.url)
	good := joinLink(f.url, "THE-CODE")
	for name, args := range map[string][]string{
		"no link":            {},
		"two arguments":      {good, "--name=x"},
		"a flag":             {"--relay-api=" + f.url},
		"another scheme":     {"https://join?relay-api=" + api + "#THE-CODE"},
		"another action":     {"aspire-wg://expose?relay-api=" + api + "#THE-CODE"},
		"a path":             {"aspire-wg://join/more?relay-api=" + api + "#THE-CODE"},
		"a user":             {"aspire-wg://u@join?relay-api=" + api + "#THE-CODE"},
		"a port":             {"aspire-wg://join:1?relay-api=" + api + "#THE-CODE"},
		"no relay API":       {"aspire-wg://join#THE-CODE"},
		"two relay APIs":     {"aspire-wg://join?relay-api=" + api + "&relay-api=" + api + "#THE-CODE"},
		"another parameter":  {"aspire-wg://join?relay-api=" + api + "&name=x#THE-CODE"},
		"no code":            {"aspire-wg://join?relay-api=" + api},
		"a code with a flag": {"aspire-wg://join?relay-api=" + api + "#--relay=r1"},
		"a code with spaces": {"aspire-wg://join?relay-api=" + api + "#a%20b"},
		"a long code":        {joinLink(f.url, strings.Repeat("a", 257))},
		"plain HTTP abroad":  {joinLink("http://relay.example", "THE-CODE")},
		"no address":         {joinLink("relay.example", "THE-CODE")},
		"an escape sequence": {joinLink(f.url+"/\x1b[2J", "THE-CODE")},
		"a lookalike name":   {joinLink("https://rеlay.example", "THE-CODE")}, // Cyrillic е
		"an API with a user": {joinLink("https://relay.example@evil.example", "THE-CODE")},
	} {
		env, _, out := relayEnv(t)
		env.In = strings.NewReader("y\ny\ny\n")
		if err := runCLI(env, append([]string{"open"}, args...)...); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if strings.Contains(out(), "Join?") || strings.Contains(out(), "\x1b") || len(f.calls) != 0 || f.signIns != 0 {
			t.Errorf("%s: asked or called: %q\n%q", name, f.calls, out())
		}
	}
}

// The window a link opens closes when the command ends, so it says how it
// went and waits to be dismissed.
func TestOpenWaitsToBeDismissedAndSaysWhatWentWrong(t *testing.T) {
	f := newFakeRelayAPI(t)
	for _, c := range []struct{ link, answer, want string }{
		{joinLink(f.url, "THE-CODE"), "y\n", "aspire-wg connect"},
		{joinLink(f.url, "THE-CODE"), "n\n", "not joined"},
		{"aspire-wg://nothing", "", "not a join link"},
	} {
		env, _, out := relayEnv(t)
		in, answers := io.Pipe()
		env.In = in
		done := make(chan error, 1)
		go func() {
			done <- runCLI(env, "open", c.link)
			in.Close()
		}()
		if c.answer != "" {
			if _, err := answers.Write([]byte(c.answer)); err != nil {
				t.Fatalf("%s: was not asked: %v", c.link, err)
			}
		}
		if _, err := answers.Write([]byte("\n")); err != nil {
			t.Errorf("%s: ended without waiting: %v", c.link, err)
		}
		err := <-done
		if failed := c.want != "aspire-wg connect"; failed != errors.Is(err, ErrReported) {
			t.Errorf("%s: %v", c.link, err)
		}
		said, wait := strings.Index(out(), c.want), strings.Index(out(), "Press Enter")
		if said < 0 || wait < said {
			t.Errorf("%s: no %q before the wait in:\n%s", c.link, c.want, out())
		}
	}
}

// The join page of the relay service makes this link (asplund-software,
// relay/web/src/pages/Join.tsx, which has the same example in its tests).
func TestParseJoinLinkReadsWhatTheJoinPageMakes(t *testing.T) {
	api, code, err := parseJoinLink("aspire-wg://join?relay-api=https%3A%2F%2Frelay.example#Ab-9_x")
	if err != nil || api != "https://relay.example" || code != "Ab-9_x" {
		t.Errorf("%q %q %v", api, code, err)
	}
	// Some systems hand the link over with a slash after the host.
	if _, _, err := parseJoinLink("aspire-wg://join/?relay-api=https%3A%2F%2Frelay.example%3A8443#Ab-9_x"); err != nil {
		t.Error(err)
	}
}

// browserRunner is the system's way of opening a page; its "browser" follows it.
type browserRunner struct {
	mu    sync.Mutex
	calls [][]string
}

func (b *browserRunner) Run(_, name string, args ...string) (string, error) {
	b.mu.Lock()
	b.calls = append(b.calls, append([]string{name}, args...))
	b.mu.Unlock()
	res, err := http.Get(args[len(args)-1])
	if err != nil {
		return "", err
	}
	return "", res.Body.Close()
}

func TestOpenLaunchesTheBrowserForTheSignIn(t *testing.T) {
	for goos, launcher := range map[string][]string{
		"linux":   {"xdg-open"},
		"darwin":  {"open"},
		"windows": {"rundll32", "url.dll,FileProtocolHandler"},
	} {
		f := newFakeRelayAPI(t)
		env, _, out := newEnv(t)
		b := &browserRunner{}
		env.Runner, env.GOOS, env.In = b, goos, strings.NewReader("y\n\n")
		// Without a browser nobody signs in, and this would wait out the context.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := Run(ctx, env, []string{"open", joinLink(f.url, "THE-CODE")})
		cancel()
		if err != nil {
			t.Fatalf("%s: %v\n%s", goos, err, out)
		}
		b.mu.Lock()
		if len(b.calls) != 1 || !slices.Equal(b.calls[0][:len(launcher)], launcher) || len(b.calls[0]) != len(launcher)+1 ||
			!strings.HasPrefix(b.calls[0][len(launcher)], f.url+"/auth?") {
			t.Errorf("%s: ran %q", goos, b.calls)
		}
		b.mu.Unlock()
		if !strings.Contains(out.String(), f.url+"/auth?") {
			t.Errorf("%s: the page is not printed as well", goos)
		}
	}
}

// Other commands only print the page, as before.
func TestJoinDoesNotLaunchABrowser(t *testing.T) {
	f := newFakeRelayAPI(t)
	env, r, _ := newEnv(t)
	env.GOOS = "linux"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, env, []string{"join", "THE-CODE", "--relay-api", f.url, "--name", "laptop"}); err == nil || len(r.calls) != 0 {
		t.Errorf("%v; ran %v", err, r.calls)
	}
}

func TestBrowserCommandOpensOnlyWebPages(t *testing.T) {
	for _, page := range []string{"file:///etc/passwd", "aspire-wg://join", "--help", "javascript:alert(1)", ""} {
		if c := browserCommand("linux", page); c != nil {
			t.Errorf("%q: would run %q", page, c)
		}
	}
	if c := browserCommand("plan9", "https://relay.example/auth"); c != nil {
		t.Errorf("would run %q on a system without a known launcher", c)
	}
}
