package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"

	"aspirewg/internal/relayapi"
)

// LinkScheme is the scheme of the links register-links has this program open.
const LinkScheme = "aspire-wg"

// linkCode is what a join code is made of; it cannot be taken for a flag.
var linkCode = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,255}$`)

// parseJoinLink takes aspire-wg://join?relay-api=ADDRESS#CODE apart. A link
// comes from any web page, so nothing but exactly that is accepted, and the
// address is fit to print.
func parseJoinLink(link string) (api, code string, err error) {
	refuse := func(why string) (string, string, error) {
		return "", "", fmt.Errorf("open: not a join link (%s)", why)
	}
	u, err := url.Parse(link)
	if err != nil {
		return refuse("malformed")
	}
	if u.Scheme != LinkScheme || u.Host != "join" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") {
		return refuse("only " + LinkScheme + "://join is known")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) != 1 || len(q["relay-api"]) != 1 {
		return refuse("it must name one relay API and nothing else")
	}
	api = q.Get("relay-api")
	for _, r := range api {
		if r <= ' ' || r > '~' {
			return refuse("the relay API's address has unusual characters")
		}
	}
	if a, err := url.Parse(api); err != nil || a.User != nil {
		return refuse("the relay API's address is malformed")
	}
	if _, err := relayapi.New(api, nil); err != nil {
		return refuse(err.Error())
	}
	if !linkCode.MatchString(u.Fragment) || u.EscapedFragment() != u.Fragment {
		return refuse("no join code")
	}
	return api, u.Fragment, nil
}

// cmdOpen handles a deep link (see register-links). It only ever joins, and
// only after the person at the machine has agreed to the relay API named.
//
// The window the link opened closes when this ends, so it says how it went
// and waits to be dismissed.
func cmdOpen(ctx context.Context, env Env, args []string) error {
	in := bufio.NewReader(orEmpty(env.In))
	err := openLink(ctx, env, in, args)
	if err != nil {
		fmt.Fprintf(env.Out, "\naspire-wg: %v\n", err)
		err = fmt.Errorf("%w: %w", ErrReported, err)
	}
	fmt.Fprint(env.Out, "\nPress Enter to close. ")
	in.ReadString('\n')
	return err
}

func openLink(ctx context.Context, env Env, in *bufio.Reader, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: open " + LinkScheme + "://join?relay-api=URL#CODE")
	}
	api, code, err := parseJoinLink(args[0])
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Out, "This link asks to join this machine to a FolkID Relay through\n\n  %s\n\n"+
		"Any web page can make such a link. Continue only if you asked for it.\nJoin? [y/N] ", api)
	answer, _ := in.ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		return errors.New("open: not joined")
	}
	// A link is opened from a browser, so the sign-in goes back to one.
	if env.OpenBrowser == nil {
		env.OpenBrowser = env.launchBrowser
	}
	return joinAPI(ctx, env, []string{code, "--relay-api", api})
}

// launchBrowser has the system open a web page, if it knows how. The page is
// printed too, so a failure here costs nothing; it does not wait, as some
// launchers end only when the browser does.
func (e Env) launchBrowser(page string) {
	if c := browserCommand(e.GOOS, page); c != nil {
		go e.Runner.Run("", c[0], c[1:]...)
	}
}

// browserCommand is what opens page on a system, or nil. It is only ever a
// web page, never a file or another program's link.
func browserCommand(goos, page string) []string {
	if !strings.HasPrefix(page, "https://") && !strings.HasPrefix(page, "http://") {
		return nil
	}
	switch goos {
	case "linux":
		return []string{"xdg-open", page}
	case "darwin":
		return []string{"open", page}
	case "windows":
		return []string{"rundll32", "url.dll,FileProtocolHandler", page}
	}
	return nil
}

// ErrReported is an error that has been shown to the person already.
var ErrReported = errors.New("reported")

func orEmpty(r io.Reader) io.Reader {
	if r == nil {
		return strings.NewReader("")
	}
	return r
}
