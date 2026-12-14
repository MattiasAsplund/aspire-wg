package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	registerUsage = "usage: register-links [--remove]"
	linkMime      = "x-scheme-handler/" + LinkScheme
	desktopEntry  = "aspire-wg.desktop"
)

// cmdRegisterLinks has this user's desktop give aspire-wg:// links to
// `aspire-wg open`, in a terminal window. It is a registration of the user's
// own: nothing here needs privileges.
func cmdRegisterLinks(env Env, args []string) error {
	fs := newFlags("register-links")
	remove := fs.Bool("remove", false, "remove the registration")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errors.New(registerUsage)
	}
	if !filepath.IsAbs(env.Home) {
		return errors.New("register-links: no home directory")
	}
	if !*remove && env.Exe == "" {
		return errors.New("register-links: cannot tell where this program is")
	}
	var err error
	switch env.GOOS {
	case "linux":
		err = env.registerLinux(*remove)
	case "darwin":
		err = env.registerMacOS(*remove)
	case "windows":
		err = env.registerWindows(*remove)
	default:
		return fmt.Errorf("register-links: not supported on %s; use the command the join page shows", env.GOOS)
	}
	if err != nil {
		return fmt.Errorf("register-links: %w", err)
	}
	if *remove {
		fmt.Fprintf(env.Out, "%s:// links are no longer opened by aspire-wg\n", LinkScheme)
		return nil
	}
	fmt.Fprintf(env.Out, "%s:// links now open %s\nrun this again if the program is moved\n", LinkScheme, env.Exe)
	if env.GOOS == "darwin" {
		fmt.Fprintln(env.Out, "the first link makes macOS ask whether \"aspire-wg links\" may control Terminal: allow it")
	}
	return nil
}

// desktopQuote quotes an argument of an Exec line (Desktop Entry
// Specification: quoting, then the escaping of a string value, then %).
func desktopQuote(arg string) string {
	arg = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", `$`, `\$`).Replace(arg)
	arg = strings.ReplaceAll(arg, `\`, `\\`)
	return `"` + strings.ReplaceAll(arg, "%", "%%") + `"`
}

func (e Env) registerLinux(remove bool) error {
	data := e.DataHome
	if !filepath.IsAbs(data) { // the specification ignores a relative one
		data = filepath.Join(e.Home, ".local", "share")
	}
	entry := filepath.Join(data, "applications", desktopEntry)
	if remove {
		if err := os.Remove(entry); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		e.updateDesktopDatabase(filepath.Dir(entry))
		return nil
	}
	if strings.ContainsAny(e.Exe, "\r\n") {
		return errors.New("the program's path has a line break in it")
	}
	if err := os.MkdirAll(filepath.Dir(entry), 0o700); err != nil {
		return err
	}
	text := "[Desktop Entry]\nType=Application\nName=aspire-wg\nComment=Join a FolkID Relay from a link\n" +
		"Exec=" + desktopQuote(e.Exe) + " open %u\nTerminal=true\nNoDisplay=true\nMimeType=" + linkMime + ";\n"
	if err := os.WriteFile(entry, []byte(text), 0o644); err != nil {
		return err
	}
	if _, err := e.Runner.Run("", "xdg-mime", "default", desktopEntry, linkMime); err != nil {
		return err
	}
	e.updateDesktopDatabase(filepath.Dir(entry))
	return nil
}

// updateDesktopDatabase lists the entries of dir by what they open. A browser
// that opens links through the desktop portal (a snap, a Flatpak) is offered
// only applications found there: the default set with xdg-mime is not enough,
// and the portal says that no application can open the link.
func (e Env) updateDesktopDatabase(dir string) {
	if _, err := e.Runner.Run("", "update-desktop-database", dir); err != nil {
		fmt.Fprintf(e.Out, "warning: could not update the application database (%v).\n"+
			"Some browsers will find no application for the link: install desktop-file-utils and run this again.\n", err)
	}
}

const lsregister = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"

// windowsKey is the user's own part of the registry: no elevation.
const windowsKey = `HKCU\Software\Classes\` + LinkScheme

func (e Env) registerWindows(remove bool) error {
	reg := func(args ...string) error {
		_, err := e.Runner.Run("", "reg", args...)
		return err
	}
	if remove {
		if reg("query", windowsKey) != nil {
			return nil // not registered
		}
		return reg("delete", windowsKey, "/f")
	}
	// The path is put in a command line, where these cannot be quoted.
	if strings.ContainsAny(e.Exe, "\"%\r\n") {
		return errors.New("the program's path has a quote, a percent sign or a line break in it")
	}
	for _, args := range [][]string{
		{"add", windowsKey, "/ve", "/d", "URL:" + LinkScheme, "/f"},
		{"add", windowsKey, "/v", "URL Protocol", "/d", "", "/f"},
		{"add", windowsKey + `\shell\open\command`, "/ve", "/d", `"` + e.Exe + `" open "%1"`, "/f"},
	} {
		if err := reg(args...); err != nil {
			return err
		}
	}
	return nil
}

// registerMacOS makes a small application of the user's own. macOS gives a
// link to an application as an event, not as an argument, so a script takes
// it and runs this program in Terminal.
func (e Env) registerMacOS(remove bool) error {
	app := filepath.Join(e.Home, "Applications", "aspire-wg links.app")
	if remove {
		if !exists(app) {
			return nil
		}
		e.Runner.Run("", lsregister, "-u", app) // forgotten anyway once the application is gone
		return os.RemoveAll(app)
	}
	if strings.ContainsAny(e.Exe, "\r\n") {
		return errors.New("the program's path has a line break in it")
	}
	if err := os.MkdirAll(filepath.Dir(app), 0o755); err != nil {
		return err
	}
	exe := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(e.Exe)
	script := "on open location link\n" +
		"\ttell application \"Terminal\"\n" +
		"\t\tactivate\n" +
		"\t\tdo script (quoted form of \"" + exe + "\" & \" open \" & quoted form of link)\n" +
		"\tend tell\n" +
		"end open location\n"
	plist := filepath.Join(app, "Contents", "Info.plist")
	steps := [][]string{
		{"osacompile", "-o", app}, // reads the script from standard input
		{"plutil", "-replace", "CFBundleIdentifier", "-string", "aspire-wg.links", plist},
		{"plutil", "-replace", "CFBundleURLTypes", "-json", `[{"CFBundleURLName":"` + LinkScheme + `","CFBundleURLSchemes":["` + LinkScheme + `"]}]`, plist},
		{"plutil", "-replace", "LSUIElement", "-bool", "YES", plist}, // no Dock icon
		{"codesign", "--force", "--sign", "-", app},                  // the property list changed
		{lsregister, "-f", app},
	}
	for i, step := range steps {
		stdin := ""
		if i == 0 {
			stdin = script
		}
		if _, err := e.Runner.Run(stdin, step[0], step[1:]...); err != nil {
			return err
		}
	}
	return nil
}
