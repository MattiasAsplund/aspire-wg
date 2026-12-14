// What the LXC tests share. In every container aspire-wg runs as an ordinary
// user, user 1000, with no capabilities: /usr/local/bin/aspire-wg is a wrapper
// that drops root before it starts the program.
package e2e

import (
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/lxctest"
)

const (
	userHome = "/home/aw"
	userDir  = userHome + "/.config/aspire-wg" // where aspire-wg keeps its files
	program  = "/usr/local/libexec/aspire-wg"
	dropRoot = "setpriv --reuid=1000 --regid=1000 --clear-groups"
)

// wrapper starts aspire-wg as the user, whether root or the user calls it.
const wrapper = `#!/bin/sh
set -- env -u XDG_CONFIG_HOME -u ASPIRE_WG_DIR HOME=` + userHome + ` ` + program + ` "$@"
[ "$(id -u)" = 1000 ] && exec "$@"
exec ` + dropRoot + ` "$@"
`

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// asUser makes a shell script run as the user.
func asUser(script string) string {
	return dropRoot + " env HOME=" + userHome + " sh -ec " + quote(script)
}

type vpnLab struct {
	t        *testing.T
	lab      *lxctest.Lab
	relayKey string
	vpn      map[string]string // machine -> VPN address
}

func newVPNLab(t *testing.T, lab *lxctest.Lab) *vpnLab {
	return &vpnLab{t: t, lab: lab, vpn: map[string]string{}}
}

func (l *vpnLab) sh(name, script string) string {
	l.t.Helper()
	out, err := l.lab.Exec(name, "sh", "-ec", script)
	if err != nil {
		l.t.Fatalf("%s: %v", name, err)
	}
	return strings.TrimSpace(out)
}

func (l *vpnLab) put(name, path string, data []byte, mode int) {
	l.t.Helper()
	if err := l.lab.Put(name, path, data, fs.FileMode(mode)); err != nil {
		l.t.Fatal(err)
	}
}

// install adds the user and aspire-wg to a container.
func (l *vpnLab) install(name string, aspirewg []byte) {
	l.t.Helper()
	l.put(name, program, aspirewg, 0o755)
	l.put(name, "/usr/local/bin/aspire-wg", []byte(wrapper), 0o755)
	l.sh(name, "id -u aw >/dev/null 2>&1 || useradd -M -o -u 1000 aw; mkdir -p "+userHome+"; chown 1000:1000 "+userHome)
}

// background starts a long-running command, logging to /var/log/<tag>.log.
func (l *vpnLab) background(name, tag, cmd string) {
	l.t.Helper()
	l.sh(name, fmt.Sprintf("setsid sh -c %s >/var/log/%s.log 2>&1 </dev/null &", quote(cmd), tag))
}

// stop ends the machine's `aspire-wg <command>` and waits until it is gone.
func (l *vpnLab) stop(name, command string) {
	l.t.Helper()
	pattern := quote("^" + program + " " + command)
	l.sh(name, "pkill -f "+pattern+" || true")
	eventually(l.t, name+": "+command+" to stop", 15*time.Second, func() error {
		_, err := l.lab.Exec(name, "sh", "-c", "! pgrep -f "+pattern)
		return err
	})
}

// connect starts the consumer's side, logging to /var/log/connect.log.
func (l *vpnLab) connect(name string) {
	l.t.Helper()
	l.background(name, "connect", "exec aspire-wg connect --interval 1s")
}

// offered is what connect has open on the machine now.
func (l *vpnLab) offered(name string) map[string]string {
	l.t.Helper()
	return offered(l.sh(name, "cat /var/log/connect.log"))
}

// local waits until connect has opened the server's port and says where.
func (l *vpnLab) local(name, server string, port int) string {
	l.t.Helper()
	at := ""
	eventually(l.t, fmt.Sprintf("%s offering %s:%d", name, server, port), 40*time.Second, func() error {
		now := l.offered(name)
		if at = now[server+":"+strconv.Itoa(port)]; at == "" {
			return fmt.Errorf("offered: %v", now)
		}
		return nil
	})
	return at
}

// get asks for the health of whatever is at the address, from the machine.
func (l *vpnLab) get(name, address string) (string, error) {
	return l.lab.Exec(name, "curl", "-sS", "--max-time", "3", "http://"+address+"/healthz")
}

// reaches waits until the consumer gets an answer from the named service
// through what connect has open.
func (l *vpnLab) reaches(name, server string, port int, service string) {
	l.t.Helper()
	eventually(l.t, fmt.Sprintf("%s reaching %s:%d", name, server, port), 40*time.Second, func() error {
		at := l.offered(name)[server+":"+strconv.Itoa(port)]
		if at == "" {
			return fmt.Errorf("not offered: %v", l.offered(name))
		}
		out, err := l.get(name, at)
		if err == nil && !strings.Contains(out, `"service":"`+service+`"`) {
			err = fmt.Errorf("unexpected body %q", out)
		}
		return err
	})
}

// refused fails if the consumer gets an answer through anything connect has
// open for the server's port. It proves nothing before connect has heard from
// the relay, so it insists on that; what the relay itself would let through is
// hostile's to find out.
func (l *vpnLab) refused(name, server string, port int) {
	l.t.Helper()
	now := l.offered(name)
	if now == nil {
		l.t.Fatalf("%s: connect has listed nothing yet", name)
	}
	if at := now[server+":"+strconv.Itoa(port)]; at != "" {
		if out, err := l.get(name, at); err == nil {
			l.t.Errorf("%s reached %s:%d: %s", name, server, port, out)
		}
	}
}

// notOffered waits until connect no longer lists the server's port.
func (l *vpnLab) notOffered(name, server string, port int) {
	l.t.Helper()
	eventually(l.t, fmt.Sprintf("%s:%d to be withdrawn from %s", server, port, name), 30*time.Second, func() error {
		now := l.offered(name)
		if now == nil {
			return fmt.Errorf("nothing listed yet")
		}
		if at := now[server+":"+strconv.Itoa(port)]; at != "" {
			return fmt.Errorf("still open at %s", at)
		}
		return nil
	})
}

// hostile stops the machine's aspire-wg, uses its key to try the targets (see
// ./probe) and checks which were "open" or "refused", then starts it again
// with restart.
func (l *vpnLab) hostile(name, restart string, want map[string]string) {
	l.t.Helper()
	command := strings.Fields(restart)[0]
	l.stop(name, command)
	targets := slices.Sorted(maps.Keys(want))
	out := l.sh(name, asUser("probe "+userDir+" "+strings.Join(targets, " ")))
	for _, target := range targets {
		if !strings.Contains(out+"\n", target+" "+want[target]+"\n") {
			l.t.Errorf("%s, %s: want %s\n%s", name, target, want[target], out)
		}
	}
	l.background(name, command, "exec aspire-wg "+restart)
}

// stream follows the server's /stream through connect, into /var/log/ticks.log.
func (l *vpnLab) stream(name, server string, port int) {
	l.t.Helper()
	at := l.local(name, server, port)
	l.background(name, "ticks", "exec curl -sSN --max-time 120 http://"+at+"/stream")
	eventually(l.t, "the stream to flow", 15*time.Second, func() error {
		if n := l.ticks(name); n < 5 {
			return fmt.Errorf("%d lines", n)
		}
		return nil
	})
}

// ticks counts the lines the stream has delivered.
func (l *vpnLab) ticks(name string) int {
	l.t.Helper()
	n, err := strconv.Atoi(l.sh(name, "wc -l </var/log/ticks.log"))
	if err != nil {
		l.t.Fatal(err)
	}
	return n
}

// stalls waits for the stream to stop. Silence can only be observed over a
// window; a live stream sends about ten lines in this one.
func (l *vpnLab) stalls(name string) {
	l.t.Helper()
	eventually(l.t, "the open stream to stop", 15*time.Second, func() error {
		before := l.ticks(name)
		time.Sleep(2 * time.Second)
		if after := l.ticks(name); after != before {
			return fmt.Errorf("still flowing: %d -> %d", before, after)
		}
		return nil
	})
}

func (l *vpnLab) state() []byte {
	l.t.Helper()
	return []byte(l.sh("relay", "cat "+userDir+"/state.json"))
}

// session returns how long the address's session on the relay still has.
func (l *vpnLab) session(addr string) (time.Duration, bool) {
	l.t.Helper()
	expires, ok, err := sessionExpiry(l.state(), addr)
	if err != nil {
		l.t.Fatal(err)
	}
	left := time.Until(expires) // the containers share the host's clock
	return left, ok && left > 0
}

// setSession makes the address's session end after left, or now if left is
// zero, as time would. It holds the lock aspire-wg takes for its state.
func (l *vpnLab) setSession(addr string, left time.Duration) {
	l.t.Helper()
	l.background("relay", "hold", "exec flock "+userDir+"/state.json.lock sh -c \"touch /tmp/held; while [ -e /tmp/held ]; do sleep 0.1; done\"")
	eventually(l.t, "the state lock", 10*time.Second, func() error {
		_, err := l.lab.Exec("relay", "test", "-e", "/tmp/held")
		return err
	})
	var expires time.Time
	if left > 0 {
		expires = time.Now().Add(left).UTC()
	}
	changed, err := withSession(l.state(), addr, expires)
	if err != nil {
		l.t.Fatal(err)
	}
	// Writing over the file keeps its owner.
	l.put("relay", userDir+"/state.json", changed, 0o600)
	l.sh("relay", "rm /tmp/held")
}

// join joins the machine with an invite from the relay. A machine that is
// enrolled already joins through its tunnel, so whatever uses that must be
// stopped first. relayID may be empty while there is only one relay.
func (l *vpnLab) join(machine, relayID, role, name string) {
	l.t.Helper()
	which := ""
	if relayID != "" {
		which = " --relay-id " + relayID
	}
	inv := l.sh("relay", fmt.Sprintf("aspire-wg invite%s --role %s --url %s", which, role, enrolURL))
	tok := regexp.MustCompile(`join (\S+) --relay`).FindStringSubmatch(inv)
	if tok == nil {
		l.t.Fatalf("no token in %q", inv)
	}
	out := l.sh(machine, fmt.Sprintf("aspire-wg join %s --relay %s --relay-key %s --name %s --mode %s", tok[1], enrolURL, l.relayKey, name, role))
	if _, enrolled := l.vpn[machine]; enrolled {
		return
	}
	a := regexp.MustCompile(`with address (\S+)`).FindStringSubmatch(out)
	if a == nil {
		l.t.Fatalf("no address in %q", out)
	}
	l.vpn[machine] = a[1]
}

// startRelay makes the relay host and runs it.
func (l *vpnLab) startRelay() {
	l.t.Helper()
	out := l.sh("relay", "aspire-wg init intermediate --endpoint "+relayVIP+":"+relayWGUDP)
	m := regexp.MustCompile(`public key (\S+)`).FindStringSubmatch(out)
	if m == nil {
		l.t.Fatalf("no relay key in %q", out)
	}
	l.relayKey = m[1]
	l.background("relay", "serve", "exec aspire-wg serve")
	eventually(l.t, "enrolment endpoint", 15*time.Second, func() error {
		_, err := l.lab.Exec("relay", "curl", "-s", "-o", "/dev/null", "--max-time", "2", enrolURL+"/")
		return err
	})
}

// unprivileged checks that aspire-wg runs on the machines without any
// privilege, and has set up nothing that would need one.
func (l *vpnLab) unprivileged(machines ...string) {
	l.t.Helper()
	for _, m := range machines {
		out, err := l.lab.Exec(m, "sh", "-ec",
			"for p in $(pgrep -f "+quote("^"+program+" ")+"); do grep -E '^(Uid|CapEff):' /proc/$p/status; done\n"+
				"echo links:; ip -o link | awk -F': ' '{print $2}'\necho rules:; nft list ruleset")
		if err == nil {
			err = checkUnprivileged(out)
		}
		if err != nil {
			l.t.Errorf("%s: %v", m, err)
		}
	}
}

// logsOnFailure shows what the machines logged, if the test fails.
func (l *vpnLab) logsOnFailure(machines ...string) {
	t := l.t
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, m := range machines {
			cmd := "tail -n 40 /var/log/*.log; aspire-wg status; ip -br addr"
			out, _ := l.lab.Exec(m, "sh", "-c", cmd+" 2>&1")
			t.Logf("--- %s: %s\n%s", m, cmd, out)
		}
	})
}
