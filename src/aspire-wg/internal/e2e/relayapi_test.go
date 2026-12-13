// End-to-end test of the relay API: a developer and a consumer go from nothing
// to an open port with `aspire-wg login` and `join --relay-api`, through the real
// relay API, agent and network. Only Keycloak and FolkID are stood in for, by
// ./front.
//
//	consumer ── netB ── relay (front, API, PostgreSQL, agent, serve) ── netA ── server
//
// It is opt-in: the relay API is in another repository (asplund-software,
// relay/backend-go). Build it and point the test at the binary:
//
//	(cd …/relay/backend-go && CGO_ENABLED=0 go build -o /tmp/relay-api ./cmd/relay)
//	sudo ASPIRE_WG_LXC=1 ASPIRE_WG_RELAY_API=/tmp/relay-api $(command -v go) test -count=1 -v -run RelayAPI ./internal/e2e
package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/lxctest"
)

func TestRelayAPITakesAConsumerFromLinkToOpenPort(t *testing.T) {
	requireLab(t)
	binary := os.Getenv("ASPIRE_WG_RELAY_API")
	if binary == "" {
		t.Skip("set ASPIRE_WG_RELAY_API to the relay API binary")
	}
	api, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	h := lxctest.ExecRunner{}
	base := os.Getenv("ASPIRE_WG_LXC_RELAY_API_ROOTFS")
	if base == "" {
		base = rootfsFrom(t, h, "aspire-wg-e2e-relay-api", "relay-api-rootfs", "image-relay-api")
	}
	lab := &lxctest.Lab{R: h, Dir: lxcDir, Base: base}
	h.Run("", "modprobe", "wireguard")
	h.Run("", "modprobe", "nf_tables")
	aspirewg, healthd, front := build(t, h, "./cmd/aspire-wg"), build(t, h, "./internal/e2e/healthd"), build(t, h, "./internal/e2e/front")

	t.Cleanup(func() {
		if err := lab.Close(); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	for _, b := range []string{netA.bridge, netB.bridge} {
		if err := lab.AddBridge(b); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []lxctest.Spec{
		{Name: "relay", NICs: []lxctest.NIC{{Bridge: netA.bridge, Address: netA.relay + "/24"}, {Bridge: netB.bridge, Address: netB.relay + "/24"}}},
		{Name: "server", NICs: []lxctest.NIC{{Bridge: netA.bridge, Address: netA.server + "/24"}}},
		{Name: "consumer", NICs: []lxctest.NIC{{Bridge: netB.bridge, Address: netB.consumer + "/24"}}},
	} {
		if err := lab.AddContainer(s); err != nil {
			t.Fatal(err)
		}
		for path, bin := range map[string][]byte{"/usr/local/bin/aspire-wg": aspirewg, "/usr/local/bin/healthd": healthd, "/usr/local/bin/front": front, "/usr/local/bin/relay-api": api} {
			if err := lab.Put(s.Name, path, bin, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	lab.Put("server", "/usr/local/bin/aspire", []byte("#!/bin/sh\ncat /etc/apphost.json\n"), 0o755)
	lab.Put("server", "/etc/apphost.json", describeJSON(5000), 0o644)
	l := &twoRelayLab{t: t, lab: lab, vpn: map[string]string{}}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, m := range []string{"relay", "server", "consumer"} {
			out, _ := lab.Exec(m, "sh", "-c", "tail -n 30 /var/log/*.log; wg show; nft list ruleset 2>&1")
			t.Logf("--- %s\n%s", m, out)
		}
	})

	l.sh("relay", "ip addr add "+relayVIP+"/32 dev lo")
	l.sh("server", "ip route add "+relayVIP+"/32 via "+netA.relay)
	l.sh("consumer", "ip route add "+relayVIP+"/32 via "+netB.relay)
	l.sh("relay", "aspire-wg init intermediate --endpoint "+relayVIP+":"+relayWGUDP)
	l.sh("relay", "aspire-wg up")
	l.background("relay", "serve", "exec aspire-wg serve")
	l.background("relay", "agent", "exec aspire-wg agent --allow-user "+strconv.Itoa(serviceUID))

	l.sh("relay", `# lxc-attach passes on the caller's locale, which the container may lack.
		export LC_ALL=C.UTF-8
		bin=$(echo /usr/lib/postgresql/*/bin); mkdir -p /tmp/pg; chown postgres /tmp/pg
		su postgres -c "$bin/initdb -D /tmp/pg/data --auth=trust >/dev/null && $bin/pg_ctl -D /tmp/pg/data -o '-k /tmp/pg -c listen_addresses=127.0.0.1' -l /tmp/pg/log -w start >/dev/null"`)
	l.sh("relay", "front init /etc/front "+relayVIP)
	l.background("relay", "front", "exec front serve /etc/front "+relayVIP)
	startAPI := func(tag string) {
		t.Helper()
		l.background("relay", tag, fmt.Sprintf("exec env DATABASE_URL=postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable "+
			"KEYCLOAK_URL=http://127.0.0.1:8081 KEYCLOAK_ISSUER=https://%s/realms/folkid RELAY_SECRET=%s RELAY_AGENT_SOCKET=%s "+
			"setpriv --reuid=%d --regid=%d --clear-groups relay-api", relayVIP, strings.Repeat("s", 32), agentSocket, serviceUID, serviceUID))
	}
	startAPI("api")

	// The machines trust the front's certificate, as they would a public one.
	cert := l.sh("relay", "cat /etc/front/cert.pem") + "\n"
	for _, m := range []string{"relay", "server", "consumer"} {
		lab.Put(m, "/etc/front.pem", []byte(cert), 0o644)
	}
	apiURL := "https://" + relayVIP
	curl := "curl -sS --max-time 10 --cacert /etc/front.pem"
	eventually(t, "the relay API", 60*time.Second, func() error {
		_, err := lab.Exec("server", "sh", "-c", curl+" -f "+apiURL+"/v1/health")
		return err
	})

	// The developer makes a relay and its link. The web client will do this.
	ownerToken := l.sh("relay", "front token /etc/front "+relayVIP+" dev")
	call := func(method, path, body string) string {
		return l.sh("server", fmt.Sprintf("%s -f -X %s -H 'Authorization: Bearer %s' -d '%s' %s%s", curl, method, ownerToken, body, apiURL, path))
	}
	relayID := jsonField(t, call("POST", "/v1/relays", `{"label":"shop"}`), "id")
	code := jsonField(t, call("PUT", "/v1/relays/"+relayID+"/link", ""), "code")

	// signIn runs an aspire-wg command and is the person's browser for it.
	run := 0
	signIn := func(machine, person string, age int, args string) (string, error) {
		t.Helper()
		run++
		tag := fmt.Sprintf("cli%d", run)
		l.background(machine, tag, "SSL_CERT_FILE=/etc/front.pem aspire-wg "+args+"; echo exit=$?")
		log := "/var/log/" + tag + ".log"
		page := ""
		eventually(t, "the sign-in page", 30*time.Second, func() error {
			out := l.sh(machine, "cat "+log)
			if page = regexp.MustCompile(`https://\S+/auth\?\S+`).FindString(out); page == "" {
				return fmt.Errorf("output: %s", out)
			}
			return nil
		})
		l.sh(machine, fmt.Sprintf("%s -fL '%s&fake_person=%s&fake_age=%d' >/dev/null", curl, page, person, age))
		var out string
		eventually(t, "aspire-wg to finish", 30*time.Second, func() error {
			if out = l.sh(machine, "cat "+log); !strings.Contains(out, "exit=") {
				return fmt.Errorf("output: %s", out)
			}
			return nil
		})
		if !strings.Contains(out, "exit=0") {
			return out, fmt.Errorf("%s: failed", args)
		}
		return out, nil
	}
	must := func(machine, person, args string) string {
		t.Helper()
		out, err := signIn(machine, person, 0, args)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}

	if out := must("server", "dev", "login --relay-api "+apiURL); !strings.Contains(out, relayID) {
		t.Errorf("login does not list the relay:\n%s", out)
	}
	must("server", "dev", "join --relay-api "+apiURL+" --relay "+relayID+" --mode server --name devbox")
	l.sh("server", "aspire-wg up")
	l.vpn["server"] = strings.Split(l.sh("server", "cat /etc/aspire-wg/vpn-address"), "/")[0]
	server := l.vpn["server"]
	l.background("server", "web", "exec healthd -listen 127.0.0.1:5000 -name web")
	l.background("server", "expose", "exec aspire-wg expose --interval 1s")

	// A sign-in made too long ago gives no access, though its token is good.
	join := "join " + apiURL + "/join#" + code + " --relay-api " + apiURL + " --name laptop"
	if out, err := signIn("consumer", "bo", 600, join); err == nil || !strings.Contains(out, "sign in again") {
		t.Fatalf("a stale sign-in: %v\n%s", err, out)
	}
	if out := l.sh("consumer", "ls /etc/aspire-wg 2>/dev/null || true"); out != "" {
		t.Errorf("a refused join wrote %q", out)
	}

	out := must("consumer", "bo", join)
	l.sh("consumer", "aspire-wg up")
	l.reaches("consumer", server, 5000, "web")
	if !strings.Contains(out, relayID) {
		t.Errorf("join:\n%s", out)
	}

	// What the API lists is what the developer's machine announced.
	listed := fmt.Sprintf(`{"endpoints":[{"name":"devbox","address":%q,"ports":[5000]}]}`, server)
	if got := strings.TrimSpace(call("GET", "/v1/relays/"+relayID+"/endpoints", "")); got != listed {
		t.Errorf("endpoints: %s, want %s", got, listed)
	}

	// The hour ends, and a new sign-in starts it again.
	address := strings.Split(l.sh("consumer", "awk '/^Address/ {print $3}' /etc/aspire-wg/wg0.conf"), "/")[0]
	l.sh("relay", "nft delete element inet aspire_wg session { "+address+" }")
	l.refused("consumer", server, 5000)
	must("consumer", "bo", "renew --relay-api "+apiURL)
	l.reaches("consumer", server, 5000, "web")

	// member is the ID of the only consumer person the owner sees as not blocked.
	member := func() string {
		t.Helper()
		var doc struct {
			Members []struct {
				ID      string
				Blocked bool
			}
		}
		if err := json.Unmarshal([]byte(call("GET", "/v1/relays/"+relayID+"/members", "")), &doc); err != nil {
			t.Fatal(err)
		}
		for _, m := range doc.Members {
			if !m.Blocked {
				return m.ID
			}
		}
		t.Fatalf("no member in %+v", doc)
		return ""
	}
	stream := func() {
		t.Helper()
		l.background("consumer", "ticks", "exec curl -sSN --max-time 120 http://"+server+":5000/stream")
		l.streaming("consumer")
	}

	// Revoking cuts the connection that is already open.
	stream()
	call("DELETE", "/v1/relays/"+relayID+"/members/"+member(), "")
	l.stalls("consumer")
	l.refused("consumer", server, 5000)
	if out, err := signIn("consumer", "bo", 0, join); err == nil {
		t.Errorf("a revoked person joined again:\n%s", out)
	}

	// Another person on the same machine, and a revocation that the API does not
	// live to finish: the agent is away, then the API is killed.
	must("consumer", "cy", join)
	l.reaches("consumer", server, 5000, "web")
	stream()
	cy := member()
	l.sh("relay", "pkill -f '[a]spire-wg agent'")
	status := l.sh("server", fmt.Sprintf("%s -o /dev/null -w '%%{http_code}' -X DELETE -H 'Authorization: Bearer %s' %s/v1/relays/%s/members/%s",
		curl, ownerToken, apiURL, relayID, cy))
	if status != "503" {
		t.Fatalf("revoking without an agent: %s", status)
	}
	l.sh("relay", "pkill -x relay-api")
	l.background("relay", "agent2", "exec aspire-wg agent --allow-user "+strconv.Itoa(serviceUID))
	eventually(t, "the agent", 15*time.Second, func() error {
		code, _, err := l.agentCall(serviceUID, "GET", "/v1/relays", "")
		if err == nil && code != 200 {
			err = fmt.Errorf("status %d", code)
		}
		return err
	})
	l.streaming("consumer") // nothing has closed it yet
	startAPI("api2")
	l.stalls("consumer")
	l.refused("consumer", server, 5000)
	// The same pass leaves what the database does justify: the developer's server.
	left := l.agent(200, "GET", "/v1/relays/"+relayID+"/devices", "")
	if strings.Count(left, `"public_key"`) != 1 || !strings.Contains(left, `"role":"server"`) {
		t.Errorf("after the pass the host has %s", left)
	}

	// Deleting the relay ends it for the developer too.
	call("DELETE", "/v1/relays/"+relayID, "")
	if got := l.sh("relay", "aspire-wg relay list"); strings.Contains(got, relayID) {
		t.Errorf("relay list:\n%s", got)
	}
}

func jsonField(t *testing.T, doc, name string) string {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		t.Fatalf("%v: %q", err, doc)
	}
	s, ok := v[name].(string)
	if !ok {
		t.Fatalf("no %s in %s", name, doc)
	}
	return s
}
