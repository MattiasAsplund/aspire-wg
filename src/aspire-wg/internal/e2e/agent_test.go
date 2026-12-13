// End-to-end test of the agent: a server and a consumer are enrolled and renewed
// only through its socket, as the relay's web service will do it, and only that
// service's user gets through.
//
//	sudo ASPIRE_WG_LXC=1 $(command -v go) test -count=1 -v -run Agent ./internal/e2e
package e2e

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"aspirewg/internal/lxctest"
	"aspirewg/internal/wgconf"
)

const (
	agentSocket = "/run/aspire-wg/agent.sock"
	serviceUID  = 990 // the only user the agent serves
)

type agentDevice struct {
	PublicKey      string `json:"public_key"`
	Name           string `json:"name"`
	Address        string `json:"address"`
	Ports          []int  `json:"ports"`
	SessionSeconds int    `json:"session_seconds"`
}

// agentCall makes one request to the agent from inside the relay, as uid.
func (l *twoRelayLab) agentCall(uid int, method, path, body string) (int, string, error) {
	out, err := l.lab.Exec("relay", "sh", "-ec", fmt.Sprintf(
		"setpriv --reuid=%d --regid=%d --clear-groups curl -sS --max-time 10 --unix-socket %s -X %s -d '%s' -w '\\n%%{http_code}' 'http://agent%s'",
		uid, uid, agentSocket, method, body, path))
	if err != nil {
		return 0, "", err
	}
	i := strings.LastIndex(strings.TrimSpace(out), "\n")
	code, err := strconv.Atoi(strings.TrimSpace(out[i+1:]))
	return code, strings.TrimSpace(out[:max(i, 0)]), err
}

// agent calls as the service and requires the status.
func (l *twoRelayLab) agent(status int, method, path, body string) string {
	l.t.Helper()
	code, out, err := l.agentCall(serviceUID, method, path, body)
	if err != nil || code != status {
		l.t.Fatalf("%s %s: %d %s %v", method, path, code, out, err)
	}
	return out
}

func (l *twoRelayLab) devices(relayID string) map[string]agentDevice {
	l.t.Helper()
	var doc struct {
		Devices []agentDevice `json:"devices"`
	}
	if err := json.Unmarshal([]byte(l.agent(200, "GET", "/v1/relays/"+relayID+"/devices", "")), &doc); err != nil {
		l.t.Fatal(err)
	}
	out := map[string]agentDevice{}
	for _, d := range doc.Devices {
		out[d.Name] = d
	}
	return out
}

func TestAgentEnrolsAndRenewsForOneUserOnly(t *testing.T) {
	requireLab(t)
	h := lxctest.ExecRunner{}
	lab := &lxctest.Lab{R: h, Dir: lxcDir, Base: rootfs(t, h)}
	h.Run("", "modprobe", "wireguard")
	h.Run("", "modprobe", "nf_tables")
	aspirewg, healthd := build(t, h, "./cmd/aspire-wg"), build(t, h, "./internal/e2e/healthd")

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
		for path, bin := range map[string][]byte{"/usr/local/bin/aspire-wg": aspirewg, "/usr/local/bin/healthd": healthd} {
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
			out, _ := lab.Exec(m, "sh", "-c", "cat /var/log/*.log; wg show; nft list ruleset 2>&1")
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
	eventually(t, "the agent's socket", 15*time.Second, func() error {
		code, _, err := l.agentCall(serviceUID, "GET", "/v1/relays", "")
		if err == nil && code != 200 {
			err = fmt.Errorf("status %d", code)
		}
		return err
	})

	const relayID = "11111111-1111-4111-8111-111111111111"
	// Even root, which file permissions do not stop, is turned away.
	for _, uid := range []int{0, serviceUID + 1} {
		if code, out, err := l.agentCall(uid, "PUT", "/v1/relays/"+relayID, `{"label":"intruder"}`); err == nil {
			t.Errorf("user %d was served: %d %s", uid, code, out)
		}
	}
	// The relay init made belongs to the operator.
	if got := l.agent(200, "GET", "/v1/relays", ""); got != `{"relays":[]}` {
		t.Errorf("relays: %s", got)
	}
	for range 2 {
		l.agent(204, "PUT", "/v1/relays/"+relayID, `{"label":"shop"}`)
	}

	// What step 4's client will do: make a key, have the web service enrol it,
	// and write the tunnel's configuration from the answer.
	keys := map[string]string{}
	enrol := func(machine, name string, role wgconf.Role) {
		t.Helper()
		private := l.sh(machine, "wg genkey")
		keys[machine] = l.sh(machine, "echo "+private+" | wg pubkey")
		body := fmt.Sprintf(`{"public_key":"%s","name":"%s","role":"%s"}`, keys[machine], name, role)
		var e struct {
			Address        netip.Addr `json:"address"`
			Subnet         string     `json:"subnet"`
			Endpoint       string     `json:"endpoint"`
			RelayPublicKey string     `json:"relay_public_key"`
		}
		answer := l.agent(200, "PUT", "/v1/relays/"+relayID+"/devices", body)
		if again := l.agent(200, "PUT", "/v1/relays/"+relayID+"/devices", body); again != answer {
			t.Errorf("repeating the enrolment changed the answer: %s / %s", answer, again)
		}
		if err := json.Unmarshal([]byte(answer), &e); err != nil {
			t.Fatal(err)
		}
		conf := wgconf.RenderClient(private, e.Address, wgconf.Network{Subnet: netip.MustParsePrefix(e.Subnet), Endpoint: e.Endpoint, RelayKey: e.RelayPublicKey})
		lab.Put(machine, "/etc/aspire-wg/wg0.conf", []byte(conf), 0o600)
		lab.Put(machine, "/etc/aspire-wg/vpn-address", []byte(e.Address.String()+"/24\n"), 0o644)
		l.sh(machine, "aspire-wg up")
		l.vpn[machine] = e.Address.String()
	}
	enrol("server", "dev", wgconf.RoleServer)
	enrol("consumer", "biz", wgconf.RoleConsumer)
	server := l.vpn["server"]
	l.background("server", "web", "exec healthd -listen 127.0.0.1:5000 -name web")
	l.background("server", "expose", "exec aspire-wg expose --interval 1s")
	eventually(t, "the announced port", 30*time.Second, func() error {
		if p := l.devices(relayID)["dev"].Ports; len(p) != 1 || p[0] != 5000 {
			return fmt.Errorf("ports %v", p)
		}
		return nil
	})
	l.sh("consumer", "ping -c1 -W3 10.213.0.1") // the tunnel is up

	// Enrolling gives no access by itself.
	l.refused("consumer", server, 5000)
	renew := fmt.Sprintf(`{"public_key":"%s"}`, keys["consumer"])
	l.agent(204, "PUT", "/v1/sessions", renew)
	l.reaches("consumer", server, 5000, "web")
	if left := l.devices(relayID)["biz"].SessionSeconds; left < 3500 {
		t.Errorf("session left: %ds", left)
	}

	// Ended as the timeout would end it, then renewed.
	l.sh("relay", "nft delete element inet aspire_wg session { "+l.vpn["consumer"]+" }")
	l.refused("consumer", server, 5000)
	if left := l.devices(relayID)["biz"].SessionSeconds; left != 0 {
		t.Errorf("session left: %ds", left)
	}
	l.agent(204, "PUT", "/v1/sessions", renew)
	l.reaches("consumer", server, 5000, "web")

	// Removing the device ends its access, and whoever gets its address next
	// does not inherit the session.
	old := l.devices(relayID)["biz"].Address
	for range 2 {
		l.agent(204, "DELETE", "/v1/relays/"+relayID+"/devices", renew)
	}
	l.refused("consumer", server, 5000)
	l.agent(200, "PUT", "/v1/relays/"+relayID+"/devices", fmt.Sprintf(`{"public_key":"%s","name":"next","role":"consumer"}`, l.sh("consumer", "wg genkey | wg pubkey")))
	if next := l.devices(relayID)["next"]; next.Address != old || next.SessionSeconds != 0 {
		t.Errorf("want the freed address %s without a session, got %+v", old, next)
	}

	for range 2 {
		l.agent(204, "DELETE", "/v1/relays/"+relayID, "")
	}
	if got := l.sh("relay", "aspire-wg relay list"); strings.Contains(got, relayID) || !strings.Contains(got, "default") {
		t.Errorf("relay list:\n%s", got)
	}
}
