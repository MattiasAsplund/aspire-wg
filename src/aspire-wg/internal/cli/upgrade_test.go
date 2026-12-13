package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitWritesCurrentStateSoNothingIsMigrated(t *testing.T) {
	env, _, _ := newEnv(t)
	initRelay(t, env)
	if err := Run(context.Background(), env, []string{"invite", "--role", "server"}); err != nil {
		t.Fatal(err)
	}
	if exists(env.path("state.json.v1")) {
		t.Errorf("a new relay was migrated from an old format:\n%s", read(t, env.path("state.json.v1")))
	}
}

func TestUpgradedRelayKeepsItsPeersAndCanRevokeThem(t *testing.T) {
	env, _, _ := newEnv(t)
	initRelay(t, env)
	old := `{"peers":[{"Name":"dev","Role":"server","PublicKey":"DEVKEY=","Address":"10.88.0.2"},` +
		`{"Name":"biz","Role":"consumer","PublicKey":"BIZKEY=","Address":"10.88.0.3"}],"invites":[]}`
	if err := os.WriteFile(filepath.Join(env.Dir, "state.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), env, []string{"revoke", "biz"}); err != nil {
		t.Fatal(err)
	}
	conf := read(t, env.path("wg0.conf"))
	if !strings.Contains(conf, "DEVKEY=") || strings.Contains(conf, "BIZKEY=") {
		t.Errorf("wg0.conf after revoke:\n%s", conf)
	}
}

// A re-initialised relay has a new key, so peers from a leftover state file
// must not come back.
func TestInitStartsFromAnEmptyState(t *testing.T) {
	env, _, _ := newEnv(t)
	leftover := `{"peers":[{"Name":"ghost","Role":"server","PublicKey":"GHOSTKEY=","Address":"10.88.0.2"}],"invites":[]}`
	if err := os.WriteFile(env.path("state.json"), []byte(leftover), 0o600); err != nil {
		t.Fatal(err)
	}
	initRelay(t, env)
	if state := read(t, env.path("state.json")); strings.Contains(state, "GHOSTKEY=") {
		t.Errorf("leftover peer survived init:\n%s", state)
	}
}
