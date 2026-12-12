package relay

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"aspirewg/internal/wgconf"
)

// v1State is a state file as written by aspire-wg before relays existed. The
// invite is for the token "pending-token".
func v1State(expires time.Time) string {
	return `{
  "peers": [
    {"Name": "dev", "Role": "server", "PublicKey": "` + key(1) + `", "Address": "10.88.0.2", "Ports": [5000, 5001]},
    {"Name": "biz", "Role": "consumer", "PublicKey": "` + key(2) + `", "Address": "10.88.0.3"}
  ],
  "invites": [
    {"hash": "` + hash("pending-token") + `", "role": "consumer", "expires": "` + expires.Format(time.RFC3339) + `"}
  ]
}`
}

var migrationTime = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func openFile(t *testing.T, content string) (*Store, string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(path, subnet, func() time.Time { return migrationTime }, &counterReader{})
	return s, path, err
}

func TestOldStateBecomesTheDefaultRelay(t *testing.T) {
	s, _, err := openFile(t, v1State(migrationTime.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	relays := s.Relays()
	if len(relays) != 1 || relays[0].Label != "default" || home(t, s) != relays[0].ID {
		t.Fatalf("relays: %+v", relays)
	}
	got := s.Peers()
	if len(got) != 2 {
		t.Fatalf("peers: %+v", got)
	}
	dev, biz := got[0], got[1]
	if dev.Name != "dev" || dev.Role != wgconf.RoleServer || dev.PublicKey != key(1) ||
		dev.Address != netip.MustParseAddr("10.88.0.2") || len(dev.Ports) != 2 {
		t.Errorf("server: %+v", dev)
	}
	if biz.Name != "biz" || biz.Role != wgconf.RoleConsumer || biz.PublicKey != key(2) ||
		biz.Address != netip.MustParseAddr("10.88.0.3") || len(biz.Ports) != 0 {
		t.Errorf("consumer: %+v", biz)
	}
	m, err := s.Redeem("pending-token", "late", key(3))
	if err != nil || m.Role != wgconf.RoleConsumer || m.RelayID != relays[0].ID {
		t.Fatalf("pending invite: %+v %v", m, err)
	}
}

func TestMigrationKeepsAPrivateBackupAndRunsOnce(t *testing.T) {
	old := v1State(migrationTime.Add(time.Hour))
	s, path, err := openFile(t, old)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := readFile(path + ".v1")
	if err != nil || backup != old {
		t.Fatalf("backup: %v\n%s", err, backup)
	}
	// Windows has no Unix permission bits: it reports 0666 for any writable file.
	if fi, _ := os.Stat(path + ".v1"); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v", fi.Mode().Perm())
	}
	id := home(t, s)
	again, err := New(path, subnet, s.now, &counterReader{n: 50})
	if err != nil {
		t.Fatal(err)
	}
	if home(t, again) != id || len(again.Peers()) != 2 {
		t.Errorf("second open changed the state: %+v", again.Relays())
	}
	if now, _ := readFile(path + ".v1"); now != old {
		t.Error("backup rewritten")
	}
}

// An aspire-wg from before the migration that is still running must fail on the
// new file, not read it as empty and overwrite it.
func TestOldVersionsCannotReadTheNewState(t *testing.T) {
	_, path, err := openFile(t, v1State(migrationTime.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := readFile(path)
	var old struct {
		Peers []wgconf.Peer `json:"peers"`
	}
	if err := json.Unmarshal([]byte(raw), &old); err == nil {
		t.Fatalf("old format accepted:\n%s", raw)
	}
}

func TestEmptyOldStateMigrates(t *testing.T) {
	s, _, err := openFile(t, `{"peers":[],"invites":[]}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Relays()) != 1 || len(s.Peers()) != 0 {
		t.Fatalf("relays %+v peers %+v", s.Relays(), s.Peers())
	}
}

func TestUnreadableStateIsRefusedAndLeftAlone(t *testing.T) {
	for name, content := range map[string]string{
		"newer version": `{"version": 3}`,
		"not JSON":      `garbage`,
	} {
		_, path, err := openFile(t, content)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if now, _ := readFile(path); now != content {
			t.Errorf("%s: file changed to %q", name, now)
		}
	}
}

func TestFailedBackupLeavesTheOldStateInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	old := v1State(migrationTime.Add(time.Hour))
	os.WriteFile(path, []byte(old), 0o600)
	if err := os.Mkdir(path+".v1", 0o700); err != nil { // the backup cannot be written
		t.Fatal(err)
	}
	if _, err := New(path, subnet, time.Now, &counterReader{}); err == nil {
		t.Fatal("migrated without a backup")
	}
	if now, _ := readFile(path); now != old {
		t.Errorf("state changed:\n%s", now)
	}
}
