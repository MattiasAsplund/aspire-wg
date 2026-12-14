package e2e

import (
	"testing"
	"time"
)

func TestSessionHelpersEditOneDevicesSession(t *testing.T) {
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	state := []byte(`{"version":2,"relays":[{"id":"r"}],"sessions":[{"address":"10.213.0.3","expires":"2026-01-01T13:00:00Z"},{"address":"10.213.0.4","expires":"2026-01-01T12:30:00Z"}]}`)
	got, ok, err := sessionExpiry(state, "10.213.0.3")
	if err != nil || !ok || !got.Equal(at.Add(time.Hour)) {
		t.Fatal(got, ok, err)
	}
	changed, err := withSession(state, "10.213.0.3", at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got, ok, _ := sessionExpiry(changed, "10.213.0.3"); !ok || !got.Equal(at.Add(time.Minute)) {
		t.Errorf("changed: %v %v", got, ok)
	}
	if got, ok, _ := sessionExpiry(changed, "10.213.0.4"); !ok || !got.Equal(at.Add(30*time.Minute)) {
		t.Errorf("the other one: %v %v", got, ok)
	}
	removed, err := withSession(changed, "10.213.0.3", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := sessionExpiry(removed, "10.213.0.3"); ok {
		t.Error("not removed")
	}
	if _, _, err := sessionExpiry([]byte("nonsense"), "x"); err == nil {
		t.Error("bad JSON accepted")
	}
}
