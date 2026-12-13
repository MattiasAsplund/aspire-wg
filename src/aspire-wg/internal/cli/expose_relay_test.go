package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// exposeTo runs expose with the given extra flags against a fake relay that
// answers each announcement with err, and returns the relay IDs it was sent.
func exposeTo(t *testing.T, err error, extra ...string) (ids []string, output string) {
	t.Helper()
	env, _, _, out := exposeEnv(t, 2, step{out: describeJSON("x", 12175)}, step{out: describeJSON("x", 12175)})
	env.AnnouncePorts = func(_ context.Context, _, relayID string, _ []int) error {
		ids = append(ids, relayID)
		return err
	}
	if err := runExpose(t, env, extra...); err != nil {
		t.Fatal(err)
	}
	return ids, out.String()
}

func TestExposeAnnouncesForTheNamedRelay(t *testing.T) {
	ids, _ := exposeTo(t, nil, "--relay-id", "r1")
	// The ports, and the empty list that closes them when expose stops.
	if len(ids) < 2 || slices.ContainsFunc(ids, func(id string) bool { return id != "r1" }) {
		t.Errorf("relay IDs sent: %q", ids)
	}
}

func TestExposeLeavesTheRelayOpenWhenNotNamed(t *testing.T) {
	ids, _ := exposeTo(t, nil)
	if len(ids) == 0 || ids[0] != "" {
		t.Errorf("relay IDs sent: %q", ids)
	}
}

func TestExposeSaysToNameTheRelayWhenTheMachineServesSeveral(t *testing.T) {
	_, out := exposeTo(t, errors.New("relay refused the port list (409): relay: the device serves several relays; name one"))
	if !strings.Contains(out, "--relay-id") {
		t.Errorf("no hint:\n%s", out)
	}
}
