package filelock

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestASecondHolderIsRefusedUntilTheFirstLetsGo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	release, err := Try(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Try(path); !errors.Is(err, ErrHeld) {
		t.Fatalf("second holder: %v", err)
	}
	release()
	again, err := Try(path)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	again()
}

func TestAnUnusablePathIsAnError(t *testing.T) {
	if _, err := Try(filepath.Join(t.TempDir(), "no", "dir", "x")); err == nil || errors.Is(err, ErrHeld) {
		t.Fatalf("%v", err)
	}
}
