package cli

import (
	"fmt"
	"path/filepath"
)

// DefaultDir is where this user's configuration lives: the value of
// ASPIRE_WG_DIR, or a directory of the user's own.
func DefaultDir(aspireWGDir string, userConfigDir func() (string, error)) (string, error) {
	if aspireWGDir != "" {
		return aspireWGDir, nil
	}
	dir, err := userConfigDir()
	if err != nil {
		return "", fmt.Errorf("no configuration directory (set ASPIRE_WG_DIR): %w", err)
	}
	return filepath.Join(dir, "aspire-wg"), nil
}
