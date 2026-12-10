package cli

import (
	"os"
	"path/filepath"
)

// AspireCommand returns the command that runs the Aspire CLI. On Linux that is
// the full path of the default install, ~/.aspire/bin/aspire, when it is there;
// otherwise it is "aspire", looked up on PATH.
func AspireCommand(goos, home string) string {
	if goos == "linux" && filepath.IsAbs(home) {
		p := filepath.Join(home, ".aspire", "bin", "aspire")
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return p
		}
	}
	return "aspire"
}
