package cli

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"aspirewg/internal/wgconf"
)

// publicAddressFile holds a server's VPN address and mask, which are not
// secret, so that `expose` can run as a user who may not read wg0.conf.
const publicAddressFile = "vpn-address"

// publishAddress makes the address readable by every user. The state directory
// becomes searchable but not listable; the files with keys stay 0600.
func (e Env) publishAddress(p netip.Prefix) error {
	fi, err := os.Stat(e.Dir)
	if err != nil {
		return err
	}
	if err := os.Chmod(e.Dir, fi.Mode().Perm()|0o011); err != nil {
		return err
	}
	path := e.path(publicAddressFile)
	if err := writeFile(path, []byte(p.String()+"\n")); err != nil {
		return err
	}
	return os.Chmod(path, 0o644)
}

// vpnPrefix returns this machine's VPN address and mask, from wg0.conf if it
// can be read and otherwise from the public address file.
func (e Env) vpnPrefix() (netip.Prefix, error) {
	conf, confErr := os.ReadFile(e.path(iface + ".conf"))
	if confErr == nil {
		return wgconf.ParsePrefix(string(conf))
	}
	b, err := os.ReadFile(e.path(publicAddressFile))
	if err != nil {
		return netip.Prefix{}, errors.Join(confErr, err)
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(string(b)))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("bad %s: %w", publicAddressFile, err)
	}
	return p, nil
}
