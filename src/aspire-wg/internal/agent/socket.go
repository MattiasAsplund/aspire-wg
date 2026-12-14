//go:build linux

package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// Listen opens the agent's socket at path for the user uid only. That user
// must be able to reach the directory. It replaces a
// socket left behind by an earlier run, and nothing else.
func Listen(path string, uid int) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	switch fi, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	case fi.Mode().Type() != fs.ModeSocket:
		return nil, fmt.Errorf("agent: %s exists and is not a socket", path)
	default:
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil, fmt.Errorf("agent: %s is in use by a running agent", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// Connecting needs write permission: give it to that user alone.
	err = os.Chmod(path, 0o600)
	if err == nil && uid != os.Getuid() {
		// Only root may give a file away. Otherwise let anyone open the
		// socket: who is served is decided below, by what the kernel says.
		if err = os.Chown(path, uid, -1); errors.Is(err, fs.ErrPermission) {
			err = os.Chmod(path, 0o666)
		}
	}
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("agent: cannot hand %s to user %d: %w", path, uid, err)
	}
	return onlyUser(l, uid), nil
}

// onlyUser drops connections from processes of any other user, as the kernel
// reports them.
func onlyUser(l net.Listener, uid int) net.Listener { return userListener{l, uid} }

type userListener struct {
	net.Listener
	uid int
}

func (l userListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if got, err := peerUID(c); err == nil && got == l.uid {
			return c, nil
		}
		c.Close()
	}
}

func peerUID(c net.Conn) (int, error) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return 0, errors.New("agent: not a unix socket connection")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return int(cred.Uid), nil
}
