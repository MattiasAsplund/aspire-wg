// Package wgkey makes and converts WireGuard keys without the `wg` tool. Keys
// are written in base64, as `wg` does.
package wgkey

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
)

var errKey = errors.New("wgkey: not a WireGuard key")

func decode(key string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) != 32 {
		return nil, errKey
	}
	return b, nil
}

// Generate makes a key pair from rnd.
func Generate(rnd io.Reader) (private, public string, err error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rnd, b); err != nil {
		return "", "", err
	}
	b[0] &= 248
	b[31] = b[31]&127 | 64
	private = base64.StdEncoding.EncodeToString(b)
	public, err = Public(private)
	return private, public, err
}

// Public returns the public key of a private key.
func Public(private string) (string, error) {
	b, err := decode(private)
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", errKey
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// Hex returns the key as WireGuard's configuration protocol wants it.
func Hex(key string) (string, error) {
	b, err := decode(key)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
