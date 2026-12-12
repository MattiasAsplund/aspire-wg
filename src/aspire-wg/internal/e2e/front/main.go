// Command front stands in for what is in front of the relay API in production:
// TLS, and Keycloak with FolkID. For the end-to-end test only: it signs in
// whoever the "browser" says, by adding fake_person and fake_age (seconds since
// that sign-in) to the sign-in page's address.
//
//	front init DIR ADDRESS   make the certificate and the token signing key
//	front token DIR ADDRESS NAME
//	front serve DIR ADDRESS  https on :443, the realm's keys on 127.0.0.1:8081
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

const (
	realm = "/realms/folkid"
	proto = realm + "/protocol/openid-connect"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func save(path, kind string, der []byte) {
	check(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o644))
}

func signingKey(dir string) *rsa.PrivateKey {
	b, err := os.ReadFile(filepath.Join(dir, "jwt.pem"))
	check(err)
	block, _ := pem.Decode(b)
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	check(err)
	return key
}

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// token is an access token as the relay clients get from the realm.
func token(key *rsa.PrivateKey, address, person string, authTime time.Time) string {
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{
		"iss": "https://" + address + realm, "aud": "relay-api", "sub": person, "name": person,
		"identity_provider": "folkid", "auth_time": authTime.Unix(), "iat": time.Now().Unix(),
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	signed := enc(head) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	check(err)
	return signed + "." + enc(sig)
}

func main() {
	if len(os.Args) < 4 {
		log.Fatal("usage: front init|token|serve DIR ADDRESS [NAME]")
	}
	dir, address := os.Args[2], os.Args[3]
	switch os.Args[1] {
	case "init":
		check(os.MkdirAll(dir, 0o755))
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		check(err)
		save(filepath.Join(dir, "jwt.pem"), "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
		tlsKey, err := rsa.GenerateKey(rand.Reader, 2048)
		check(err)
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay test"}, IPAddresses: []net.IP{net.ParseIP(address)},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			IsCA: true, BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, &tlsKey.PublicKey, tlsKey)
		check(err)
		save(filepath.Join(dir, "cert.pem"), "CERTIFICATE", der)
		save(filepath.Join(dir, "tls.pem"), "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(tlsKey))
	case "token":
		fmt.Println(token(signingKey(dir), address, os.Args[4], time.Now()))
	case "serve":
		serve(dir, address)
	}
}

func serve(dir, address string) {
	key := signingKey(dir)
	base := "https://" + address
	type pending struct {
		person, challenge string
		at                time.Time
	}
	var mu sync.Mutex
	codes := map[string]pending{}
	reply := func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }
	certs := func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"keys": []map[string]string{{"kid": "k1", "kty": "RSA", "use": "sig",
			"n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes())}}})
	}

	mux := http.NewServeMux()
	mux.HandleFunc(realm+"/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]string{"authorization_endpoint": base + proto + "/auth", "token_endpoint": base + proto + "/token"})
	})
	mux.HandleFunc(proto+"/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		age, _ := strconv.Atoi(q.Get("fake_age"))
		b := make([]byte, 16)
		rand.Read(b)
		code := enc(b)
		mu.Lock()
		codes[code] = pending{q.Get("fake_person"), q.Get("code_challenge"), time.Now().Add(-time.Duration(age) * time.Second)}
		mu.Unlock()
		back := url.Values{"code": {code}, "state": {q.Get("state")}}
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
	})
	mux.HandleFunc(proto+"/token", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		p, ok := codes[r.PostFormValue("code")]
		delete(codes, r.PostFormValue("code"))
		mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if !ok || p.person == "" || enc(sum[:]) != p.challenge {
			http.Error(w, "bad code", http.StatusBadRequest)
			return
		}
		reply(w, map[string]string{"access_token": token(key, address, p.person, p.at)})
	})
	api, _ := url.Parse("http://127.0.0.1:3090")
	mux.Handle("/v1/", httputil.NewSingleHostReverseProxy(api))

	keys := http.NewServeMux()
	keys.HandleFunc(proto+"/certs", certs)
	go func() { check(http.ListenAndServe("127.0.0.1:8081", keys)) }()
	check(http.ListenAndServeTLS(":443", filepath.Join(dir, "cert.pem"), filepath.Join(dir, "tls.pem"), mux))
}
