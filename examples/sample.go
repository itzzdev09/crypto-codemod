package main

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
)

func main() {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, _ = rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, []byte("secret"), nil)
	_ = elliptic.P256()

	// Both lines are auto-fixed: the floor is raised, and the list regains the
	// hybrid post-quantum group that an explicit CurvePreferences turns off.
	_ = &tls.Config{
		MinVersion:       tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}
