package main

import (
	"crypto/rsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/elliptic"
)

func main() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048) // quantum-vulnerable encryption
	_ = elliptic.P256()                       // ECC curve
	_ = &tls.Config{MinVersion: tls.VersionTLS10} // legacy TLS (auto-fix)
}
