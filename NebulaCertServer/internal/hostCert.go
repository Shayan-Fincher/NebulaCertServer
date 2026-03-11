/*
Copyright © 2026 Shayan Delavarkhan
*/
package internal

import (
	"crypto/rand"
	"os"
	"time"

	"github.com/slackhq/nebula/cert"
	"golang.org/x/crypto/ed25519"
)

func GenerateHostCert() {
	// 1. Generate Ed25519 Keypair (used for signing)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	// 2. Define the CA template (TBS: To Be Signed)
	t := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "My Nebula CA",
		IsCA:      true,
		NotBefore: time.Now(),
		NotAfter:  time.Now().AddDate(10, 0, 0), // 10 years
		PublicKey: pub,
		Curve:     cert.Curve_CURVE25519,
	}

	// 3. Self-Sign the CA Certificate
	// A self-signed CA uses itself as the 'signer' and its own key
	caCert, err := t.Sign(nil, cert.Curve_CURVE25519, priv)
	if err != nil {
		panic(err)
	}

	// 4. Marshal and Save to Files
	// Marshal the Certificate to PEM format
	certBytes, _ := caCert.MarshalPEM()
	os.WriteFile("ca.crt", certBytes, 0644)

	// Marshal the Private Key (Seed) to PEM format
	privBytes := cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, priv)
	os.WriteFile("ca.key", privBytes, 0600) // Restricted permissions
}
