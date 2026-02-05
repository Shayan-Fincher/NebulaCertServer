package internal

import (
	"crypto/rand"
	"os"

	"github.com/slackhq/nebula/cert"
	"golang.org/x/crypto/ed25519"
)

func GenerateCACert(CertTemplate *cert.TBSCertificate, publickey []byte, privatekey []byte) {
	// 1. Generate Ed25519 Keypair (used for signing)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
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
