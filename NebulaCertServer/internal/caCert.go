package internal

import (
	"crypto/rand"

	"github.com/slackhq/nebula/cert"
	"golang.org/x/crypto/ed25519"
)

func GenerateCACert(CertTemplate *cert.TBSCertificate, CAcert []byte, CAkey []byte) ([]byte, []byte, error) {
	// 1. Self-Sign the CA Certificate
	// A self-signed CA uses itself as the 'signer' and its own key
	publickey, privatekey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	CertTemplate.PublicKey = publickey

	var CaCert cert.Certificate
	if len(CAcert) == 0 && len(CAkey) == 0 {
		CertTemplate.IsCA = true
		CaCert, err = CertTemplate.Sign(nil, cert.Curve_CURVE25519, privatekey)
		if err != nil {
			panic(err)
		}
	} else {
		CertTemplate.IsCA = false
		CaCert, err = CertTemplate.Sign(nil, cert.Curve_CURVE25519, privatekey)
		if err != nil {
			panic(err)
		}
	}

	// 2. Marshal and Save to Files
	// Marshal the Certificate to PEM format
	certBytes, err := CaCert.MarshalPEM()
	if err != nil {
		panic(err)
	}
	privBytes := cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, privatekey)

	return privBytes, certBytes, nil
}
