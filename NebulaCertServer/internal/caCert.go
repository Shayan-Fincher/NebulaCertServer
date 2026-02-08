package internal

import (
	"crypto/rand"
	"encoding/json"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
	"golang.org/x/crypto/ed25519"
)

type Cert_parameters struct {
	RequestType        string
	HostCertFile       []byte
	CAcert             []byte
	CAkey              []byte
	CA_cert_duration   time.Time
	Host_cert_duration time.Time
}

func ClientCertInfo(inputRequest []byte) (*cert.TBSCertificate, error) {
	// unarshal input json and push the data to the nebula cert template
	var json_unmarshal *cert.TBSCertificate
	err := json.Unmarshal(inputRequest, &json_unmarshal)
	if err != nil {
		panic(err)
	}
	return json_unmarshal, nil
}

func GenerateCert(c *Cert_parameters, CertTemplate *cert.TBSCertificate) (certBytes []byte, privBytes []byte, err error) {

	publickey, privatekey, err := ed25519.GenerateKey(rand.Reader)
	var signedCert cert.Certificate
	switch strings.ToLower(c.RequestType) {
	case "ca":
		if len(c.CAcert) == 0 && len(c.CAkey) == 0 {
			CATemplate := &cert.TBSCertificate{
				Version:   cert.Version2,
				Name:      "Nebula CA",
				IsCA:      true,
				PublicKey: publickey,
				NotBefore: time.Now(),
				NotAfter:  c.CA_cert_duration,
				Curve:     cert.Curve_CURVE25519,
			}
			signedCert, err = CATemplate.Sign(nil, cert.Curve_CURVE25519, privatekey)
			if err != nil {
				panic(err)
			}
		}
	case "renew":
		CACertUnmarshal, _, err := cert.UnmarshalCertificateFromPEM(c.CAcert)
		if err != nil {
			println("Cannot unmarshal CA certificate")
			panic(err)
		}
		CAKeyUnmarshal, _, _, err := cert.UnmarshalSigningPrivateKeyFromPEM(c.CAkey)
		if err != nil {
			println("Cannot unmarshal CA key")
			panic(err)
		}
		HostCertUnmarshal, _, err := cert.UnmarshalCertificateFromPEM(c.HostCertFile)
		if err != nil {
			println("Cannot unmarshal Host certificate")
			panic(err)
		}
		// Check if certificate is valid
		if check_tamper := HostCertUnmarshal.CheckSignature(CACertUnmarshal.PublicKey()); !check_tamper {
			println("Cert has been modified. please provide correct certificate")
		}

		CertClientTemplate := &cert.TBSCertificate{
			Version:   HostCertUnmarshal.Version(),
			IsCA:      false,
			PublicKey: publickey,
			Name:      HostCertUnmarshal.Name(),
			Curve:     cert.Curve_CURVE25519,
			Groups:    HostCertUnmarshal.Groups(),
			NotBefore: time.Now(),
			NotAfter:  c.Host_cert_duration,
			Networks:  HostCertUnmarshal.Networks(),
		}

		signedCert, err = CertClientTemplate.Sign(CACertUnmarshal, cert.Curve_CURVE25519, CAKeyUnmarshal)
		if err != nil {
			panic(err)
		}
	case "enroll":
		CertTemplate.PublicKey = publickey
		CertTemplate.IsCA = false
		CertTemplate.NotBefore = time.Now()
		CACertUnmarshal, _, err := cert.UnmarshalCertificateFromPEM(c.CAcert)
		if err != nil {
			println("Cannot unmarshal Host certificate")
			panic(err)
		}
		CAKeyUnmarshal, _, _, err := cert.UnmarshalSigningPrivateKeyFromPEM(c.CAkey)
		if err != nil {
			println("Cannot unmarshal CA key")
			panic(err)
		}
		signedCert, err = CertTemplate.Sign(CACertUnmarshal, cert.Curve_CURVE25519, CAKeyUnmarshal)
	}

	// 2. Marshal and Save to Files
	// Marshal the Certificate to PEM format
	certBytes, err = signedCert.MarshalPEM()
	if err != nil {
		panic(err)
	}
	privBytes = cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, privatekey)

	return
}
