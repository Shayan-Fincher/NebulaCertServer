/*
Copyright © 2026 Shayan Delavarkhan
*/
package internal

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
	"golang.org/x/crypto/ed25519"
)

type Cert_parameters struct {
	RequestType        string
	HostCert           []byte
	CAcert             []byte
	CAkey              []byte
	CA_cert_duration   time.Time
	Host_cert_duration time.Time
	Host_name          string
	Groups             []string
	Network            []netip.Prefix
	PreferredIP        netip.Addr
	CA_Bundle          []string
	CAname             string
}

func ClientCertInfo(inputRequest []byte) (*cert.TBSCertificate, error) {
	var req cert.TBSCertificate
	if err := json.Unmarshal(inputRequest, &req); err != nil {
		return nil, fmt.Errorf("unmarshal input request: %w", err)
	}
	return &req, nil
}

func GenerateCert(c *Cert_parameters) (certBytes []byte, privBytes []byte, err error) {
	if c == nil {
		return nil, nil, fmt.Errorf("nil certificate parameters")
	}

	var signedCert cert.Certificate
	var tbs cert.TBSCertificate

	switch strings.ToLower(c.RequestType) {
	case "ca":
		if len(c.CAcert) != 0 || len(c.CAkey) != 0 {
			return nil, nil, fmt.Errorf("CA cert/key already provided for ca request")
		}

		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generate CA signing key: %w", err)
		}

		tbs = cert.TBSCertificate{
			Version:   cert.Version2,
			Name:      c.CAname,
			IsCA:      true,
			PublicKey: pub,
			NotBefore: time.Now(),
			NotAfter:  c.CA_cert_duration,
			Curve:     cert.Curve_CURVE25519,
		}

		signedCert, err = tbs.Sign(nil, cert.Curve_CURVE25519, priv)
		if err != nil {
			return nil, nil, fmt.Errorf("sign CA certificate: %w", err)
		}

		certBytes, err = signedCert.MarshalPEM()
		if err != nil {
			return nil, nil, fmt.Errorf("marshal CA certificate PEM: %w", err)
		}

		privBytes = cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, priv)
		if len(privBytes) == 0 {
			return nil, nil, fmt.Errorf("marshal CA private key PEM failed")
		}

		return certBytes, privBytes, nil

	case "enroll":
		caCert, _, err := cert.UnmarshalCertificateFromPEM(c.CAcert)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot unmarshal CA certificate: %w", err)
		}

		caKey, _, _, err := cert.UnmarshalSigningPrivateKeyFromPEM(c.CAkey)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot unmarshal CA key: %w", err)
		}

		hostPub, hostPriv, err := generateX25519Keypair()
		if err != nil {
			return nil, nil, fmt.Errorf("generate host keypair: %w", err)
		}

		tbs = cert.TBSCertificate{
			Version:   cert.Version2,
			IsCA:      false,
			PublicKey: hostPub,
			Name:      c.Host_name,
			Curve:     cert.Curve_CURVE25519,
			Groups:    c.Groups,
			NotBefore: time.Now(),
			NotAfter:  c.Host_cert_duration,
			Networks:  c.Network,
		}

		signedCert, err = tbs.Sign(caCert, cert.Curve_CURVE25519, caKey)
		if err != nil {
			return nil, nil, fmt.Errorf("sign host certificate: %w", err)
		}

		certBytes, err = signedCert.MarshalPEM()
		if err != nil {
			return nil, nil, fmt.Errorf("marshal host certificate PEM: %w", err)
		}

		privBytes = cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, hostPriv)
		if len(privBytes) == 0 {
			return nil, nil, fmt.Errorf("marshal host private key PEM failed")
		}

		return certBytes, privBytes, nil

	case "renew":
		caCert, _, err := cert.UnmarshalCertificateFromPEM(c.CAcert)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot unmarshal CA certificate: %w", err)
		}

		caKey, _, _, err := cert.UnmarshalSigningPrivateKeyFromPEM(c.CAkey)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot unmarshal CA key: %w", err)
		}

		hostCert, _, err := cert.UnmarshalCertificateFromPEM(c.HostCert)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot unmarshal host certificate: %w", err)
		}

		//Check cert if a CA bundle is available and check the validity of the certificate
		for i, cer := range c.CA_Bundle {
			caCert, _, err := cert.UnmarshalCertificateFromPEM([]byte(cer))
			if err != nil {
				return nil, nil, fmt.Errorf("cannot unmarshal CA certificate: %w", err)
			}
			if ok := hostCert.CheckSignature(caCert.PublicKey()); !ok {
				if i == len(c.CA_Bundle)-1 {
					return nil, nil, fmt.Errorf("host certificate signature validation failed")
				} else {
					continue
				}
			}
			break

		}

		hostPub, hostPriv, err := generateX25519Keypair()
		if err != nil {
			return nil, nil, fmt.Errorf("generate renewed host keypair: %w", err)
		}

		tbs = cert.TBSCertificate{
			Version:   hostCert.Version(),
			IsCA:      false,
			PublicKey: hostPub,
			Name:      hostCert.Name(),
			Curve:     cert.Curve_CURVE25519,
			Groups:    hostCert.Groups(),
			NotBefore: time.Now(),
			NotAfter:  c.Host_cert_duration,
			Networks:  hostCert.Networks(),
		}

		signedCert, err = tbs.Sign(caCert, cert.Curve_CURVE25519, caKey)
		if err != nil {
			return nil, nil, fmt.Errorf("sign renewed certificate: %w", err)
		}

		certBytes, err = signedCert.MarshalPEM()
		if err != nil {
			return nil, nil, fmt.Errorf("marshal renewed certificate PEM: %w", err)
		}

		privBytes = cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, hostPriv)
		if len(privBytes) == 0 {
			return nil, nil, fmt.Errorf("marshal renewed host private key PEM failed")
		}

		return certBytes, privBytes, nil

	default:
		return nil, nil, fmt.Errorf("unsupported request type: %s", c.RequestType)
	}
}

func generateX25519Keypair() (pub []byte, priv []byte, err error) {
	curve := ecdh.X25519()

	privateKey, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	return privateKey.PublicKey().Bytes(), privateKey.Bytes(), nil
}
