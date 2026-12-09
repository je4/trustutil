// Package certutil provides utilities for Certificate Authority (CA) management,
// X.509 certificate generation, key management, PEM encoding/decoding, and cryptographic helpers.
package certutil

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"time"

	"emperror.dev/errors"
)

// CARequest defines the configuration parameters for generating a self-signed
// Certificate Authority (CA) certificate and its corresponding private key.
type CARequest struct {
	// Subject specifies the Distinguished Name (DN) information for the CA certificate.
	Subject pkix.Name
	// KeyType specifies the cryptographic algorithm and key size (e.g., ECDSAP384, ED25519, MLDSA65).
	KeyType KeyType
	// Duration defines the certificate validity period starting from NotBefore.
	Duration time.Duration
	// NotBefore specifies the start time of the validity period. If zero, time.Now().UTC() is used.
	NotBefore time.Time
}

// Validate checks whether the CARequest contains required fields and valid durations.
func (r CARequest) Validate() error {
	if r.Duration <= 0 {
		return errors.New("duration is required")
	}
	if r.KeyType == "" {
		return errors.New("keyType is required")
	}
	return nil
}

// CreateCAWithRequest generates a new self-signed root Certificate Authority (CA) certificate
// and its private key in PEM format according to the supplied CARequest.
func CreateCAWithRequest(req CARequest) (caPEM []byte, caPrivKeyPEM []byte, err error) {
	if err := req.Validate(); err != nil {
		return nil, nil, err
	}

	notBefore := req.NotBefore
	if notBefore.IsZero() {
		notBefore = time.Now().UTC()
	}

	serialNumber, err := generateSerialNumber()
	if err != nil {
		return nil, nil, err
	}

	ca := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               req.Subject,
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(req.Duration),
		IsCA:                  true,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}

	caPubKey, caPrivKey, err := GenerateKey(req.KeyType)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "cannot generate private key")
	}

	caBytes, err := x509.CreateCertificate(rand.Reader, ca, ca, caPubKey, caPrivKey)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "cannot create certificate")
	}

	caPEMBuffer := new(bytes.Buffer)
	if err := pem.Encode(caPEMBuffer, &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caBytes,
	}); err != nil {
		return nil, nil, errors.Wrapf(err, "cannot encode certificate")
	}
	caPEM = caPEMBuffer.Bytes()

	keyBytes, err := x509.MarshalPKCS8PrivateKey(caPrivKey)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "cannot marshal private key")
	}
	caPrivKeyPEMBuffer := new(bytes.Buffer)
	if err := pem.Encode(caPrivKeyPEMBuffer, &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyBytes,
	}); err != nil {
		return nil, nil, errors.Wrapf(err, "cannot encode private key")
	}
	caPrivKeyPEM = caPrivKeyPEMBuffer.Bytes()

	return
}

// CreateCA generates a new self-signed root Certificate Authority (CA) certificate and private key in PEM format.
// This function wraps CreateCAWithRequest for backwards compatibility.
func CreateCA(duration time.Duration, name *pkix.Name, keyType KeyType) (caPEM []byte, caPrivKeyPEM []byte, err error) {
	if name == nil {
		return nil, nil, errors.New("name is required")
	}
	req := CARequest{
		Subject:  *name,
		KeyType:  keyType,
		Duration: duration,
	}
	return CreateCAWithRequest(req)
}
