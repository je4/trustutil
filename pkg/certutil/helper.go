package certutil

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	crand "crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"

	"emperror.dev/errors"
)

// PrivateKeyConstraint is a type constraint matching supported private key pointer types
// (*ecdsa.PrivateKey, ed25519.PrivateKey, *mldsa.PrivateKey).
type PrivateKeyConstraint interface {
	*ecdsa.PrivateKey | ed25519.PrivateKey | *mldsa.PrivateKey
}

// PublicKeyConstraint is a type constraint matching supported public key pointer types
// (*ecdsa.PublicKey, ed25519.PublicKey, *mldsa.PublicKey).
type PublicKeyConstraint interface {
	*ecdsa.PublicKey | ed25519.PublicKey | *mldsa.PublicKey
}

// CertificateFromPEM decodes and parses the first X.509 certificate from the provided PEM data.
func CertificateFromPEM(certPEM []byte) (*x509.Certificate, error) {
	caBlock, _ := pem.Decode(certPEM)
	if caBlock == nil {
		return nil, errors.New("cannot decode PEM")
	}
	c, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return nil, errors.Wrap(err, "cannot parse certificate")
	}
	return c, nil
}

// KeyFromPEM parses an unencrypted or encrypted private key from PEM bytes (EC, PKCS#8).
// If the key is encrypted, password must be provided to decrypt it.
func KeyFromPEM(keyPEM, password []byte) (any, error) {
	var err error
	caPrivKeyBlock, _ := pem.Decode(keyPEM)
	if caPrivKeyBlock == nil {
		return nil, errors.New("cannot decode private key PEM")
	}
	if caPrivKeyBlock.Type == "ENCRYPTED PRIVATE KEY" {
		if len(password) == 0 {
			return nil, errors.New("private key is encrypted, but no password provided")
		}
		keyPEM, err = DecryptPrivateKey(keyPEM, password)
		if err != nil {
			return nil, errors.Wrap(err, "cannot decrypt private key")
		}
		caPrivKeyBlock, _ = pem.Decode(keyPEM)
		if caPrivKeyBlock == nil {
			return nil, errors.New("cannot decode decrypted private key PEM")
		}
	}
	var key any
	var err1, err2 error
	key, err1 = x509.ParseECPrivateKey(caPrivKeyBlock.Bytes)
	if err1 != nil {
		key, err2 = x509.ParsePKCS8PrivateKey(caPrivKeyBlock.Bytes)
		if err2 != nil {
			return nil, errors.Wrap(errors.Combine(err1, err2), "cannot parse EC or PKCS8 private key")
		}
	}
	return key, nil
}

// ParsePrivateKey parses a PEM-encoded private key and returns the concrete typed private key
// without requiring runtime type assertions from the caller.
func ParsePrivateKey[T PrivateKeyConstraint](keyPEM, password []byte) (T, error) {
	rawKey, err := KeyFromPEM(keyPEM, password)
	if err != nil {
		var zero T
		return zero, err
	}
	typedKey, ok := rawKey.(T)
	if !ok {
		var zero T
		return zero, errors.Errorf("key is of type %T, expected %T", rawKey, zero)
	}
	return typedKey, nil
}

// PublicKeyFromPEM decodes and parses an X.509 public key (PKIX format) from PEM bytes.
func PublicKeyFromPEM(keyPEM []byte) (any, error) {
	caPubKeyBlock, _ := pem.Decode(keyPEM)
	if caPubKeyBlock == nil {
		return nil, errors.New("cannot decode public key PEM")
	}
	key, err := x509.ParsePKIXPublicKey(caPubKeyBlock.Bytes)
	if err != nil {
		return nil, errors.Wrap(err, "cannot parse PKIX public key")
	}
	return key, nil
}

// ParsePublicKey parses a PEM-encoded public key and returns the concrete typed public key.
func ParsePublicKey[T PublicKeyConstraint](keyPEM []byte) (T, error) {
	rawKey, err := PublicKeyFromPEM(keyPEM)
	if err != nil {
		var zero T
		return zero, err
	}
	typedKey, ok := rawKey.(T)
	if !ok {
		var zero T
		return zero, errors.Errorf("public key is of type %T, expected %T", rawKey, zero)
	}
	return typedKey, nil
}

// CertificateKeyFromPEM parses both an X.509 certificate and its corresponding private key from PEM bytes.
func CertificateKeyFromPEM(certPEM, keyPEM, password []byte) (*x509.Certificate, any, error) {
	c, err := CertificateFromPEM(certPEM)
	if err != nil {
		return nil, nil, errors.WithStack(err)
	}
	key, err := KeyFromPEM(keyPEM, password)
	if err != nil {
		return nil, nil, errors.WithStack(err)
	}
	return c, key, nil
}

// GeneratePassword generates a cryptographically secure random password of the specified length.
// It ensures inclusion of digits, letters, and special characters. Minimum length is 4.
func GeneratePassword(length int) (string, error) {
	if length < 4 {
		return "", errors.New("password length must be at least 4")
	}
	const (
		digits   = "0123456789"
		specials = "~=+%^*/()[]{}/!@#$?|"
		letters  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
		allChars = letters + digits + specials
	)
	buf := make([]byte, length)

	dIdx, err := crand.Int(crand.Reader, big.NewInt(int64(len(digits))))
	if err != nil {
		return "", errors.Wrap(err, "cannot generate random digit")
	}
	buf[0] = digits[dIdx.Int64()]

	sIdx, err := crand.Int(crand.Reader, big.NewInt(int64(len(specials))))
	if err != nil {
		return "", errors.Wrap(err, "cannot generate random special char")
	}
	buf[1] = specials[sIdx.Int64()]

	allLen := big.NewInt(int64(len(allChars)))
	for i := 2; i < length; i++ {
		idx, err := crand.Int(crand.Reader, allLen)
		if err != nil {
			return "", errors.Wrap(err, "cannot generate random char")
		}
		buf[i] = allChars[idx.Int64()]
	}

	for i := length - 1; i > 0; i-- {
		j, err := crand.Int(crand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", errors.Wrap(err, "cannot shuffle password")
		}
		buf[i], buf[j.Int64()] = buf[j.Int64()], buf[i]
	}

	return string(buf), nil
}
