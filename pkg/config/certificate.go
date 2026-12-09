// Package config provides configuration models and decoders for certificates and TLS settings.
package config

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"strings"

	"emperror.dev/errors"
	"go.ub.unibas.ch/config/pkg/types"
	"gopkg.in/yaml.v3"
)

// Certificate wraps an *x509.Certificate and its corresponding private key.
// It supports deserialization from raw PEM strings or file paths in YAML/text configuration files.
type Certificate struct {
	*x509.Certificate
	// Key contains the parsed private key (ECDSA, Ed25519, or ML-DSA) if present in the PEM block.
	Key any
}

// UnmarshalText decodes a Certificate from text input.
// The text can be an environment variable reference, a direct PEM string, or a file path containing PEM data.
func (cp *Certificate) UnmarshalText(text []byte) error {
	var pe types.EnvString
	if err := pe.UnmarshalText(text); err != nil {
		return errors.Wrap(err, "cannot unmarshal certificate string")
	}
	pemString := strings.TrimSpace(string(pe))
	if !strings.HasPrefix(pemString, "-----BEGIN CERTIFICATE-----") {
		fi, err := os.Stat(pemString)
		if err != nil {
			if os.IsNotExist(err) {
				return errors.Errorf("'%s' not a certificate", pemString)
			}
			return errors.Wrapf(err, "cannot stat file %s", pemString)
		}
		if fi.IsDir() {
			return errors.Errorf("file %s is a directory", pemString)
		}
		data, err := os.ReadFile(pemString)
		if err != nil {
			return errors.Wrapf(err, "cannot read file %s", pemString)
		}
		pemString = string(data)
	}
	newCert := Certificate{}
	for block, rest := pem.Decode([]byte(pemString)); block != nil; block, rest = pem.Decode(rest) {
		switch block.Type {
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return errors.Wrap(err, "cannot parse certificate")
			}
			newCert.Certificate = cert
		case "PRIVATE KEY":
			var key any
			var err error
			key, err = x509.ParseECPrivateKey(block.Bytes)
			if err != nil {
				key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
				if err != nil {
					return errors.Wrap(err, "cannot parse private key")
				}
			}
			newCert.Key = key
		}
	}
	if newCert.Certificate != nil {
		*cp = newCert
		return nil
	}
	return errors.New("no certificate found")
}

// MarshalText returns the subject string representation of the certificate.
func (cp *Certificate) MarshalText() ([]byte, error) {
	return []byte(cp.Certificate.Subject.String()), nil
}

// UnmarshalYAML implements custom YAML unmarshaling for Certificate.
func (cp *Certificate) UnmarshalYAML(value *yaml.Node) error {
	var text string
	if err := value.Decode(&text); err != nil {
		return errors.Wrap(err, "cannot decode yaml node")
	}
	return cp.UnmarshalText([]byte(text))
}

// MarshalYAML implements custom YAML marshaling for Certificate.
func (cp *Certificate) MarshalYAML() (interface{}, error) {
	return cp.Certificate.Subject.String(), nil
}
