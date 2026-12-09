package config

import (
	"crypto/x509"
	"encoding"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	"emperror.dev/errors"
	"github.com/BurntSushi/toml"
	"go.ub.unibas.ch/config/pkg/types"
	"gopkg.in/yaml.v3"
)

// Certificate wraps an [*x509.Certificate] and its corresponding private key.
// It provides multi-format deserialization from raw PEM strings, environment variables (%%VAR%%),
// or file paths (via [types.FullPath]), adhering to the go.ub.unibas.ch/config types ecosystem.
type Certificate struct {
	*x509.Certificate
	// Key contains the parsed private key (such as *ecdsa.PrivateKey, ed25519.PrivateKey,
	// *mldsa.PrivateKey, or other crypto.PrivateKey types) if present in the decoded PEM data.
	Key any
}

// String returns the subject string representation of the certificate.
func (cp Certificate) String() string {
	if cp.Certificate == nil {
		return ""
	}
	return cp.Certificate.Subject.String()
}

// MarshalText implements the encoding.TextMarshaler interface.
func (cp Certificate) MarshalText() ([]byte, error) {
	if cp.Certificate == nil {
		return []byte(""), nil
	}
	return []byte(cp.Certificate.Subject.String()), nil
}

// UnmarshalText decodes a Certificate from text input.
// The text can be an environment variable reference (%%VAR%%), a direct PEM string, or a file path containing PEM data.
func (cp *Certificate) UnmarshalText(text []byte) error {
	var pe types.EnvString
	if err := pe.UnmarshalText(text); err != nil {
		return errors.Wrap(err, "cannot unmarshal certificate string")
	}
	pemString := strings.TrimSpace(string(pe))
	if !strings.HasPrefix(pemString, "-----BEGIN CERTIFICATE-----") {
		resolved, err := types.FullPath(pemString)
		if err != nil {
			return errors.Wrapf(err, "cannot resolve full path for %q", pemString)
		}
		fi, err := os.Stat(resolved)
		if err != nil {
			if os.IsNotExist(err) {
				return errors.Errorf("'%s' not a certificate", pemString)
			}
			return errors.Wrapf(err, "cannot stat file %s", pemString)
		}
		if fi.IsDir() {
			return errors.Errorf("file %s is a directory", pemString)
		}
		data, err := os.ReadFile(resolved)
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
		case "PRIVATE KEY", "EC PRIVATE KEY":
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

// MarshalYAML implements the yaml.Marshaler interface.
func (cp Certificate) MarshalYAML() (any, error) {
	if cp.Certificate == nil {
		return "", nil
	}
	return cp.Certificate.Subject.String(), nil
}

// UnmarshalYAML implements the yaml.Unmarshaler interface.
func (cp *Certificate) UnmarshalYAML(value *yaml.Node) error {
	var text string
	if err := value.Decode(&text); err != nil {
		return errors.Wrap(err, "cannot decode yaml node")
	}
	return cp.UnmarshalText([]byte(text))
}

// MarshalTOML implements the toml.Marshaler interface.
func (cp Certificate) MarshalTOML() ([]byte, error) {
	if cp.Certificate == nil {
		return []byte(`""`), nil
	}
	return []byte(fmt.Sprintf("%q", cp.Certificate.Subject.String())), nil
}

// UnmarshalTOML implements the toml.Unmarshaler interface.
func (cp *Certificate) UnmarshalTOML(a any) error {
	if text, ok := a.(string); ok {
		return cp.UnmarshalText([]byte(text))
	}
	return errors.Errorf("expected string for Certificate, got %T", a)
}

// MarshalJSON implements the json.Marshaler interface.
func (cp Certificate) MarshalJSON() ([]byte, error) {
	if cp.Certificate == nil {
		return json.Marshal("")
	}
	return json.Marshal(cp.Certificate.Subject.String())
}

// UnmarshalJSON implements the json.Unmarshaler interface.
func (cp *Certificate) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return errors.Wrap(err, "cannot unmarshal Certificate from JSON")
	}
	return cp.UnmarshalText([]byte(text))
}

// Compile-time interface compliance checks.
var (
	_ fmt.Stringer             = (*Certificate)(nil)
	_ fmt.Stringer             = Certificate{}
	_ encoding.TextMarshaler   = (*Certificate)(nil)
	_ encoding.TextMarshaler   = Certificate{}
	_ encoding.TextUnmarshaler = (*Certificate)(nil)
	_ yaml.Marshaler           = (*Certificate)(nil)
	_ yaml.Marshaler           = Certificate{}
	_ yaml.Unmarshaler         = (*Certificate)(nil)
	_ toml.Marshaler           = (*Certificate)(nil)
	_ toml.Marshaler           = Certificate{}
	_ toml.Unmarshaler         = (*Certificate)(nil)
	_ json.Marshaler           = (*Certificate)(nil)
	_ json.Marshaler           = Certificate{}
	_ json.Unmarshaler         = (*Certificate)(nil)
)
