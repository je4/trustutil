package certutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"

	"emperror.dev/errors"
	"go.step.sm/crypto/pemutil"
)

// KeyType represents the algorithm and parameters used for asymmetric key generation.
type KeyType string

const (
	// ED25519 specifies an Ed25519 public/private key pair (RFC 8032).
	ED25519 KeyType = "ed25519"
	// ECDSAP224 specifies an ECDSA key pair using curve P-224.
	ECDSAP224 KeyType = "ecdsaP224"
	// ECDSAP256 specifies an ECDSA key pair using curve P-256 (secp256r1).
	ECDSAP256 KeyType = "ecdsaP256"
	// ECDSAP384 specifies an ECDSA key pair using curve P-384 (secp384r1).
	ECDSAP384 KeyType = "ecdsaP384"
	// ECDSAP521 specifies an ECDSA key pair using curve P-521 (secp521r1).
	ECDSAP521 KeyType = "ecdsaP521"
	// MLDSA44 specifies a post-quantum ML-DSA-44 key pair (NIST FIPS 204, Security Category 2).
	MLDSA44 KeyType = "mldsa44"
	// MLDSA65 specifies a post-quantum ML-DSA-65 key pair (NIST FIPS 204, Security Category 3).
	MLDSA65 KeyType = "mldsa65"
	// MLDSA87 specifies a post-quantum ML-DSA-87 key pair (NIST FIPS 204, Security Category 5).
	MLDSA87 KeyType = "mldsa87"
)

// AllKeyTypes contains all canonical KeyType constants.
var AllKeyTypes = []KeyType{
	ED25519,
	ECDSAP224,
	ECDSAP256,
	ECDSAP384,
	ECDSAP521,
	MLDSA44,
	MLDSA65,
	MLDSA87,
}

// NormalizeKeyType normalizes any recognized key type string into its canonical KeyType constant.
func NormalizeKeyType(keyType KeyType) (KeyType, error) {
	replacer := strings.NewReplacer("-", "", "_", "", " ", "")
	normalized := replacer.Replace(strings.ToLower(strings.TrimSpace(string(keyType))))
	switch normalized {
	case "ed25519":
		return ED25519, nil
	case "ecdsap224", "p224":
		return ECDSAP224, nil
	case "ecdsap256", "p256":
		return ECDSAP256, nil
	case "ecdsap384", "p384":
		return ECDSAP384, nil
	case "ecdsap521", "p521":
		return ECDSAP521, nil
	case "mldsa44":
		return MLDSA44, nil
	case "mldsa65":
		return MLDSA65, nil
	case "mldsa87":
		return MLDSA87, nil
	default:
		return "", errors.Errorf("unrecognized key type: %s", keyType)
	}
}

// publicKey extracts the public key from a supported private key instance (*ecdsa.PrivateKey, ed25519.PrivateKey, *mldsa.PrivateKey).
func publicKey(priv any) any {
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case ed25519.PrivateKey:
		return k.Public().(ed25519.PublicKey)
	case *mldsa.PrivateKey:
		return k.PublicKey()
	default:
		return nil
	}
}

// PEMKeyType returns the traditional PEM block type header for a given private key.
func PEMKeyType(priv any) string {
	switch priv.(type) {
	case *ecdsa.PrivateKey:
		return "EC PRIVATE KEY"
	case ed25519.PrivateKey, *mldsa.PrivateKey:
		return "PRIVATE KEY"
	default:
		return "UNKNOWN PRIVATE KEY"
	}
}

// GenerateKey generates a new public and private key pair matching the requested KeyType.
// Returns the public key (e.g. *ecdsa.PublicKey, ed25519.PublicKey, *mldsa.PublicKey)
// and private key (e.g. *ecdsa.PrivateKey, ed25519.PrivateKey, *mldsa.PrivateKey).
func GenerateKey(keyType KeyType) (pub any, priv any, err error) {
	normKeyType, err := NormalizeKeyType(keyType)
	if err != nil {
		return nil, nil, err
	}
	switch normKeyType {
	case ED25519:
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
	case ECDSAP224:
		priv, err = ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	case ECDSAP256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case ECDSAP384:
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case ECDSAP521:
		priv, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case MLDSA44:
		var privKey *mldsa.PrivateKey
		privKey, err = mldsa.GenerateKey(mldsa.MLDSA44())
		if err == nil {
			priv = privKey
			pub = privKey.PublicKey()
		}
	case MLDSA65:
		var privKey *mldsa.PrivateKey
		privKey, err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err == nil {
			priv = privKey
			pub = privKey.PublicKey()
		}
	case MLDSA87:
		var privKey *mldsa.PrivateKey
		privKey, err = mldsa.GenerateKey(mldsa.MLDSA87())
		if err == nil {
			priv = privKey
			pub = privKey.PublicKey()
		}
	default:
		return nil, nil, errors.Errorf("unrecognized key type: %s", keyType)
	}
	if err != nil {
		return nil, nil, errors.Wrapf(err, "cannot generate private key for %s", keyType)
	}
	if pub == nil {
		pub = publicKey(priv)
	}
	return
}

// EncryptPrivateKey encrypts a PEM-encoded private key using PKCS#8 and AES-256-CBC with the supplied password.
// Returns the encrypted PEM block.
func EncryptPrivateKey(data, password []byte) ([]byte, error) {
	key, err := pemutil.Parse(data)
	if err != nil {
		return nil, errors.Wrap(err, "cannot parse private key")
	}
	pkcs8Data, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errors.Wrap(err, "cannot marshal private key")
	}
	pemBlock, err := pemutil.EncryptPKCS8PrivateKey(rand.Reader, pkcs8Data, password, x509.PEMCipherAES256)
	if err != nil {
		return nil, errors.Wrap(err, "cannot encrypt private key")
	}
	caPrivKeyPEMBuffer := new(bytes.Buffer)
	if err := pem.Encode(caPrivKeyPEMBuffer, pemBlock); err != nil {
		return nil, errors.Wrapf(err, "cannot encode private key")
	}

	return caPrivKeyPEMBuffer.Bytes(), nil
}

// DecryptPrivateKey decrypts an encrypted PKCS#8 PEM private key using the supplied password.
// Returns the decrypted private key encoded in PKCS#8 PEM format.
func DecryptPrivateKey(data, password []byte) ([]byte, error) {
	pemBlock, _ := pem.Decode(data)
	if pemBlock == nil {
		return nil, errors.New("cannot decode PEM block")
	}
	if pemBlock.Type != "ENCRYPTED PRIVATE KEY" {
		return nil, errors.Errorf("invalid PEM block type: %s", pemBlock.Type)
	}
	data, err := pemutil.DecryptPKCS8PrivateKey(pemBlock.Bytes, password)
	if err != nil {
		return nil, errors.Wrap(err, "cannot decrypt private key")
	}
	privKeyPEMBuffer := new(bytes.Buffer)
	if err := pem.Encode(privKeyPEMBuffer, &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: data,
	}); err != nil {
		return nil, errors.Wrapf(err, "cannot encode private key")
	}
	return privKeyPEMBuffer.Bytes(), nil
}
