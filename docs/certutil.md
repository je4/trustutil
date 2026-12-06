# Certificate Utilities (`pkg/certutil`)

The `certutil` package provides primitives for generating asymmetric key pairs, managing Certificate Authorities (CAs), issuing X.509 certificates with SANs, PEM decoding with Go Generics, and PKCS#8 AES-256 key encryption.

---

### Supported Key Types & Post-Quantum Algorithms

`certutil.KeyType` supports traditional, modern elliptic, and NIST FIPS 204 post-quantum Module-Lattice-Based Digital Signature Algorithm (ML-DSA) keys:

| `KeyType` | Algorithm | Description / Standards |
| :--- | :--- | :--- |
| `ED25519` | Ed25519 | Edwards-curve Digital Signature Algorithm (RFC 8032) |
| `ECDSAP224` | ECDSA | Elliptic Curve P-224 |
| `ECDSAP256` | ECDSA | Elliptic Curve P-256 (secp256r1) |
| `ECDSAP384` | ECDSA | Elliptic Curve P-384 (secp384r1) — Default |
| `ECDSAP521` | ECDSA | Elliptic Curve P-521 (secp521r1) |
| `MLDSA44` | ML-DSA-44 | Post-Quantum Lattice Signature (NIST FIPS 204, Category 2) |
| `MLDSA65` | ML-DSA-65 | Post-Quantum Lattice Signature (NIST FIPS 204, Category 3) |
| `MLDSA87` | ML-DSA-87 | Post-Quantum Lattice Signature (NIST FIPS 204, Category 5) |

---

### Key Pair Generation Flow

```mermaid
flowchart TD
    Start(["GenerateKey(keyType)"]) --> Switch{KeyType Switch}
    Switch -->|"ED25519"| Ed["ed25519.GenerateKey()"]
    Switch -->|"ECDSAP224/256/384/521"| Ec["ecdsa.GenerateKey()"]
    Switch -->|"MLDSA44/65/87"| Ml["mldsa.GenerateKey() (FIPS 204)"]
    Switch -->|Unknown| Err["Return Error"]
    Ed --> Pub["Extract Public Key"]
    Ec --> Pub
    Ml --> Pub
    Pub --> Success(["Return pub, priv, nil"])
```

---

### Creating a Certificate Authority (CA)

```go
package main

import (
	"crypto/mldsa"
	"fmt"
	"time"

	"github.com/je4/trustutil/v2/pkg/certutil"
)

func main() {
	caReq := certutil.CARequest{
		Subject:   certutil.DefaultSubject("My Root CA"),
		KeyType:   certutil.MLDSA65, // Post-Quantum CA key
		Duration:  365 * 24 * time.Hour * 10,
	}

	caCertPEM, caKeyPEM, err := certutil.CreateCAWithRequest(caReq)
	if err != nil {
		panic(err)
	}

	// Parse with generic type safety
	caPrivKey, err := certutil.ParsePrivateKey[*mldsa.PrivateKey](caKeyPEM, nil)
	if err != nil {
		panic(err)
	}

	fmt.Printf("CA Certificate PEM:\n%s\n", caCertPEM)
	_ = caPrivKey
}
```

---

### Issuing Certificates (`CertificateRequest`)

`CertificateRequest` avoids error-prone multi-parameter functions by encapsulating configuration with validation:

```go
certReq := certutil.CertificateRequest{
	Subject:     certutil.DefaultSubject("api.example.com"),
	KeyType:     certutil.ECDSAP384,
	Duration:    365 * 24 * time.Hour,
	IsServer:    true,
	IsClient:    true,
	DNSNames:    []string{"api.example.com", "localhost"},
	IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.0.0.1")},
	URIs:        []string{"grpc:my-domain.api.v1", "https://api.example.com"},
}

certPEM, keyPEM, err := certutil.CreateCertificateWithRequest(caCert, caPrivKey, certReq)
if err != nil {
	log.Fatalf("failed to create certificate: %v", err)
}
```

---

### Generic PEM Parsers (`ParsePrivateKey[T]`, `ParsePublicKey[T]`)

Go generics eliminate runtime type-casting boilerplate and catch type mismatches at compile time:

```go
// ECDSA Key
ecdsaKey, err := certutil.ParsePrivateKey[*ecdsa.PrivateKey](keyPEM, password)

// Ed25519 Key
edKey, err := certutil.ParsePrivateKey[ed25519.PrivateKey](keyPEM, password)

// Post-Quantum ML-DSA Key
mldsaKey, err := certutil.ParsePrivateKey[*mldsa.PrivateKey](keyPEM, password)
```

---

### PKCS#8 Key Encryption & Decryption

Private keys can be securely encrypted in PKCS#8 format using AES-256-CBC:

```mermaid
flowchart LR
    RawKey["PEM Private Key"] --> Enc["certutil.EncryptPrivateKey(data, password)"]
    Enc --> EncKey["ENCRYPTED PRIVATE KEY (PKCS#8 + AES-256-CBC)"]
    EncKey --> Dec["certutil.DecryptPrivateKey(data, password)"]
    Dec --> RecKey["Decrypted PEM Private Key"]
```
