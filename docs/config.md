# Configuration Utilities (`pkg/config`)

The `config` package provides configuration models and decoders for certificates and cryptographic settings, fully compatible with the [`go.ub.unibas.ch/config`](https://github.com/ub-unibas/config) ecosystem.

---

### Features

- **Multi-Format Serialization & Deserialization:** Seamlessly unmarshals and marshals across YAML (`gopkg.in/yaml.v3`), TOML (`github.com/BurntSushi/toml`), JSON (`encoding/json/v2`), and Go standard `encoding.TextMarshaler` / `encoding.TextUnmarshaler`.
- **Flexible Input Sources:**
  - **Inlined PEM Strings:** Direct raw PEM blocks (starting with `-----BEGIN CERTIFICATE-----`).
  - **Environment Variables:** Automatic placeholder expansion using `%%ENV_VAR%%` syntax via `types.EnvString`.
  - **File Paths:** Dynamic path resolution via `types.FullPath` supporting relative paths, base path context, and path environment substitution.
- **Automatic Private Key Extraction:** Decodes bundled private keys (ECDSA, Ed25519, or post-quantum ML-DSA via PKCS#8) and exposes them on the `Certificate.Key` field.
- **Safe Subject Representation:** `String()` and marshaling implementations output the certificate's subject Common Name / DN, preventing accidental leakage of private keys during serialization or logging.
- **Compile-Time Interface Compliance:** Verified against standard Go and external encoding interfaces.

---

### Resolution and Decoding Flow

```mermaid
flowchart TD
    Input["Input Data (YAML / TOML / JSON / Text)"] --> Env["Expand Environment Variables (types.EnvString)"]
    Env --> Check{"Starts with<br/>'-----BEGIN CERTIFICATE-----'?"}
    
    Check -->|Yes| PEM["Decode PEM Blocks"]
    Check -->|No| Path["Resolve Full Path (types.FullPath)"]
    
    Path --> ReadFile["Read Certificate File (os.ReadFile)"]
    ReadFile --> PEM
    
    PEM --> Loop{"Iterate PEM Blocks"}
    Loop -->|"CERTIFICATE"| ParseCert["x509.ParseCertificate"]
    Loop -->|"PRIVATE KEY / EC PRIVATE KEY"| ParseKey["Parse Private Key<br/>(EC or PKCS#8)"]
    
    ParseCert --> AssignCert["Certificate.Certificate = *x509.Certificate"]
    ParseKey --> AssignKey["Certificate.Key = crypto.PrivateKey"]
    
    AssignCert --> Done(["Ready Certificate Struct"])
    AssignKey --> Done
```

---

### Data Model

```go
type Certificate struct {
    *x509.Certificate
    // Key contains the parsed private key (e.g. *ecdsa.PrivateKey, ed25519.PrivateKey, *mldsa.PrivateKey)
    Key any
}
```

The embedded `*x509.Certificate` provides direct access to all standard X.509 fields (e.g. `Subject`, `Issuer`, `DNSNames`, `IPAddresses`, `NotAfter`, `NotBefore`), while `Key` holds the associated private key when provided in the same PEM payload or file.

---

### Usage Examples

#### 1. Configuration Struct Definition

```go
package main

import (
    "go.ub.unibas.ch/config/pkg/types"
    trustconfig "github.com/je4/trustutil/v2/pkg/config"
)

type ServerConfig struct {
    Host        string                  `yaml:"host" toml:"host" json:"host"`
    Port        int                     `yaml:"port" toml:"port" json:"port"`
    TLSCert     trustconfig.Certificate `yaml:"tls_cert" toml:"tls_cert" json:"tls_cert"`
    LogLevel    types.LogLevel          `yaml:"log_level" toml:"log_level" json:"log_level"`
}
```

---

#### 2. Configuration Formats

##### YAML (`config.yaml`)

```yaml
host: "0.0.0.0"
port: 8443
# Reference a local certificate file (resolved relative to config directory or working directory):
tls_cert: "certificates/server.cert.pem"

# Or reference via environment variable:
# tls_cert: "%%SERVER_CERT_PATH%%"

# Or embed an inlined PEM string directly:
# tls_cert: |
#   -----BEGIN CERTIFICATE-----
#   MIIB...
#   -----END CERTIFICATE-----
#   -----BEGIN PRIVATE KEY-----
#   MIGH...
#   -----END PRIVATE KEY-----
```

##### TOML (`config.toml`)

```toml
host = "0.0.0.0"
port = 8443
tls_cert = "certificates/server.cert.pem"
```

##### JSON (`config.json`)

```json
{
  "host": "0.0.0.0",
  "port": 8443,
  "tls_cert": "certificates/server.cert.pem"
}
```

---

#### 3. Loading and Using Certificates

```go
package main

import (
    "crypto/ecdsa"
    "fmt"
    "log"
    "os"

    "github.com/BurntSushi/toml"
    trustconfig "github.com/je4/trustutil/v2/pkg/config"
)

type Config struct {
    Cert trustconfig.Certificate `toml:"cert"`
}

func main() {
    tomlData := `cert = "certificates/ca.cert.pem"`
    
    var conf Config
    if _, err := toml.Decode(tomlData, &conf); err != nil {
        log.Fatalf("failed to decode configuration: %v", err)
    }

    // Direct access to standard *x509.Certificate fields:
    fmt.Printf("Subject: %s\n", conf.Cert.Subject)
    fmt.Printf("Expires: %s\n", conf.Cert.NotAfter)

    // Access the private key (if present):
    if privKey, ok := conf.Cert.Key.(*ecdsa.PrivateKey); ok {
        fmt.Println("Loaded ECDSA private key successfully")
        _ = privKey
    }
}
```

---

### Marshaling Behavior

When marshaling a `Certificate` back to text, YAML, TOML, or JSON:
- If `Certificate.Certificate` is non-nil, it serializes as the certificate's subject DN string (e.g., `"CN=my-service,O=University of Basel"`).
- If nil, it serializes as an empty string `""` (or `null`/`""` in JSON).
- Private key material is never leaked during marshaling.
