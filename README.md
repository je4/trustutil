# trustutil

[![Go Reference](https://pkg.go.dev/badge/github.com/je4/trustutil/v2.svg)](https://pkg.go.dev/github.com/je4/trustutil/v2)
[![Go Report Card](https://goreportcard.com/badge/github.com/je4/trustutil/v2)](https://goreportcard.com/report/github.com/je4/trustutil/v2)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`trustutil` is a Go library providing cryptographic utilities, X.509 Certificate Authority and certificate management, post-quantum ML-DSA key support (NIST FIPS 204), mutual TLS (mTLS) configuration, runtime dynamic certificate hot-reloading, and secure gRPC server infrastructure.

---

## Architecture Overview

```mermaid
graph TD
    subgraph TrustUtil["trustutil v2"]
        direction TB
        CertUtil["<b>pkg/certutil</b><br/>• CA & Certificate Creation<br/>• Post-Quantum ML-DSA Keys (FIPS 204)<br/>• ECDSA / Ed25519<br/>• Generic Typed PEM Parsers<br/>• PKCS#8 AES-256 Encryption"]
        TLSUtil["<b>pkg/tlsutil</b><br/>• Server & Client mTLS Config<br/>• Dynamic CertExchanger (Hot-Reload)<br/>• URI Peer SAN Validation<br/>• Default Dev TLS Config"]
        GRPCHelper["<b>pkg/grpchelper</b><br/>• Secure gRPC Server<br/>• Unary Interceptor<br/>• URI Method Authorization<br/>• Authority Domain Routing"]
        Config["<b>pkg/config</b><br/>• Certificate Deserialization<br/>• File / Env / PEM string support"]
    end

    CertUtil --> TLSUtil
    TLSUtil --> GRPCHelper
    Config --> CertUtil
```

---

## Key Features

- **Post-Quantum Cryptography:** Full support for NIST FIPS 204 ML-DSA signatures (`MLDSA44`, `MLDSA65`, `MLDSA87`) alongside `ECDSA` (P-224/P-256/P-384/P-521) and `Ed25519`.
- **Type-Safe Generic Parsers:** `ParsePrivateKey[T]` and `ParsePublicKey[T]` eliminate error-prone runtime type assertions.
- **Robust API Design:** Struct parameter patterns (`CARequest`, `CertificateRequest`) with explicit `Validate()` checks prevent misconfiguration.
- **Thread-Safe & Lock-Free:** Thread-safe default factories (`DefaultSubject()`, `DefaultCertificateRequest()`) and RFC 5280-compliant 128-bit random serial numbers without global mutex contention.
- **Zero-Downtime Certificate Rotation:** `CertExchanger` enables asynchronous hot-reloading of server and client TLS certificates without restarting processes.
- **Unified Configuration Decoders:** `pkg/config` provides multi-format deserialization (YAML, TOML, JSON, Text) with environment variable expansion and automatic private key parsing, compatible with `go.ub.unibas.ch/config`.
- **gRPC Security & Authorization:** Plug-and-play gRPC server and interceptor with mTLS client verification and URI SAN method authorization.

---

## Detailed Documentation

| Guide | Description |
| :--- | :--- |
| [Architecture & Trust Model](docs/architecture.md) | Component architecture, certificate lifecycle, mTLS trust chain, and Mermaid sequence diagrams |
| [Certificate Utilities (`pkg/certutil`)](docs/certutil.md) | Key generation (including ML-DSA), CA creation, certificate issuance, generics, and encryption |
| [TLS & mTLS Utilities (`pkg/tlsutil`)](docs/tlsutil.md) | mTLS configuration, dynamic `CertExchanger` hot-reloading, and URI SAN peer verification |
| [gRPC Helpers (`pkg/grpchelper`)](docs/grpchelper.md) | gRPC server setup, unary interceptors, domain routing, and authorization flow |
| [Configuration (`pkg/config`)](docs/config.md) | Multi-format certificate unmarshaling (YAML/TOML/JSON), environment expansion, and path resolution |

---

## Quick Start

### 1. Generating a Post-Quantum CA & Server Certificate

```go
package main

import (
	"crypto/mldsa"
	"fmt"
	"net"
	"time"

	"github.com/je4/trustutil/v2/pkg/certutil"
)

func main() {
	// 1. Create a Post-Quantum Root CA (ML-DSA-65)
	caReq := certutil.CARequest{
		Subject:  certutil.DefaultSubject("Quantum Root CA"),
		KeyType:  certutil.MLDSA65,
		Duration: 365 * 24 * time.Hour * 10,
	}
	caCertPEM, caKeyPEM, err := certutil.CreateCAWithRequest(caReq)
	if err != nil {
		panic(err)
	}

	caCert, _ := certutil.CertificateFromPEM(caCertPEM)
	caPrivKey, _ := certutil.ParsePrivateKey[*mldsa.PrivateKey](caKeyPEM, nil)

	// 2. Issue a Server Certificate
	certReq := certutil.CertificateRequest{
		Subject:     certutil.DefaultSubject("service.local"),
		KeyType:     certutil.ECDSAP384,
		Duration:    365 * 24 * time.Hour,
		IsServer:    true,
		IsClient:    true,
		DNSNames:    []string{"service.local", "localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		URIs:        []string{"grpc:service.local.v1"},
	}
	certPEM, keyPEM, err := certutil.CreateCertificateWithRequest(caCert, caPrivKey, certReq)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Issued Certificate:\n%s\n", certPEM)
	_ = keyPEM
}
```

---

### 2. Zero-Downtime TLS Hot-Reloading

```go
package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"

	"github.com/je4/trustutil/v2/pkg/tlsutil"
	"github.com/je4/utils/v2/pkg/zLogger"
)

func main() {
	cert, _ := tls.LoadX509KeyPair("server.crt", "server.key")
	caPool := x509.NewCertPool()

	tlsConfig, _ := tlsutil.CreateServerTLSConfig(cert, false, nil, caPool, tls.VersionTLS13, tls.VersionTLS13)

	// Channel for hot-reloading certificates at runtime
	certChannel := make(chan *tls.Certificate)
	tlsutil.UpgradeTLSConfigServerExchanger(tlsConfig, certChannel, zLogger.Nil())

	server := &http.Server{
		Addr:      ":8443",
		TLSConfig: tlsConfig,
	}
	go server.ListenAndServeTLS("", "")

	// Asynchronously update certificate whenever renewed:
	// newCert, _ := tls.LoadX509KeyPair("new_server.crt", "new_server.key")
	// certChannel <- &newCert
}
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
