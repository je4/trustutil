# TLS & mTLS Utilities (`pkg/tlsutil`)

The `tlsutil` package simplifies building hardened, production-ready TLS/mTLS configurations and provides dynamic zero-downtime certificate rotation via `CertExchanger`.

---

### Features

- **Strict Server TLS / Mutual TLS:** Configures client authentication (`tls.RequireAndVerifyClientCert`) against custom CA certificate pools.
- **URI Subject Alternative Name (SAN) Peer Verification:** Enforces that connecting peers present specific URI SANs (e.g. `grpc:service-a`).
- **Dynamic Hot-Reloading (`CertExchanger`):** Replaces static certificate slices with dynamic `GetCertificate` / `GetClientCertificate` functions updated asynchronously over Go channels.
- **Zero-Config Development Servers:** `CreateDefaultServerTLSConfig` quickly bootstraps local development TLS servers.

---

### TLS Handshake and Dynamic Exchanger Flow

```mermaid
sequenceDiagram
    autonumber
    participant App as Application / Rotation Worker
    participant Channel as chan *tls.Certificate
    participant Exchanger as certExchanger
    participant TLS as Server tls.Config
    participant Client as Remote TLS Client

    Note over App,Exchanger: Initialization
    App->>TLS: CreateServerTLSConfig(initialCert, true, uris, caPool, minVer, maxVer)
    App->>Exchanger: UpgradeTLSConfigServerExchanger(tlsConfig, certChannel, logger)
    
    Note over Client,TLS: Inbound Connection 1
    Client->>TLS: ClientHello
    TLS->>Exchanger: GetCertificate(ClientHelloInfo)
    Exchanger-->>TLS: initialCert
    TLS-->>Client: Handshake with initialCert

    Note over App,Exchanger: Asynchronous Hot-Reload
    App->>Channel: Send newCert
    Channel->>Exchanger: Receive & Update internal pointer (RWMutex)

    Note over Client,TLS: Inbound Connection 2
    Client->>TLS: ClientHello
    TLS->>Exchanger: GetCertificate(ClientHelloInfo)
    Exchanger-->>TLS: newCert (Updated!)
    TLS-->>Client: Handshake with newCert
```

---

### Server mTLS Setup with URI Verification

```go
package main

import (
	"crypto/tls"
	"crypto/x509"
	"log"
	"net/http"

	"github.com/je4/trustutil/v2/pkg/tlsutil"
)

func main() {
	serverCert, err := tls.LoadX509KeyPair("server.crt", "server.key")
	if err != nil {
		log.Fatal(err)
	}

	caPool := x509.NewCertPool()
	// caPool.AppendCertsFromPEM(caBytes)

	// Enforce mTLS and require clients to have the URI SAN "grpc:data.indexer.v1"
	tlsConfig, err := tlsutil.CreateServerTLSConfig(
		serverCert,
		true, // mutual TLS
		[]string{"grpc:data.indexer.v1"},
		caPool,
		tls.VersionTLS13,
		tls.VersionTLS13,
	)
	if err != nil {
		log.Fatal(err)
	}

	server := &http.Server{
		Addr:      ":8443",
		TLSConfig: tlsConfig,
	}
	log.Fatal(server.ListenAndServeTLS("", ""))
}
```

---

### Client mTLS Setup

```go
clientCert, err := tls.LoadX509KeyPair("client.crt", "client.key")
if err != nil {
	log.Fatal(err)
}

clientTLSConfig, err := tlsutil.CreateClientMTLSConfig(
	clientCert,
	caPool,
	tls.VersionTLS12,
	tls.VersionTLS13,
)
```
