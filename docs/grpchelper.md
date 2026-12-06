# gRPC Helpers (`pkg/grpchelper`)

The `grpchelper` package integrates TLS/mTLS configuration and automatic URI authorization into gRPC servers.

---

### Unary Interceptor Authorization Rules

The unary interceptor inspects the client's mutual TLS certificate and incoming metadata:

```mermaid
flowchart TD
    Call["Incoming Unary gRPC Call"] --> PingCheck{Method == 'Ping'?}
    PingCheck -->|Yes| Skip["Bypass URI Authorization"]
    PingCheck -->|No| TLSCheck{"TLS Peer Info Present?"}
    
    TLSCheck -->|No| RejectAuth["Reject: Codes.Unauthenticated"]
    TLSCheck -->|Yes| CertCheck{"Peer Certificate Present?"}
    
    CertCheck -->|No| RejectAuth
    CertCheck -->|Yes| URICheck{"Client URIs contain '*' or 'grpc:<domain>.<package>'?"}
    
    URICheck -->|No| RejectPerm["Reject: Codes.PermissionDenied"]
    URICheck -->|Yes| ExtractDomain["Extract Domain from ':authority' (subdomain)"]
    
    Skip --> ExtractDomain
    ExtractDomain --> SetMeta["Set 'domain' in Context Metadata"]
    SetMeta --> ExecHandler["Execute Service Handler"]
    ExecHandler --> Log["Structured Logging (Method, Domain, Duration, Error)"]
```

---

### Instantiating a Secure gRPC Server

```go
package main

import (
	"log"

	"github.com/je4/trustutil/v2/pkg/grpchelper"
	"github.com/je4/utils/v2/pkg/zLogger"
	"github.com/rs/zerolog"
	"os"
)

func main() {
	logger := zLogger.New(os.Stdout, zerolog.DebugLevel)

	// Authorized domains: "ub.unibas.ch", "internal.service"
	// If tlsConfig is nil, a default dev TLS server is created.
	server, err := grpchelper.NewServer(
		":50051",
		nil, // or custom *tls.Config
		[]string{"ub.unibas.ch", "internal.service"},
		logger,
	)
	if err != nil {
		log.Fatalf("failed to create gRPC server: %v", err)
	}

	// Register gRPC service implementations:
	// pb.RegisterMyServiceServer(server.Server, myImplementation)

	// Launch in background
	server.Startup()
	log.Printf("gRPC server listening on %s", server.GetAddr())

	// Graceful shutdown on termination
	// server.Shutdown()
}
```
