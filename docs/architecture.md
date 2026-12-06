# Architecture & Trust Model

`trustutil` provides modular cryptographic and transport security infrastructure for Go microservices, distributed systems, and gRPC endpoints. It focuses on type safety, post-quantum readiness (NIST FIPS 204 ML-DSA), mutual TLS (mTLS), and zero-downtime certificate rotation.

---

### Core Architecture Components

```mermaid
graph TD
    subgraph CertUtil["pkg/certutil"]
        CA["CA Creation<br/>CreateCAWithRequest"]
        Cert["Certificate Creation<br/>CreateCertificateWithRequest"]
        KeyGen["Key Generator<br/>ECDSA / Ed25519 / ML-DSA"]
        PEM["Generic PEM Helpers<br/>ParsePrivateKey[T], ParsePublicKey[T]"]
        Crypt["PKCS#8 Encryption<br/>AES-256-CBC"]
    end

    subgraph TLSUtil["pkg/tlsutil"]
        STLS["Server TLS Config<br/>CreateServerTLSConfig"]
        CTLS["Client mTLS Config<br/>CreateClientMTLSConfig"]
        Exchanger["Dynamic CertExchanger<br/>UpgradeTLSConfigServerExchanger"]
    end

    subgraph GRPCHelper["pkg/grpchelper"]
        Server["gRPC Server<br/>NewServer"]
        Interceptor["Unary Interceptor<br/>URI Authorization & Domain Metadata"]
    end

    subgraph Config["pkg/config"]
        CertConfig["Certificate Config Unmarshaler<br/>Env / File / Raw PEM"]
    end

    CA --> Cert
    KeyGen --> CA
    KeyGen --> Cert
    Cert --> STLS
    Cert --> CTLS
    STLS --> Server
    Exchanger -.->|Hot-Reload Channel| STLS
    Exchanger -.->|Hot-Reload Channel| CTLS
    Interceptor --> Server
    CertConfig --> Cert
```

---

### Certificate Issuance and Hierarchy

`trustutil` supports hierarchical X.509 certificate generation. A root or intermediate CA signs ephemeral or long-lived server/client certificates.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Service Operator
    participant KeyGen as certutil.GenerateKey
    participant CA as certutil.CreateCAWithRequest
    participant Cert as certutil.CreateCertificateWithRequest
    participant Storage as TLS / Vault Storage

    Admin->>KeyGen: Generate CA Key (e.g. ML-DSA-65 or ECDSA P-384)
    KeyGen-->>Admin: caPubKey, caPrivKey
    Admin->>CA: CreateCAWithRequest(CARequest{Subject, KeyType, Duration})
    CA-->>Admin: caPEM, caPrivKeyPEM (PKCS#8)

    Admin->>Cert: CreateCertificateWithRequest(caCert, caPrivKey, CertificateRequest{Subject, IsServer, IsClient, DNSNames, IPAddresses, URIs})
    Cert->>KeyGen: Generate Subject Key Pair
    KeyGen-->>Cert: certPubKey, certPrivKey
    Cert-->>Admin: certPEM, certPrivKeyPEM
    Admin->>Storage: Store / Transmit to Application
```

---

### Mutual TLS (mTLS) & URI Peer Authorization

When mutual TLS is enforced, servers verify client certificates against the trusted CA pool and optionally validate URI Subject Alternative Names (SANs) for fine-grained authorization.

```mermaid
sequenceDiagram
    autonumber
    participant Client as gRPC / HTTP Client
    participant Server as gRPC / HTTP Server (tlsutil)
    participant Interceptor as grpchelper.Interceptor
    participant Handler as Service Handler

    Client->>Server: TLS Handshake (Presents Client Certificate with URI SANs)
    Server->>Server: Validate Client Certificate against CA Root Pool
    alt Invalid Certificate / Chain
        Server-->>Client: TLS Alert: Handshake Failure
    else Valid Certificate
        Server-->>Client: TLS Session Established
    end

    Client->>Server: Unary gRPC Call (e.g. /my.service.v1.Service/DoWork)
    Server->>Interceptor: Invoke ServerInterceptor(ctx, req)
    Interceptor->>Interceptor: Extract Peer Certificate & URIs
    Interceptor->>Interceptor: Check if URI matches "grpc:<domain>.<service>" or "*"
    alt URI Mismatch
        Interceptor-->>Client: gRPC Error: PermissionDenied (Codes.PermissionDenied)
    else URI Authorized
        Interceptor->>Interceptor: Extract Domain from :authority header
        Interceptor->>Handler: Execute Handler with Domain in Context Metadata
        Handler-->>Client: gRPC Response
    end
```

---

### Dynamic Certificate Hot-Reloading (`CertExchanger`)

Services using `tlsutil.UpgradeTLSConfigServerExchanger` or `tlsutil.UpgradeTLSConfigClientExchanger` can replace certificates at runtime without restarting processes or breaking active connections.

```mermaid
sequenceDiagram
    autonumber
    participant Vault as Vault / Certificate Exchanger
    participant Channel as certChannel (chan *tls.Certificate)
    participant Exchanger as certExchanger (RWMutex)
    participant TLS as tls.Config.GetCertificate
    participant Peer as Connecting Peer

    Vault->>Channel: Send Updated tls.Certificate
    Channel->>Exchanger: Receive New Certificate
    Exchanger->>Exchanger: Lock & Update In-Memory Pointer
    Peer->>TLS: Initiate TLS Handshake
    TLS->>Exchanger: GetCertificate(ClientHelloInfo)
    Exchanger-->>TLS: Active Certificate Pointer (Instant Hot-Reload)
    TLS-->>Peer: Present New Certificate
```
