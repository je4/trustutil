package certutil

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"emperror.dev/errors"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"time"
)

// generateSerialNumber creates a cryptographically secure random 128-bit serial number for X.509 certificates.
func generateSerialNumber() (*big.Int, error) {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, errors.Wrap(err, "cannot generate random serial number")
	}
	return serialNumber, nil
}

func getSerial() *big.Int {
	serial, err := generateSerialNumber()
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}
	return serial
}

// CertificateRequest defines the parameters for issuing an X.509 client, server, or dual-purpose certificate.
type CertificateRequest struct {
	// Subject specifies the Distinguished Name (DN) information for the certificate.
	Subject pkix.Name
	// KeyType specifies the cryptographic algorithm and key size for generating the certificate's key pair.
	KeyType KeyType
	// Duration defines how long the certificate remains valid starting from NotBefore. Defaults to DefaultDuration if zero.
	Duration time.Duration
	// IsServer marks the certificate as valid for TLS Server Authentication (ExtKeyUsageServerAuth).
	IsServer bool
	// IsClient marks the certificate as valid for TLS Client Authentication (ExtKeyUsageClientAuth).
	IsClient bool
	// IPAddresses is a list of IP Subject Alternative Names (SANs) for server verification.
	IPAddresses []net.IP
	// DNSNames is a list of DNS Subject Alternative Names (SANs) for server verification.
	DNSNames []string
	// Email is a list of email SANs included in the certificate.
	Email []string
	// URIs is a list of URI SANs (e.g., "grpc:my-service" or "spiffe://...") included in the certificate.
	URIs []string
	// NotBefore specifies the activation timestamp. If zero, time.Now().UTC() is used.
	NotBefore time.Time
	// SubjectKeyId specifies an explicit Subject Key Identifier. If empty, a default identifier is provided.
	SubjectKeyId []byte
}

// Validate checks whether the CertificateRequest has valid roles (client/server), key type, and SANs.
func (r CertificateRequest) Validate() error {
	if !r.IsClient && !r.IsServer {
		return errors.New("client and/or server must be true")
	}
	if r.KeyType == "" {
		return errors.New("keyType is required")
	}
	if r.IsServer && len(r.IPAddresses) == 0 && len(r.DNSNames) == 0 {
		return errors.New("IP address and/or DNS name is required")
	}
	return nil
}

// CreateCertificateWithRequest creates and signs a new X.509 certificate and private key using the given CA certificate,
// CA private key, and CertificateRequest specification.
// Returns the PEM-encoded certificate and PEM-encoded PKCS#8 private key.
func CreateCertificateWithRequest(ca *x509.Certificate, caPrivKey any, req CertificateRequest) (certPEM []byte, certPrivKeyPEM []byte, err error) {
	if err := req.Validate(); err != nil {
		return nil, nil, err
	}
	if ca == nil {
		return nil, nil, errors.New("ca certificate is required")
	}
	if caPrivKey == nil {
		return nil, nil, errors.New("ca private key is required")
	}

	notBefore := req.NotBefore
	if notBefore.IsZero() {
		notBefore = time.Now().UTC()
	}
	duration := req.Duration
	if duration <= 0 {
		duration = DefaultDuration
	}

	subjectKeyId := req.SubjectKeyId
	if len(subjectKeyId) == 0 {
		subjectKeyId = []byte{1, 2, 3, 4, 6}
	}

	serialNumber, err := generateSerialNumber()
	if err != nil {
		return nil, nil, err
	}

	cert := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      req.Subject,
		IPAddresses:  req.IPAddresses,
		DNSNames:     req.DNSNames,
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(duration),
		SubjectKeyId: subjectKeyId,
		ExtKeyUsage:  []x509.ExtKeyUsage{},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if req.IsClient {
		cert.ExtKeyUsage = append(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	if req.IsServer {
		cert.ExtKeyUsage = append(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	}
	cert.EmailAddresses = req.Email
	for _, u := range req.URIs {
		_u, err := url.Parse(u)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "cannot parse URI %s", u)
		}
		cert.URIs = append(cert.URIs, _u)
	}

	certPubKey, certPrivKey, err := GenerateKey(req.KeyType)
	if err != nil {
		return nil, nil, errors.Wrap(err, "cannot generate private key")
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, cert, ca, certPubKey, caPrivKey)
	if err != nil {
		return nil, nil, errors.Wrap(err, "cannot create certificate")
	}

	certPEMBuffer := new(bytes.Buffer)
	if err := pem.Encode(certPEMBuffer, &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certBytes,
	}); err != nil {
		return nil, nil, errors.Wrap(err, "cannot encode certificate")
	}
	certPEM = certPEMBuffer.Bytes()

	certPrivKeyPEMBytes, err := x509.MarshalPKCS8PrivateKey(certPrivKey)
	if err != nil {
		return nil, nil, errors.Wrap(err, "cannot marshal private key")
	}
	certPrivKeyPEMBuffer := new(bytes.Buffer)
	if err := pem.Encode(certPrivKeyPEMBuffer, &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: certPrivKeyPEMBytes,
	}); err != nil {
		return nil, nil, errors.Wrap(err, "cannot encode private key")
	}
	certPrivKeyPEM = certPrivKeyPEMBuffer.Bytes()

	return
}

// CreateCertificate creates and signs an X.509 certificate and private key using explicit arguments.
// This function wraps CreateCertificateWithRequest for backwards compatibility.
func CreateCertificate(client, server bool, duration time.Duration, ca *x509.Certificate, caPrivKey any, ips []net.IP, dnsNames []string, email, uri []string, name *pkix.Name, keyType KeyType) (certPEM []byte, certPrivKeyPEM []byte, err error) {
	if name == nil {
		return nil, nil, errors.New("name is required")
	}
	req := CertificateRequest{
		Subject:     *name,
		KeyType:     keyType,
		Duration:    duration,
		IsServer:    server,
		IsClient:    client,
		IPAddresses: ips,
		DNSNames:    dnsNames,
		Email:       email,
		URIs:        uri,
	}
	return CreateCertificateWithRequest(ca, caPrivKey, req)
}
