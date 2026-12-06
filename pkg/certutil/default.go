package certutil

import (
	"crypto/x509/pkix"
	_ "embed"
	"net"
	"slices"
	"time"
)

// DefaultCACrt contains the embedded default development CA certificate in PEM format.
//
//go:embed dummyCA.crt
var DefaultCACrt []byte

// DefaultCAKey contains the embedded default development CA private key in PEM format.
//
//go:embed dummyCA.key
var DefaultCAKey []byte

// DefaultKeyType specifies the default cryptographic key type (ECDSAP384) used for certificate generation.
var DefaultKeyType KeyType = ECDSAP384

// DefaultName provides default PKIX name attributes for organization, country, locality, etc.
// Note: To avoid shared state mutations across goroutines, prefer using DefaultSubject().
var DefaultName = &pkix.Name{
	Organization:  []string{"University Library Basel"},
	Country:       []string{"CH"},
	Province:      []string{"Basel City"},
	Locality:      []string{"Basel"},
	StreetAddress: []string{"Schönbeinstrasse 18-20"},
	PostalCode:    []string{"4056"},
}

// DefaultSubject creates a new pkix.Name initialized with the default organization attributes
// and the specified CommonName, ensuring thread-safe subject creation.
func DefaultSubject(commonName string) pkix.Name {
	return pkix.Name{
		CommonName:    commonName,
		Organization:  []string{"University Library Basel"},
		Country:       []string{"CH"},
		Province:      []string{"Basel City"},
		Locality:      []string{"Basel"},
		StreetAddress: []string{"Schönbeinstrasse 18-20"},
		PostalCode:    []string{"4056"},
	}
}

// DefaultCertificateRequest constructs a CertificateRequest pre-populated with default settings
// (ECDSAP384 key type, default duration, localhost DNS and loopback IPs, wildcard URI)
// and the provided commonName.
func DefaultCertificateRequest(commonName string) CertificateRequest {
	return CertificateRequest{
		Subject:     DefaultSubject(commonName),
		KeyType:     DefaultKeyType,
		Duration:    DefaultDuration,
		IsServer:    true,
		DNSNames:    slices.Clone(DefaultDNSNames),
		IPAddresses: slices.Clone(DefaultIPAddresses),
		URIs:        slices.Clone(DefaultURIs),
	}
}

// DefaultDNSNames holds default DNS SAN entries (["localhost"]).
var DefaultDNSNames = []string{"localhost"}

// AddDefaultDNSNames appends and compacts unique DNS names into DefaultDNSNames.
func AddDefaultDNSNames(names ...string) {
	DefaultDNSNames = slices.Compact(append(DefaultDNSNames, names...))
}

// DefaultIPAddresses holds default IP SAN entries (127.0.0.1 and ::1).
var DefaultIPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}

// AddDefaultIPAddresses appends unique IP addresses into DefaultIPAddresses.
var AddDefaultIPAddresses = func(ips ...net.IP) {
	DefaultIPAddresses = slices.CompactFunc(append(DefaultIPAddresses, ips...), func(i1, i2 net.IP) bool {
		return i1.String() == i2.String()
	})
}

// DefaultDuration is the default certificate validity period (10 years).
var DefaultDuration = time.Hour * 24 * 365 * 10

// DefaultURIs contains default URI SANs (["*"]).
var DefaultURIs = []string{"*"}

// OverrideDefaultURIs replaces the DefaultURIs slice with the provided URIs.
func OverrideDefaultURIs(uris ...string) {
	DefaultURIs = []string{}
	DefaultURIs = slices.Compact(append(DefaultURIs, uris...))
}
