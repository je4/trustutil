package certutil

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNormalizeKeyType(t *testing.T) {
	tests := []struct {
		input    KeyType
		expected KeyType
		wantErr  bool
	}{
		{ED25519, ED25519, false},
		{"ed25519", ED25519, false},
		{ECDSAP224, ECDSAP224, false},
		{"ecdsa-p224", ECDSAP224, false},
		{"ecdsaP224", ECDSAP224, false},
		{"ecdsa_p224", ECDSAP224, false},
		{"ecdsa p224", ECDSAP224, false},
		{"p-224", ECDSAP224, false},
		{"p224", ECDSAP224, false},
		{ECDSAP256, ECDSAP256, false},
		{"ecdsa-p256", ECDSAP256, false},
		{"ecdsaP256", ECDSAP256, false},
		{"ecdsa_p256", ECDSAP256, false},
		{"ecdsa p256", ECDSAP256, false},
		{"p-256", ECDSAP256, false},
		{"p256", ECDSAP256, false},
		{ECDSAP384, ECDSAP384, false},
		{"ecdsa-p384", ECDSAP384, false},
		{"ecdsaP384", ECDSAP384, false},
		{"ecdsa_p384", ECDSAP384, false},
		{"ecdsa p384", ECDSAP384, false},
		{"p-384", ECDSAP384, false},
		{"p384", ECDSAP384, false},
		{ECDSAP521, ECDSAP521, false},
		{"ecdsa-p521", ECDSAP521, false},
		{"ecdsaP521", ECDSAP521, false},
		{"ecdsa_p521", ECDSAP521, false},
		{"ecdsa p521", ECDSAP521, false},
		{"p-521", ECDSAP521, false},
		{"p521", ECDSAP521, false},
		{MLDSA44, MLDSA44, false},
		{"ml-dsa-44", MLDSA44, false},
		{"ml_dsa_44", MLDSA44, false},
		{"ml dsa 44", MLDSA44, false},
		{"mldsa-44", MLDSA44, false},
		{"mldsa44", MLDSA44, false},
		{MLDSA65, MLDSA65, false},
		{"ml-dsa-65", MLDSA65, false},
		{"ml_dsa_65", MLDSA65, false},
		{"ml dsa 65", MLDSA65, false},
		{"mldsa-65", MLDSA65, false},
		{"mldsa65", MLDSA65, false},
		{MLDSA87, MLDSA87, false},
		{"ml-dsa-87", MLDSA87, false},
		{"ml_dsa_87", MLDSA87, false},
		{"ml dsa 87", MLDSA87, false},
		{"mldsa-87", MLDSA87, false},
		{"mldsa87", MLDSA87, false},
		{"invalid", "", true},
	}

	for _, tt := range tests {
		t.Run(string(tt.input), func(t *testing.T) {
			res, err := NormalizeKeyType(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tt.input)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error for %s: %v", tt.input, err)
				}
				if res != tt.expected {
					t.Fatalf("expected %s, got %s", tt.expected, res)
				}
			}
		})
	}
}

func TestGenerateKeyAllTypes(t *testing.T) {
	for _, kt := range AllKeyTypes {
		t.Run(string(kt), func(t *testing.T) {
			pub, priv, err := GenerateKey(kt)
			if err != nil {
				t.Fatalf("GenerateKey failed for %s: %v", kt, err)
			}
			if pub == nil || priv == nil {
				t.Fatalf("pub or priv is nil for %s", kt)
			}
		})
	}

	t.Run("InvalidKeyType", func(t *testing.T) {
		_, _, err := GenerateKey("invalid-key-type")
		if err == nil {
			t.Fatal("expected error for invalid key type, got nil")
		}
	})
}

func TestCAAndCertificateCreation(t *testing.T) {
	caReq := CARequest{
		Subject:  DefaultSubject("Test Root CA"),
		KeyType:  ECDSAP256,
		Duration: time.Hour * 24 * 30,
	}
	caPEM, caKeyPEM, err := CreateCAWithRequest(caReq)
	if err != nil {
		t.Fatalf("CreateCAWithRequest failed: %v", err)
	}

	caCert, err := CertificateFromPEM(caPEM)
	if err != nil {
		t.Fatalf("CertificateFromPEM failed: %v", err)
	}
	if !caCert.IsCA {
		t.Fatal("expected IsCA to be true")
	}

	caPrivKey, err := ParsePrivateKey[*ecdsa.PrivateKey](caKeyPEM, nil)
	if err != nil {
		t.Fatalf("ParsePrivateKey failed: %v", err)
	}
	if caPrivKey == nil {
		t.Fatal("caPrivKey is nil")
	}

	// Test ParsePrivateKey type mismatch
	_, err = ParsePrivateKey[ed25519.PrivateKey](caKeyPEM, nil)
	if err == nil {
		t.Fatal("expected error parsing ecdsa key as ed25519, got nil")
	}

	// Create Server & Client Cert
	certReq := DefaultCertificateRequest("test.example.com")
	certReq.IsServer = true
	certReq.IsClient = true
	certReq.KeyType = ECDSAP384
	certReq.DNSNames = []string{"test.example.com"}
	certReq.IPAddresses = []net.IP{net.ParseIP("192.168.1.1")}
	certReq.URIs = []string{"https://test.example.com/api"}

	certPEM, keyPEM, err := CreateCertificateWithRequest(caCert, caPrivKey, certReq)
	if err != nil {
		t.Fatalf("CreateCertificateWithRequest failed: %v", err)
	}

	cert, err := CertificateFromPEM(certPEM)
	if err != nil {
		t.Fatalf("CertificateFromPEM failed: %v", err)
	}
	if cert.Subject.CommonName != "test.example.com" {
		t.Fatalf("unexpected CN: %s", cert.Subject.CommonName)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "https://test.example.com/api" {
		t.Fatalf("unexpected URIs: %v", cert.URIs)
	}

	ecKey, err := ParsePrivateKey[*ecdsa.PrivateKey](keyPEM, nil)
	if err != nil {
		t.Fatalf("ParsePrivateKey[*ecdsa.PrivateKey] failed: %v", err)
	}
	if ecKey == nil {
		t.Fatal("ecKey is nil")
	}

	// Verify certificate signed by CA
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	opts := x509.VerifyOptions{
		Roots:     roots,
		DNSName:   "test.example.com",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if _, err := cert.Verify(opts); err != nil {
		t.Fatalf("cert verification failed: %v", err)
	}
}

func TestCertificateRequestValidation(t *testing.T) {
	req := CertificateRequest{
		Subject: DefaultSubject("test"),
		KeyType: ECDSAP256,
	}
	if err := req.Validate(); err == nil {
		t.Fatal("expected error when neither client nor server is set")
	}

	req.IsServer = true
	if err := req.Validate(); err == nil {
		t.Fatal("expected error for server cert without IP or DNS")
	}

	req.DNSNames = []string{"localhost"}
	if err := req.Validate(); err != nil {
		t.Fatalf("expected valid request, got: %v", err)
	}
}

func TestEncryptedPrivateKey(t *testing.T) {
	_, priv, err := GenerateKey(ECDSAP384)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	caReq := CARequest{
		Subject:  DefaultSubject("Enc CA"),
		KeyType:  ECDSAP384,
		Duration: time.Hour,
	}
	_, caKeyPEM, err := CreateCAWithRequest(caReq)
	if err != nil {
		t.Fatalf("CreateCA failed: %v", err)
	}

	password := []byte("secret-pass-123")
	encPEM, err := EncryptPrivateKey(caKeyPEM, password)
	if err != nil {
		t.Fatalf("EncryptPrivateKey failed: %v", err)
	}

	// Decrypt via KeyFromPEM with password
	decKey, err := KeyFromPEM(encPEM, password)
	if err != nil {
		t.Fatalf("KeyFromPEM with password failed: %v", err)
	}
	if decKey == nil {
		t.Fatal("decrypted key is nil")
	}

	// Try with wrong password
	_, err = KeyFromPEM(encPEM, []byte("wrong-pass"))
	if err == nil {
		t.Fatal("expected error with wrong password, got nil")
	}

	// Try without password
	_, err = KeyFromPEM(encPEM, nil)
	if err == nil {
		t.Fatal("expected error without password, got nil")
	}
	_ = priv
}

func TestGeneratePassword(t *testing.T) {
	for _, length := range []int{4, 8, 16, 32, 64} {
		p, err := GeneratePassword(length)
		if err != nil {
			t.Fatalf("GeneratePassword(%d) failed: %v", length, err)
		}
		if len(p) != length {
			t.Fatalf("expected length %d, got %d", length, len(p))
		}
		// Check that it contains characters
		if strings.TrimSpace(p) == "" {
			t.Fatalf("generated empty password")
		}
	}

	_, err := GeneratePassword(3)
	if err == nil {
		t.Fatal("expected error for length < 4, got nil")
	}
}

func TestED25519KeyParsing(t *testing.T) {
	caReq := CARequest{
		Subject:  DefaultSubject("ED25519 CA"),
		KeyType:  ED25519,
		Duration: time.Hour * 24,
	}
	_, caKeyPEM, err := CreateCAWithRequest(caReq)
	if err != nil {
		t.Fatalf("CreateCAWithRequest failed: %v", err)
	}

	edKey, err := ParsePrivateKey[ed25519.PrivateKey](caKeyPEM, nil)
	if err != nil {
		t.Fatalf("ParsePrivateKey[ed25519.PrivateKey] failed: %v", err)
	}
	if len(edKey) != ed25519.PrivateKeySize {
		t.Fatalf("expected ed25519 key size %d, got %d", ed25519.PrivateKeySize, len(edKey))
	}
}

func TestMLDSAKeyParsingAndCert(t *testing.T) {
	for _, kt := range []KeyType{MLDSA44, MLDSA65, MLDSA87} {
		t.Run(string(kt), func(t *testing.T) {
			caReq := CARequest{
				Subject:  DefaultSubject("ML-DSA Root CA " + string(kt)),
				KeyType:  kt,
				Duration: time.Hour * 24 * 30,
			}
			caPEM, caKeyPEM, err := CreateCAWithRequest(caReq)
			if err != nil {
				t.Fatalf("CreateCAWithRequest failed for %s: %v", kt, err)
			}

			caCert, err := CertificateFromPEM(caPEM)
			if err != nil {
				t.Fatalf("CertificateFromPEM failed: %v", err)
			}

			mldsaKey, err := ParsePrivateKey[*mldsa.PrivateKey](caKeyPEM, nil)
			if err != nil {
				t.Fatalf("ParsePrivateKey[*mldsa.PrivateKey] failed for %s: %v", kt, err)
			}
			if mldsaKey == nil {
				t.Fatalf("mldsaKey is nil for %s", kt)
			}

			// Issue a certificate signed with ML-DSA CA
			certReq := DefaultCertificateRequest("mldsa-server.local")
			certReq.KeyType = ECDSAP256
			certPEM, _, err := CreateCertificateWithRequest(caCert, mldsaKey, certReq)
			if err != nil {
				t.Fatalf("CreateCertificateWithRequest with ML-DSA CA failed: %v", err)
			}

			cert, err := CertificateFromPEM(certPEM)
			if err != nil {
				t.Fatalf("CertificateFromPEM failed: %v", err)
			}

			roots := x509.NewCertPool()
			roots.AddCert(caCert)
			opts := x509.VerifyOptions{
				Roots:   roots,
				DNSName: "localhost",
			}
			if _, err := cert.Verify(opts); err != nil {
				t.Fatalf("cert verification failed for ML-DSA CA signed cert: %v", err)
			}
		})
	}
}

func TestExportedHelpers(t *testing.T) {
	// Test CreateCA wrapper
	subject := DefaultSubject("Legacy CA")
	caPEM, keyPEM, err := CreateCA(time.Hour*24, &subject, DefaultKeyType)
	if err != nil {
		t.Fatalf("CreateCA failed: %v", err)
	}
	if len(caPEM) == 0 || len(keyPEM) == 0 {
		t.Fatal("empty PEM returned from CreateCA")
	}

	// Test PEMKeyType
	pub, priv, err := GenerateKey(ECDSAP256)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	kt := PEMKeyType(priv)
	if kt != "EC PRIVATE KEY" {
		t.Fatalf("expected EC PRIVATE KEY, got %s", kt)
	}
	_ = priv
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey failed: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubDER,
	})
	parsedPub, err := ParsePublicKey[*ecdsa.PublicKey](pubPEM)
	if err != nil {
		t.Fatalf("ParsePublicKey failed: %v", err)
	}
	if parsedPub == nil {
		t.Fatal("parsedPub is nil")
	}

	// Test AddDefaultDNSNames
	origDNS := slices.Clone(DefaultDNSNames)
	defer func() {
		DefaultDNSNames = origDNS
	}()
	AddDefaultDNSNames("custom.domain")
	if !slices.Contains(DefaultDNSNames, "custom.domain") {
		t.Fatalf("expected DefaultDNSNames to contain custom.domain, got %v", DefaultDNSNames)
	}

	// Test OverrideDefaultURIs
	origURIs := slices.Clone(DefaultURIs)
	defer func() {
		DefaultURIs = origURIs
	}()
	OverrideDefaultURIs("https://custom")
	if len(DefaultURIs) != 1 || DefaultURIs[0] != "https://custom" {
		t.Fatalf("expected custom URIs, got %v", DefaultURIs)
	}
}
