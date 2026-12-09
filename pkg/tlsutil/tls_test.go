package tlsutil

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"testing"
	"time"

	"github.com/je4/trustutil/v3/pkg/certutil"
)

func printConnState(state *tls.ConnectionState, title string) {
	log.Printf(">>>>>>>>>>>>>>>> %s State <<<<<<<<<<<<<<<<", title)

	log.Printf("Version: %x", state.Version)
	log.Printf("HandshakeComplete: %t", state.HandshakeComplete)
	log.Printf("DidResume: %t", state.DidResume)
	log.Printf("CipherSuite: %x", state.CipherSuite)
	log.Printf("NegotiatedProtocol: %s", state.NegotiatedProtocol)

	log.Print("Certificate chain:")
	for i, cert := range state.PeerCertificates {
		subject := cert.Subject
		issuer := cert.Issuer
		log.Printf(" %d s:/C=%v/ST=%v/L=%v/O=%v/OU=%v/CN=%s", i, subject.Country, subject.Province, subject.Locality, subject.Organization, subject.OrganizationalUnit, subject.CommonName)
		log.Printf("   i:/C=%v/ST=%v/L=%v/O=%v/OU=%v/CN=%s", issuer.Country, issuer.Province, issuer.Locality, issuer.Organization, issuer.OrganizationalUnit, issuer.CommonName)
	}
}

func TestHTTPMTLSConfig(t *testing.T) {
	defaultCA, defaultCAPrivKey, err := certutil.CertificateKeyFromPEM(certutil.DefaultCACrt, certutil.DefaultCAKey, nil)
	if err != nil {
		t.Fatalf("cannot decode ca: %v", err)
	}

	serverReq := certutil.DefaultCertificateRequest("dummyServer")
	certPEM, certPrivKeyPEM, err := certutil.CreateCertificateWithRequest(
		defaultCA,
		defaultCAPrivKey,
		serverReq,
	)
	if err != nil {
		t.Fatalf("cannot create server certificate: %v", err)
	}
	serverCert, err := tls.X509KeyPair(certPEM, certPrivKeyPEM)
	if err != nil {
		t.Fatalf("cannot create server certificate: %v", err)
	}

	serverCertPool := x509.NewCertPool()
	if !serverCertPool.AppendCertsFromPEM(certutil.DefaultCACrt) {
		t.Fatalf("cannot append ca cert")
	}

	serverTLSConf, err := CreateServerTLSConfig(serverCert, true, []string{"grpc:dummy"}, serverCertPool, tls.VersionTLS12, tls.VersionTLS13)
	if err != nil {
		t.Fatalf("cannot create server tls config: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		printConnState(r.TLS, "Client")
		_, _ = w.Write([]byte("pong"))
	})

	serverCertChannel := make(chan *tls.Certificate)
	defer close(serverCertChannel)
	if err := UpgradeTLSConfigServerExchanger(serverTLSConf, serverCertChannel, nil); err != nil {
		t.Fatalf("cannot upgrade server tls config: %v", err)
	}

	srv := http.Server{
		Addr:      "localhost:12345",
		Handler:   mux,
		TLSConfig: serverTLSConf,
	}
	go func() {
		_ = srv.ListenAndServeTLS("", "")
	}()
	defer func() {
		_ = srv.Close()
	}()

	clientReq := certutil.DefaultCertificateRequest("dummyClient")
	clientReq.IsServer = false
	clientReq.IsClient = true
	clientReq.URIs = []string{"grpc:dummy"}
	clientCertPEM, clientCertPrivKeyPEM, err := certutil.CreateCertificateWithRequest(
		defaultCA,
		defaultCAPrivKey,
		clientReq,
	)
	if err != nil {
		t.Fatalf("cannot create client certificate: %v", err)
	}
	clientCert, err := tls.X509KeyPair(clientCertPEM, clientCertPrivKeyPEM)
	if err != nil {
		t.Fatalf("cannot create client certificate: %v", err)
	}

	clientCertPool := x509.NewCertPool()
	if !clientCertPool.AppendCertsFromPEM(certutil.DefaultCACrt) {
		t.Fatalf("cannot append ca cert")
	}

	clientTLSConf, err := CreateClientMTLSConfig(clientCert, clientCertPool, tls.VersionTLS12, tls.VersionTLS13)
	if err != nil {
		t.Fatalf("cannot create client tls config: %v", err)
	}
	clientCertChannel := make(chan *tls.Certificate)
	defer close(clientCertChannel)
	if err := UpgradeTLSConfigClientExchanger(clientTLSConf, clientCertChannel, nil); err != nil {
		t.Fatalf("cannot upgrade client tls config: %v", err)
	}
	tr := http.Transport{
		TLSClientConfig: clientTLSConf,
	}
	tr.IdleConnTimeout = time.Second * 5
	client := http.Client{
		Transport: &tr,
	}
	resp, err := client.Get("https://localhost:12345/ping")
	if err != nil {
		t.Fatalf("cannot get https://localhost:12345/ping: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("unexpected status code: %d", resp.StatusCode)
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	result := bytes.NewBuffer(nil)
	if _, err := io.Copy(result, resp.Body); err != nil {
		t.Fatalf("cannot read response body: %v", err)
	}
	if result.String() != "pong" {
		t.Errorf("unexpected response: %s", result.String())
	}
	printConnState(resp.TLS, "Server")

	// New certificate
	serverReq2 := certutil.DefaultCertificateRequest("dummyServer2")
	serverReq2.Duration = time.Hour
	certPEM, certPrivKeyPEM, err = certutil.CreateCertificateWithRequest(
		defaultCA,
		defaultCAPrivKey,
		serverReq2,
	)
	if err != nil {
		t.Fatalf("cannot create server certificate: %v", err)
	}
	serverCert, err = tls.X509KeyPair(certPEM, certPrivKeyPEM)
	if err != nil {
		t.Fatalf("cannot create server certificate: %v", err)
	}
	serverCertChannel <- &serverCert

	clientReq2 := certutil.DefaultCertificateRequest("dummyClient2")
	clientReq2.IsServer = false
	clientReq2.IsClient = true
	clientReq2.Duration = time.Hour
	clientReq2.URIs = []string{"grpc:dummy"}

	clientCertPEM, clientCertPrivKeyPEM, err = certutil.CreateCertificateWithRequest(
		defaultCA,
		defaultCAPrivKey,
		clientReq2,
	)
	if err != nil {
		t.Fatalf("cannot create client certificate: %v", err)
	}
	clientCert, err = tls.X509KeyPair(clientCertPEM, clientCertPrivKeyPEM)
	if err != nil {
		t.Fatalf("cannot create client certificate: %v", err)
	}
	clientCertChannel <- &clientCert

	time.Sleep(time.Second * 7)
	resp, err = client.Get("https://localhost:12345/ping")
	if err != nil {
		t.Errorf("cannot get https://localhost:12345/ping: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("unexpected status code: %d", resp.StatusCode)
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	result = bytes.NewBuffer(nil)
	if _, err := io.Copy(result, resp.Body); err != nil {
		t.Fatalf("cannot read response body: %v", err)
	}
	if result.String() != "pong" {
		t.Errorf("unexpected response: %s", result.String())
	}
	printConnState(resp.TLS, "Server")
}
