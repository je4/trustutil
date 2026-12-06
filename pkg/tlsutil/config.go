package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"emperror.dev/errors"
	"github.com/je4/trustutil/v3/pkg/certutil"
	"slices"
	"time"
)

// CreateServerTLSConfig builds a *tls.Config for server endpoints.
// If mutual is true, client certificate authentication (tls.RequireAndVerifyClientCert) is enforced against caCertPool.
// If uris are specified, peer certificates must contain all listed URI SANs in their certificate chains.
func CreateServerTLSConfig(cert tls.Certificate, mutual bool, uris []string, caCertPool *x509.CertPool, tlsMinVersion, tlsMaxVersion uint16) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tlsMinVersion,
		MaxVersion:   tlsMaxVersion,
		ClientCAs:    caCertPool,
	}
	if !mutual && len(uris) > 0 {
		return nil, errors.New("uris is only allowed with mutual tls")
	}
	if mutual {
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		if len(uris) > 0 {
			tlsConfig.VerifyPeerCertificate = func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
				if len(verifiedChains) < 1 {
					return errors.New("no verified chains")
				}
				if len(verifiedChains[0]) < 1 {
					return errors.New("no verified chain 0")
				}
				c := verifiedChains[0][0]
				clientURIs := []string{}
				for _, u := range c.URIs {
					clientURIs = append(clientURIs, u.String())
				}
				for _, u := range uris {
					if !slices.Contains(clientURIs, u) {
						return errors.Errorf("no match for uri %s", u)
					}
				}
				return nil
			}
		}
	}
	return tlsConfig, nil
}

// CreateClientMTLSConfig creates a *tls.Config configured for mutual TLS client connections,
// presenting clientCert and verifying server certificates against caCertPool.
func CreateClientMTLSConfig(clientCert tls.Certificate, caCertPool *x509.CertPool, tlsMinVersion, tlsMaxVersion uint16) (*tls.Config, error) {
	clientTLSConf := &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      caCertPool,
		MinVersion:   tlsMinVersion,
		MaxVersion:   tlsMaxVersion,
	}

	return clientTLSConf, nil
}

// CreateDefaultServerTLSConfig creates a ready-to-use development server TLS configuration
// using embedded default CA certificates and auto-generated ephemeral server certificates.
func CreateDefaultServerTLSConfig(commonName string, useSystemCertPool bool) (*tls.Config, error) {
	defaultCA, defaultCAPrivKey, err := certutil.CertificateKeyFromPEM(certutil.DefaultCACrt, certutil.DefaultCAKey, nil)
	if err != nil {
		return nil, errors.Wrap(err, "cannot decode default ca certificate")
	}
	req := certutil.DefaultCertificateRequest(commonName)
	req.Duration = time.Hour * 24
	certPEM, certPrivKeyPEM, err := certutil.CreateCertificateWithRequest(
		defaultCA,
		defaultCAPrivKey,
		req,
	)
	if err != nil {
		return nil, errors.Wrap(err, "cannot create server certificate")
	}

	certPool := x509.NewCertPool()
	if useSystemCertPool {
		systemCertPool, err := x509.SystemCertPool()
		if err != nil {
			return nil, errors.Wrap(err, "cannot get system cert pool")
		}
		certPool = systemCertPool
	}
	if !certPool.AppendCertsFromPEM(certutil.DefaultCACrt) {
		return nil, errors.New("cannot append ca from default ca")
	}

	serverCert, err := tls.X509KeyPair(certPEM, certPrivKeyPEM)
	if err != nil {
		return nil, errors.Wrap(err, "cannot create server certificate from key pair")
	}
	tlsConfig, err := CreateServerTLSConfig(serverCert, true, nil, certPool, tls.VersionTLS12, tls.VersionTLS13)
	if err != nil {
		return nil, errors.Wrap(err, "cannot create server tls config")
	}
	return tlsConfig, nil
}
