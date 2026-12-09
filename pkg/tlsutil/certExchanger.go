// Package tlsutil provides helpers for TLS/mTLS configuration and runtime dynamic certificate hot-reloading.
package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"sync"

	"emperror.dev/errors"
	"github.com/je4/utils/v2/pkg/zLogger"
	"github.com/smallstep/certinfo"
)

// UpgradeTLSConfigServerExchanger sets up dynamic certificate hot-reloading on a server tls.Config.
// It replaces static tlsConfig.Certificates with a dynamic GetCertificate callback receiving new certificates from certChannel.
func UpgradeTLSConfigServerExchanger(tlsConfig *tls.Config, certChannel chan *tls.Certificate, logger zLogger.ZLogger) error {
	if len(tlsConfig.Certificates) != 1 {
		return errors.New("exactly one certificate is required in tlsConfig.Certificates")
	}
	tlsConfig.GetCertificate = NewCertExchanger(&tlsConfig.Certificates[0], certChannel, logger).GetCertificateFunc()
	tlsConfig.Certificates = []tls.Certificate{}
	return nil
}

// UpgradeTLSConfigClientExchanger sets up dynamic certificate hot-reloading on a client tls.Config.
// It replaces static tlsConfig.Certificates with a dynamic GetClientCertificate callback receiving new certificates from certChannel.
func UpgradeTLSConfigClientExchanger(tlsConfig *tls.Config, certChannel chan *tls.Certificate, logger zLogger.ZLogger) error {
	if len(tlsConfig.Certificates) != 1 {
		return errors.New("exactly one certificate is required in tlsConfig.Certificates")
	}
	tlsConfig.GetClientCertificate = NewCertExchanger(&tlsConfig.Certificates[0], certChannel, logger).GetClientCertificateFunc()
	tlsConfig.Certificates = []tls.Certificate{}
	return nil
}

// NewCertExchanger creates and starts a thread-safe certificate exchanger listening on certChannel.
func NewCertExchanger(cert *tls.Certificate, certChannel chan *tls.Certificate, logger zLogger.ZLogger) *CertExchanger {
	xChanger := &CertExchanger{cert: cert, logger: logger}
	go func() {
		xChanger.exchange(certChannel)
	}()
	return xChanger
}

// CertExchanger holds the currently active certificate and updates it whenever a new certificate arrives on the channel.
type CertExchanger struct {
	m      sync.RWMutex
	cert   *tls.Certificate
	logger zLogger.ZLogger
}

func (c *CertExchanger) getCertificate() *tls.Certificate {
	c.m.RLock()
	defer c.m.RUnlock()
	return c.cert
}

// GetCertificateFunc returns a callback suitable for tls.Config.GetCertificate.
func (c *CertExchanger) GetCertificateFunc() func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(clientHello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return c.getCertificate(), nil
	}
}

// GetClientCertificateFunc returns a callback suitable for tls.Config.GetClientCertificate.
func (c *CertExchanger) GetClientCertificateFunc() func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return func(requestInfo *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return c.getCertificate(), nil
	}
}

func (c *CertExchanger) exchange(certChannel chan *tls.Certificate) {
	for cert := range certChannel {
		c.m.Lock()
		c.cert = cert
		c.m.Unlock()
		if c.logger != nil {
			for _, cRaw := range cert.Certificate {
				crt, err := x509.ParseCertificate(cRaw)
				if err != nil {
					c.logger.Error().Err(err).Msg("cannot parse certificate")
				}
				if info, err := certinfo.CertificateText(crt); err == nil {
					c.logger.Debug().Msgf("client certificate loaded: %s", info)
				} else {
					c.logger.Debug().Msg("client certificate loaded")
				}
			}
		}
	}
}
