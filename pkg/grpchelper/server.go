// Package grpchelper provides high-level helpers for building secure gRPC servers
// with mutual TLS and URI-based method authorization interceptors.
package grpchelper

import (
	"context"
	"crypto/tls"
	"net"

	"emperror.dev/errors"
	"github.com/je4/trustutil/v3/pkg/tlsutil"
	"github.com/je4/utils/v2/pkg/zLogger"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// NewServer initializes a new secure gRPC Server listening on addr with the provided tlsConfig,
// authorized domain list for the URI interceptor, and custom gRPC server options.
// If tlsConfig is nil, a default development server TLS configuration is automatically provisioned.
func NewServer(addr string, tlsConfig *tls.Config, domains []string, logger zLogger.ZLogger, opts ...grpc.ServerOption) (*Server, error) {
	listenConfig := &net.ListenConfig{
		Control:   nil,
		KeepAlive: 0,
	}
	lis, err := listenConfig.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, errors.Wrapf(err, "cannot listen on %s", addr)
	}
	logger.Info().Msgf("listening on %s", lis.Addr().String())
	l2 := logger.With().Str("addr", lis.Addr().String()).Logger()
	interceptor := NewInterceptor(domains, &l2)

	if tlsConfig == nil {
		tlsConfig, err = tlsutil.CreateDefaultServerTLSConfig("devServer", true)
		if err != nil {
			return nil, errors.Wrap(err, "cannot create default server TLS config")
		}
	}

	opts = append(opts, grpc.Creds(credentials.NewTLS(tlsConfig)), grpc.UnaryInterceptor(interceptor.ServerInterceptor))
	grpcServer := grpc.NewServer(opts...)
	server := &Server{
		Server:   grpcServer,
		listener: lis,
		logger:   logger,
	}
	return server, nil
}

// Server wraps a *grpc.Server along with its underlying net.Listener and structured logger.
type Server struct {
	*grpc.Server
	listener net.Listener
	logger   zLogger.ZLogger
}

// GetAddr returns the string representation of the network listener's address.
func (s *Server) GetAddr() string {
	return s.listener.Addr().String()
}

// Startup runs the gRPC server in a separate background goroutine.
func (s *Server) Startup() {
	go func() {
		s.logger.Info().Msgf("starting server at %s", s.listener.Addr().String())
		if err := s.Server.Serve(s.listener); err != nil {
			s.logger.Error().Err(err).Msg("cannot serve")
		} else {
			s.logger.Info().Msg("server stopped")
		}
	}()
}

// Shutdown gracefully stops the gRPC server and closes the underlying network listener.
func (s *Server) Shutdown() error {
	s.Server.GracefulStop()
	return errors.Wrap(s.listener.Close(), "cannot close listener")
}
