// Command talos-tang-kms serves the Talos disk-encryption KMS API.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/RichardStevenson/talos-tang-kms/internal/access"
	kmsservice "github.com/RichardStevenson/talos-tang-kms/internal/kms"
	"github.com/RichardStevenson/talos-tang-kms/internal/tang"
	api "github.com/siderolabs/kms-client/api/kms"
	"golang.org/x/net/netutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

type config struct {
	listen, cert, key, clientCA, nodes, keyring, tangURL, thumbprint, authMode string
}

func main() {
	var c config
	flag.StringVar(&c.listen, "listen", ":4050", "TLS gRPC listen address")
	flag.StringVar(&c.cert, "tls-cert", "/etc/kms/tls/tls.crt", "server certificate chain PEM")
	flag.StringVar(&c.key, "tls-key", "/etc/kms/tls/tls.key", "server TLS private key PEM")
	flag.StringVar(&c.authMode, "auth-mode", "mtls", "node authentication: mtls or peer-ip (source-preserving boot network)")
	flag.StringVar(&c.clientCA, "client-ca", "", "enable mTLS using this client CA PEM")
	flag.StringVar(&c.nodes, "nodes", "/etc/kms/policy/nodes.json", "node identity policy JSON")
	flag.StringVar(&c.keyring, "keyring", "/etc/kms/keys/keyring.json", "envelope keyring JSON")
	flag.StringVar(&c.tangURL, "tang-url", "", "trusted Tang endpoint")
	flag.StringVar(&c.thumbprint, "tang-thumbprint", "", "trusted SHA-256 Tang signing key thumbprint")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if flag.NArg() != 0 {
		logger.Error("unexpected positional arguments")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, c, logger)
	stop()
	if err != nil {
		logger.Error("KMS stopped", "error", err)
		os.Exit(1)
	}
}

func serverTLS(c config) (*tls.Config, error) {
	switch c.authMode {
	case "mtls":
		if c.clientCA == "" {
			return nil, errors.New("mtls requires --client-ca")
		}
	case "peer-ip":
		if c.clientCA != "" {
			return nil, errors.New("peer-ip conflicts with --client-ca")
		}
	default:
		return nil, errors.New("unknown node authentication mode")
	}
	cert, err := tls.LoadX509KeyPair(c.cert, c.key)
	if err != nil {
		return nil, fmt.Errorf("load server TLS identity: %w", err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	if c.clientCA != "" {
		pem, err := os.ReadFile(c.clientCA)
		if err != nil {
			return nil, fmt.Errorf("read client CA: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("client CA file contains no certificates")
		}
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
	}
	return cfg, nil
}

func run(ctx context.Context, c config, logger *slog.Logger) error {
	tlsConfig, err := serverTLS(c)
	if err != nil {
		return err
	}
	policy, err := access.Load(c.nodes, c.clientCA != "")
	if err != nil {
		return err
	}
	backend, err := tang.New(c.tangURL, c.thumbprint)
	if err != nil {
		return err
	}
	defer backend.Close()
	service, err := kmsservice.New(backend, c.keyring, policy.Authorize)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", c.listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	s := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsConfig)),
		grpc.ConnectionTimeout(5*time.Second),
		grpc.MaxRecvMsgSize(8192), grpc.MaxSendMsgSize(8192),
		grpc.MaxHeaderListSize(8192), grpc.MaxConcurrentStreams(8),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: 30 * time.Second, MaxConnectionAge: 5 * time.Minute, MaxConnectionAgeGrace: 10 * time.Second}),
		grpc.UnaryInterceptor(recoverRPC(logger)),
	)
	api.RegisterKMSServiceServer(s, service)
	done := make(chan error, 1)
	go func() { done <- s.Serve(netutil.LimitListener(listener, 128)) }()
	logger.Info("KMS listening", "address", listener.Addr().String(), "require_client_cert", c.clientCA != "")
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		timer := time.AfterFunc(9*time.Second, s.Stop)
		s.GracefulStop()
		timer.Stop()
		err := <-done
		if errors.Is(err, grpc.ErrServerStopped) {
			return nil
		}
		return err
	}
}

func recoverRPC(logger *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (response any, err error) {
		defer func() {
			if recover() != nil {
				logger.Error("unexpected RPC failure", "method", info.FullMethod)
				response = nil
				err = status.Error(codes.Internal, "internal error")
			}
		}()
		return handler(ctx, request)
	}
}
