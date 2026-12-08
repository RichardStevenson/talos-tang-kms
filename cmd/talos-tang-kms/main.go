// Command talos-tang-kms serves the Talos disk-encryption KMS API.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	kmsservice "github.com/RichardStevenson/talos-tang-kms/internal/kms"
	"github.com/RichardStevenson/talos-tang-kms/internal/tang"
	api "github.com/siderolabs/kms-client/api/kms"
	"golang.org/x/net/netutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

// This endpoint handles cleartext passphrases and must remain node-local.
// A port below 1024 also avoids ordinary unprivileged listeners on Talos.
const kmsAddress = "127.0.0.1:405"

type config struct {
	tangURL    string
	thumbprint string
}

func main() {
	var c config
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

func run(ctx context.Context, c config, logger *slog.Logger) error {
	if err := c.loadBootConfig(); err != nil {
		return err
	}
	backend, err := tang.New(c.tangURL, c.thumbprint)
	if err != nil {
		return err
	}
	defer backend.Close()
	service := kmsservice.New(backend)
	listener, err := net.Listen("tcp4", kmsAddress)
	if err != nil {
		return err
	}
	defer listener.Close()
	s := grpc.NewServer(
		grpc.ConnectionTimeout(5*time.Second),
		grpc.MaxRecvMsgSize(8192), grpc.MaxSendMsgSize(8192),
		grpc.MaxHeaderListSize(8192), grpc.MaxConcurrentStreams(8),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: 30 * time.Second, MaxConnectionAge: 5 * time.Minute, MaxConnectionAgeGrace: 10 * time.Second}),
		grpc.UnaryInterceptor(recoverRPC(logger)),
	)
	api.RegisterKMSServiceServer(s, service)
	done := make(chan error, 1)
	go func() { done <- s.Serve(netutil.LimitListener(listener, 128)) }()
	logger.Info("KMS listening", "address", listener.Addr().String())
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
