// Package kms implements the Talos disk-encryption KMS service.
package kms

import (
	"context"
	"errors"
	"sync"
	"time"

	api "github.com/siderolabs/kms-client/api/kms"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	passphraseSize = 32
	maxTokenSize   = 4096
	maxConcurrent  = 8
	// Two of the eight backend calls must always be available to recovery
	// when only enrollment is busy. Recovery can use all eight when idle.
	maxSeals         = maxConcurrent - 2
	operationTimeout = 8 * time.Second
)

// Backend implements Tang enrollment and recovery. Calls must honor cancellation.
type Backend interface {
	Seal(context.Context, []byte) ([]byte, error)
	Unseal(context.Context, []byte) ([]byte, error)
}

// Service adapts the local Talos KMS API to Clevis. The on-disk token is the
// backend's unchanged Tang JWE. A firmware UUID is not part of Tang recovery.
type Service struct {
	api.UnimplementedKMSServiceServer
	backend Backend
	calls   admission
}

func New(backend Backend) *Service {
	return &Service{backend: backend}
}

type operation uint8

const (
	sealCall operation = iota
	unsealCall
)

// Check both budgets together so a rejected call never occupies capacity.
type admission struct {
	mu    sync.Mutex
	total int
	seals int
}

func (a *admission) acquire(op operation) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.total >= maxConcurrent || (op == sealCall && a.seals >= maxSeals) {
		return false
	}
	a.total++
	if op == sealCall {
		a.seals++
	}
	return true
}

func (a *admission) release(op operation) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.total--
	if op == sealCall {
		a.seals--
	}
}

func (s *Service) begin(ctx context.Context, op operation) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, status.FromContextError(err).Err()
	}
	if !s.calls.acquire(op) {
		return nil, nil, status.Error(codes.ResourceExhausted, "KMS is busy")
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	done := func() { cancel(); s.calls.release(op) }
	return ctx, done, nil
}

func backendError(ctx context.Context, err error) error {
	if cause := ctx.Err(); cause != nil {
		return status.FromContextError(cause).Err()
	}
	if errors.Is(err, context.Canceled) {
		return status.FromContextError(context.Canceled).Err()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(context.DeadlineExceeded).Err()
	}
	return status.Error(codes.Unavailable, "Tang operation failed")
}

func (s *Service) Seal(ctx context.Context, req *api.Request) (*api.Response, error) {
	if len(req.GetData()) != passphraseSize {
		return nil, status.Error(codes.InvalidArgument, "expected a 32-byte passphrase")
	}
	ctx, done, err := s.begin(ctx, sealCall)
	if err != nil {
		return nil, err
	}
	defer done()
	token, err := s.backend.Seal(ctx, req.GetData())
	if err != nil || ctx.Err() != nil {
		return nil, backendError(ctx, err)
	}
	if len(token) == 0 || len(token) > maxTokenSize {
		return nil, status.Error(codes.FailedPrecondition, "Tang token exceeds format bounds or is empty")
	}
	return &api.Response{Data: token}, nil
}

func (s *Service) Unseal(ctx context.Context, req *api.Request) (*api.Response, error) {
	token := req.GetData()
	if len(token) == 0 || len(token) > maxTokenSize {
		return nil, status.Error(codes.InvalidArgument, "invalid token length")
	}
	ctx, done, err := s.begin(ctx, unsealCall)
	if err != nil {
		return nil, err
	}
	defer done()
	data, err := s.backend.Unseal(ctx, token)
	if err != nil || ctx.Err() != nil {
		return nil, backendError(ctx, err)
	}
	if len(data) != passphraseSize {
		return nil, status.Error(codes.DataLoss, "invalid recovered passphrase")
	}
	return &api.Response{Data: data}, nil
}
