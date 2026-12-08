// Package kms implements the Talos disk-encryption KMS service.
package kms

import (
	"context"
	"crypto/cipher"
	"errors"
	"strings"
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
	maxPerNode     = 2
	// Two of the eight backend calls must always be available to recovery
	// when only enrollment is busy. Recovery can use all eight when idle.
	maxSeals         = maxConcurrent - 2
	operationTimeout = 8 * time.Second
	// The fourth byte versions both the envelope and the AAD encoding.
	envelopeMagic = "TKM\x01"
)

// Backend implements Tang enrollment and recovery. Calls must honor cancellation.
type Backend interface {
	Seal(context.Context, []byte) ([]byte, error)
	Unseal(context.Context, []byte) ([]byte, error)
}

// Service holds an immutable keyring and applies authorization to both RPCs.
type Service struct {
	api.UnimplementedKMSServiceServer
	backend   Backend
	keys      map[string]cipher.AEAD
	active    string
	authorize func(context.Context, string) bool
	calls     admission
}

func New(backend Backend, keyringPath string, authorize func(context.Context, string) bool) (*Service, error) {
	if backend == nil || authorize == nil {
		return nil, errors.New("KMS requires a backend and an authorization policy")
	}
	active, keys, err := loadKeyring(keyringPath)
	if err != nil {
		return nil, err
	}
	return &Service{backend: backend, active: active, keys: keys, authorize: authorize, calls: admission{byNode: make(map[string]int)}}, nil
}

type operation uint8

const (
	sealCall operation = iota
	unsealCall
)

// Admission is per replica. Check all budgets together so a rejected call
// never occupies capacity. Only nodes with active calls remain in the map.
type admission struct {
	mu     sync.Mutex
	total  int
	seals  int
	byNode map[string]int
}

func (a *admission) acquire(node string, op operation) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.total >= maxConcurrent || a.byNode[node] >= maxPerNode || (op == sealCall && a.seals >= maxSeals) {
		return false
	}
	a.total++
	a.byNode[node]++
	if op == sealCall {
		a.seals++
	}
	return true
}

func (a *admission) release(node string, op operation) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.total--
	if op == sealCall {
		a.seals--
	}
	a.byNode[node]--
	if a.byNode[node] == 0 {
		delete(a.byNode, node)
	}
}

// canonicalUUID accepts the textual UUID supplied by Talos firmware and binds
// both cases of its hexadecimal digits to the same policy and envelope.
func canonicalUUID(s string) (string, bool) {
	if len(s) != 36 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return "", false
			}
		}
	}
	return strings.ToLower(s), true
}

func (s *Service) begin(ctx context.Context, req *api.Request, op operation) (context.Context, string, func(), error) {
	node, ok := canonicalUUID(req.GetNodeUuid())
	if !ok {
		return nil, "", nil, status.Error(codes.InvalidArgument, "invalid node UUID")
	}
	if !s.authorize(ctx, node) {
		return nil, "", nil, status.Error(codes.PermissionDenied, "node access denied")
	}
	if err := ctx.Err(); err != nil {
		return nil, "", nil, status.FromContextError(err).Err()
	}
	if !s.calls.acquire(node, op) {
		return nil, "", nil, status.Error(codes.ResourceExhausted, "KMS is busy")
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	done := func() { cancel(); s.calls.release(node, op) }
	return ctx, node, done, nil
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

// Header encoding: magic/version, one byte ID length, then ID. GCM authenticates
// the complete header and canonical node UUID. Its random nonce is prepended to
// the ciphertext by NewGCMWithRandomNonce.
func (s *Service) Seal(ctx context.Context, req *api.Request) (*api.Response, error) {
	if len(req.GetData()) != passphraseSize {
		return nil, status.Error(codes.InvalidArgument, "expected a 32-byte passphrase")
	}
	ctx, node, done, err := s.begin(ctx, req, sealCall)
	if err != nil {
		return nil, err
	}
	defer done()
	inner, err := s.backend.Seal(ctx, req.GetData())
	if err != nil || ctx.Err() != nil {
		return nil, backendError(ctx, err)
	}
	header := append([]byte(envelopeMagic), byte(len(s.active)))
	header = append(header, s.active...)
	aead := s.keys[s.active]
	if len(inner) == 0 || len(inner) > maxTokenSize-len(header)-aead.Overhead() {
		return nil, status.Error(codes.FailedPrecondition, "Tang token exceeds format bounds or is empty")
	}
	token := aead.Seal(header, nil, inner, associatedData(header, node))
	return &api.Response{Data: token}, nil
}

func (s *Service) Unseal(ctx context.Context, req *api.Request) (*api.Response, error) {
	token := req.GetData()
	if len(token) > maxTokenSize {
		return nil, status.Error(codes.InvalidArgument, "token exceeds format bounds")
	}
	ctx, node, done, err := s.begin(ctx, req, unsealCall)
	if err != nil {
		return nil, err
	}
	defer done()
	inner, ok := s.open(token, node)
	if !ok {
		return nil, status.Error(codes.PermissionDenied, "invalid token for node")
	}
	data, err := s.backend.Unseal(ctx, inner)
	if err != nil || ctx.Err() != nil {
		return nil, backendError(ctx, err)
	}
	if len(data) != passphraseSize {
		return nil, status.Error(codes.DataLoss, "invalid recovered passphrase")
	}
	return &api.Response{Data: data}, nil
}

func (s *Service) open(token []byte, node string) ([]byte, bool) {
	if len(token) <= len(envelopeMagic) || string(token[:len(envelopeMagic)]) != envelopeMagic {
		return nil, false
	}
	n := int(token[len(envelopeMagic)])
	offset := len(envelopeMagic) + 1 + n
	if n == 0 || n > maxKeyIDLength || offset >= len(token) {
		return nil, false
	}
	aead := s.keys[string(token[len(envelopeMagic)+1:offset])]
	if aead == nil || len(token)-offset <= aead.Overhead() {
		return nil, false
	}
	inner, err := aead.Open(nil, nil, token[offset:], associatedData(token[:offset], node))
	return inner, err == nil
}

func associatedData(header []byte, node string) []byte {
	aad := make([]byte, 0, len(header)+1+len(node))
	aad = append(aad, header...)
	aad = append(aad, byte(len(node)))
	return append(aad, node...)
}
