package kms

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	api "github.com/siderolabs/kms-client/api/kms"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type testBackend struct {
	seal, unseal func(context.Context, []byte) ([]byte, error)
}

func (b testBackend) Seal(ctx context.Context, data []byte) ([]byte, error) { return b.seal(ctx, data) }
func (b testBackend) Unseal(ctx context.Context, data []byte) ([]byte, error) {
	return b.unseal(ctx, data)
}

func identity(_ context.Context, b []byte) ([]byte, error) { return b, nil }

func requireCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if got := status.Code(err); got != want {
		t.Fatalf("got %s, want %s: %v", got, want, err)
	}
}

func TestUnchangedClevisTokenAndNoNodeBinding(t *testing.T) {
	ctx := context.Background()
	passphrase := bytes.Repeat([]byte{0xd7}, passphraseSize)
	token := []byte("protected..iv.ciphertext.tag")
	backend := testBackend{
		seal: func(_ context.Context, got []byte) ([]byte, error) {
			if !bytes.Equal(got, passphrase) {
				t.Fatal("Talos passphrase was changed before encryption")
			}
			return token, nil
		},
		unseal: func(_ context.Context, got []byte) ([]byte, error) {
			if !bytes.Equal(got, token) {
				t.Fatal("Clevis token was changed before recovery")
			}
			return passphrase, nil
		},
	}
	sealed, err := New(backend).Seal(ctx, &api.Request{NodeUuid: "first-node", Data: passphrase})
	if err != nil || !bytes.Equal(sealed.GetData(), token) {
		t.Fatalf("expected the unchanged Clevis token: %v", err)
	}
	recovered, err := New(backend).Unseal(ctx, &api.Request{NodeUuid: "replacement-node", Data: sealed.Data})
	if err != nil || !bytes.Equal(recovered.GetData(), passphrase) {
		t.Fatalf("recover on a replacement node: %v", err)
	}
}

func TestBoundsAndBackendFailures(t *testing.T) {
	ctx := context.Background()
	plain := make([]byte, 32)
	r := &api.Request{Data: plain}
	s := New(testBackend{identity, identity})
	for _, req := range []*api.Request{nil, {Data: plain[:31]}, {Data: make([]byte, 33)}} {
		_, err := s.Seal(ctx, req)
		requireCode(t, err, codes.InvalidArgument)
	}
	for _, req := range []*api.Request{nil, {}, {Data: make([]byte, maxTokenSize+1)}} {
		_, err := s.Unseal(ctx, req)
		requireCode(t, err, codes.InvalidArgument)
	}
	checkDeadline := func(ctx context.Context) {
		d, ok := ctx.Deadline()
		if !ok || time.Until(d) > operationTimeout {
			t.Fatal("missing backend deadline")
		}
	}
	backendFailure := errors.New("internal sensitive details")
	for _, tc := range []struct {
		n    int
		err  error
		code codes.Code
	}{
		{maxTokenSize, nil, codes.OK},
		{maxTokenSize + 1, nil, codes.FailedPrecondition}, {0, nil, codes.FailedPrecondition}, {0, backendFailure, codes.Unavailable},
	} {
		s.backend = testBackend{seal: func(ctx context.Context, _ []byte) ([]byte, error) {
			checkDeadline(ctx)
			return make([]byte, tc.n), tc.err
		}}
		res, err := s.Seal(ctx, r)
		requireCode(t, err, tc.code)
		if tc.code == codes.OK && len(res.GetData()) != maxTokenSize {
			t.Fatal("size accounting is incorrect")
		}
		if err != nil && strings.Contains(err.Error(), backendFailure.Error()) {
			t.Fatal("leaked backend detail")
		}
	}
	for _, tc := range []struct {
		n    int
		err  error
		code codes.Code
	}{{31, nil, codes.DataLoss}, {0, backendFailure, codes.Unavailable}, {0, errors.Join(context.DeadlineExceeded, backendFailure), codes.DeadlineExceeded}} {
		s.backend = testBackend{identity, func(ctx context.Context, _ []byte) ([]byte, error) {
			checkDeadline(ctx)
			return make([]byte, tc.n), tc.err
		}}
		token, err := s.Seal(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Unseal(ctx, &api.Request{Data: token.Data})
		requireCode(t, err, tc.code)
		if strings.Contains(err.Error(), backendFailure.Error()) {
			t.Fatal("leaked backend detail")
		}
	}
}

// Keep admitted calls in the fake Tang backend until cancellation. Waiting
// for each start removes any dependence on goroutine scheduling order.
func TestAdmissionReservesRecoveryCapacity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{}, maxConcurrent)
	finished := make(chan error, maxConcurrent)
	block := func(c context.Context, _ []byte) ([]byte, error) {
		started <- struct{}{}
		<-c.Done()
		return nil, c.Err()
	}
	completeRecovery := make(chan struct{}, 1)
	unseal := func(c context.Context, data []byte) ([]byte, error) {
		select {
		case <-completeRecovery:
			return data, nil
		default:
			return block(c, data)
		}
	}
	s := New(testBackend{block, unseal})
	r := &api.Request{Data: make([]byte, passphraseSize)}
	call := func(c context.Context, r *api.Request, op operation) error {
		if op == sealCall {
			_, err := s.Seal(c, r)
			return err
		}
		_, err := s.Unseal(c, r)
		return err
	}
	start := func(op operation) {
		t.Helper()
		go func() { finished <- call(ctx, r, op) }()
		select {
		case <-started:
		case err := <-finished:
			t.Fatalf("expected backend admission: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("backend did not start")
		}
	}
	reject := func(op operation) {
		t.Helper()
		c, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		requireCode(t, call(c, r, op), codes.ResourceExhausted)
	}
	for range maxSeals {
		start(sealCall)
	}
	reject(sealCall)
	completeRecovery <- struct{}{}
	plain, err := s.Unseal(ctx, r)
	if err != nil || !bytes.Equal(plain.GetData(), make([]byte, passphraseSize)) {
		t.Fatalf("recovery during full Seal load: %v", err)
	}
	for i := maxSeals; i < maxConcurrent; i++ {
		start(unsealCall)
	}
	reject(unsealCall)
	cancel()
	for range maxConcurrent {
		requireCode(t, <-finished, codes.Canceled)
	}
	// Completion and cancellation both release capacity.
	s.backend = testBackend{identity, identity}
	if _, err := s.Seal(context.Background(), &api.Request{Data: make([]byte, passphraseSize)}); err != nil {
		t.Fatal(err)
	}
	if s.calls.total != 0 || s.calls.seals != 0 {
		t.Fatal("admission state leaked after completion")
	}
}

func TestRecoveryCanUseAllCapacity(t *testing.T) {
	a := admission{}
	for i := range maxConcurrent {
		if !a.acquire(unsealCall) {
			t.Fatalf("unused recovery capacity at %d", i)
		}
	}
	if a.acquire(unsealCall) {
		t.Fatal("exceeded shared backend limit")
	}
	for range maxConcurrent {
		a.release(unsealCall)
	}
}
