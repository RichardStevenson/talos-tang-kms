package kms

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	api "github.com/siderolabs/kms-client/api/kms"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	nodeA = "00112233-4455-6677-8899-aabbccddeeff"
	nodeB = "00112233-4455-6677-8899-aabbccddee00"
	ringA = `{"active":"a","keys":{"a":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}`
	ringB = `{"active":"b","keys":{"a":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","b":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}`
)

type testBackend struct {
	seal, unseal func(context.Context, []byte) ([]byte, error)
}

func (b testBackend) Seal(ctx context.Context, data []byte) ([]byte, error) { return b.seal(ctx, data) }
func (b testBackend) Unseal(ctx context.Context, data []byte) ([]byte, error) {
	return b.unseal(ctx, data)
}

func allow(context.Context, string) bool                   { return true }
func identity(_ context.Context, b []byte) ([]byte, error) { return b, nil }

func keyfile(t *testing.T, cfg string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "keyring.json")
	if err := os.WriteFile(p, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func service(t *testing.T, ring string, b Backend, auth func(context.Context, string) bool) *Service {
	t.Helper()
	s, err := New(b, keyfile(t, ring), auth)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func requireCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if got := status.Code(err); got != want {
		t.Fatalf("got %s, want %s: %v", got, want, err)
	}
}

func TestEnvelopeIdentityAndRotation(t *testing.T) {
	ctx := context.Background()
	plain := bytes.Repeat([]byte{0xd7}, 32)
	r := &api.Request{NodeUuid: strings.ToUpper(nodeA), Data: plain}
	b := testBackend{identity, identity}
	s := service(t, ringA, b, func(_ context.Context, node string) bool { return node == nodeA })
	original, err := s.Seal(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	another, err := s.Seal(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(original.Data, another.Data) || bytes.Contains(original.Data, plain) {
		t.Fatal("envelope failed to randomize or protect content")
	}
	rotated := service(t, ringB, b, allow)
	r = &api.Request{NodeUuid: nodeA, Data: original.Data}
	got, err := rotated.Unseal(ctx, r)
	if err != nil || !bytes.Equal(got.GetData(), plain) {
		t.Fatalf("recover old key: %v", err)
	}
	newToken, err := rotated.Seal(ctx, &api.Request{NodeUuid: nodeA, Data: plain})
	if err != nil {
		t.Fatal(err)
	}
	r.Data = newToken.Data
	_, err = s.Unseal(ctx, r)
	requireCode(t, err, codes.PermissionDenied)
}

// Even aliases of the same AES key must not allow key-ID substitution.
func TestKeyIDBinding(t *testing.T) {
	ring := strings.Replace(ringB, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 1)
	s := service(t, ring, testBackend{identity, nil}, allow)
	token, err := s.Seal(context.Background(), &api.Request{NodeUuid: nodeA, Data: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	token.Data[len(envelopeMagic)+1] = 'a'
	_, err = s.Unseal(context.Background(), &api.Request{NodeUuid: nodeA, Data: token.Data})
	requireCode(t, err, codes.PermissionDenied)
}

func TestRejectBeforeTang(t *testing.T) {
	ctx := context.Background()
	s := service(t, ringA, testBackend{identity, func(context.Context, []byte) ([]byte, error) { t.Fatalf("backend reached"); return nil, nil }}, allow)
	token, err := s.Seal(ctx, &api.Request{NodeUuid: nodeA, Data: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Unseal(ctx, &api.Request{NodeUuid: nodeB, Data: token.Data})
	requireCode(t, err, codes.PermissionDenied)
	modified := bytes.Clone(token.Data)
	modified[len(modified)-1] ^= 1
	for _, data := range [][]byte{nil, []byte("foreign"), modified, token.Data[:7]} {
		_, err = s.Unseal(ctx, &api.Request{NodeUuid: nodeA, Data: data})
		requireCode(t, err, codes.PermissionDenied)
	}
	denied := service(t, ringA, testBackend{}, func(context.Context, string) bool { return false })
	_, err = denied.Seal(ctx, &api.Request{NodeUuid: nodeA, Data: make([]byte, 32)})
	requireCode(t, err, codes.PermissionDenied)
	_, err = denied.Unseal(ctx, &api.Request{NodeUuid: nodeA, Data: token.Data})
	requireCode(t, err, codes.PermissionDenied)
}

func TestBoundsAndBackendFailures(t *testing.T) {
	ctx := context.Background()
	plain := make([]byte, 32)
	r := &api.Request{NodeUuid: nodeA, Data: plain}
	s := service(t, ringA, testBackend{identity, identity}, allow)
	for _, req := range []*api.Request{nil, {NodeUuid: nodeA, Data: plain[:31]}, {NodeUuid: "invalid", Data: plain}} {
		_, err := s.Seal(ctx, req)
		requireCode(t, err, codes.InvalidArgument)
	}
	_, err := s.Unseal(ctx, &api.Request{NodeUuid: nodeA, Data: make([]byte, maxTokenSize+1)})
	requireCode(t, err, codes.InvalidArgument)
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
		{maxTokenSize - 34, nil, codes.OK}, // magic + id length + one-byte ID + GCM overhead = 34
		{maxTokenSize - 33, nil, codes.FailedPrecondition}, {0, nil, codes.FailedPrecondition}, {0, backendFailure, codes.Unavailable},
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
		_, err = s.Unseal(ctx, &api.Request{NodeUuid: nodeA, Data: token.Data})
		requireCode(t, err, tc.code)
		if strings.Contains(err.Error(), backendFailure.Error()) {
			t.Fatal("leaked backend detail")
		}
	}
}

func TestAdmissionAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, maxConcurrent)
	b := testBackend{seal: func(c context.Context, _ []byte) ([]byte, error) {
		started <- struct{}{}
		<-c.Done()
		return nil, c.Err()
	}}
	s := service(t, ringA, b, allow)
	errs := make(chan error, maxConcurrent)
	r := &api.Request{NodeUuid: nodeA, Data: make([]byte, 32)}
	defer cancel()
	for range maxConcurrent {
		go func() { _, err := s.Seal(ctx, r); errs <- err }()
	}
	for range maxConcurrent {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("admitted caller did not run")
		}
	}
	_, err := s.Seal(ctx, r)
	requireCode(t, err, codes.ResourceExhausted)
	cancel()
	for range maxConcurrent {
		requireCode(t, <-errs, codes.Canceled)
	}
}

func TestKeyringValidation(t *testing.T) {
	for _, cfg := range []string{`{}`, `{"active":"a","keys":{}}`, `{"active":"bad id","keys":{"bad id":"AA=="}}`, ringA + " {}", strings.Replace(ringA, `"active":"a"`, `"active":"b","active":"a"`, 1), strings.Replace(ringA, `"a":"AA`, `"a":"wA==","a":"AA`, 1), strings.Replace(ringA, `"active"`, `"typo"`, 1)} {
		if _, _, err := loadKeyring(keyfile(t, cfg)); err == nil {
			t.Fatalf("accepted invalid config %q", cfg)
		}
	}
}
