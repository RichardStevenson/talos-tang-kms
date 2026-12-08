package tang

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testURL = "https://nbde.internal.example:7443/tang"

var testPin = base64.RawURLEncoding.EncodeToString(make([]byte, 32))

func TestEndpoint(t *testing.T) {
	for _, s := range []string{"localhost", "ftp://host", "https://u:p@host", "https://host?q", "https://host/#", "https://host/a/../b", "https://host/a%2fb"} {
		if _, err := parseEndpoint(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	u, e := parseEndpoint("https://tang.internal:7443/nbde/")
	if e != nil || u.Path != "/nbde" {
		t.Fatal(u, e)
	}
	if validThumbprint("any") || !validThumbprint(testPin) {
		t.Fatal("incorrect thumbprint policy")
	}
}

func testBinding(t *testing.T, target, pin string, extra map[string]string) []byte {
	t.Helper()
	tang := map[string]any{"url": target, "adv": map[string]any{"keys": []any{}}}
	for k, v := range extra {
		tang[k] = v
	}
	h := map[string]any{"alg": "ECDH-ES", "enc": "A256GCM", "kid": testPin, "epk": map[string]string{},
		"clevis": map[string]any{"pin": pin, "tang": tang}}
	hb, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding
	return []byte(strings.Join([]string{b64.EncodeToString(hb), "", b64.EncodeToString(make([]byte, 12)), "YQ", b64.EncodeToString(make([]byte, 16))}, "."))
}

func TestBindingPolicy(t *testing.T) {
	if !validBinding(testBinding(t, testURL, "tang", nil), testURL) {
		t.Fatal("expected Tang envelope")
	}
	for _, b := range [][]byte{testBinding(t, "https://other.example", "tang", nil), testBinding(t, testURL, "other", nil),
		testBinding(t, testURL, "tang", map[string]string{"cacert": "unexpected"}), []byte("{}"), make([]byte, maxBinding+1)} {
		if validBinding(b, testURL) {
			t.Error("accepted unsupported metadata")
		}
	}
}

func TestAdvertisementRefusesRedirectAndOversizedBody(t *testing.T) {
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusOK} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/prefix/adv/"+testPin || r.Method != http.MethodGet {
				t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL.Path)
			}
			if code == http.StatusTemporaryRedirect {
				http.Redirect(w, r, "/other", code)
				return
			}
			w.Write([]byte(`{"x":"` + strings.Repeat("a", maxAdvertisement) + `"}`))
		}))
		b := Backend{endpoint: up.URL + "/prefix", thumbprint: testPin, client: newClient()}
		_, err := b.Seal(context.Background(), []byte("test"))
		if err == nil || (code == http.StatusTemporaryRedirect && !strings.Contains(err.Error(), "307")) ||
			(code == http.StatusOK && !strings.Contains(err.Error(), "invalid Tang advertisement")) {
			t.Errorf("unexpected error for HTTP %d: %v", code, err)
		}
		b.Close()
		up.Close()
	}
}

func TestRecoveryCurlPolicy(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".curlrc"), curlPolicy, 0600); err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
		case "/large":
			w.(http.Flusher).Flush() // Enforce the cap on responses with no Content-Length too.
			w.Write(bytes.Repeat([]byte{'x'}, (64<<10)+1))
		case "/ok":
			w.Write([]byte("ok"))
		default:
			t.Error("curl followed an unexpected redirect")
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	for _, path := range []string{"/ok", "/redirect", "/large"} {
		cmd := exec.Command("curl", "-sfg", "-X", "POST", "-H", "Content-Type: application/jwk+json", "--data-binary", "@-", up.URL+path)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "CURL_HOME=" + home}
		cmd.Stdin = strings.NewReader("{}")
		output, err := cmd.Output()
		if path == "/ok" {
			if err != nil || string(output) != "ok" {
				t.Fatalf("valid recovery request: %s: %v", output, err)
			}
		} else if err == nil || len(output) > 64<<10 {
			t.Errorf("curl did not reject %s within the response size bound", path)
		}
	}
}

func TestProcessCaps(t *testing.T) {
	if _, err := runPin(context.Background(), "/bin/cat", nil, bytes.Repeat([]byte{'x'}, 1024), 32); err == nil {
		t.Fatal("output cap not enforced")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := runPin(ctx, "/bin/sh", []string{"-c", "sleep 30 & wait"}, nil, 16)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("process group cancellation: %v after %v", err, time.Since(start))
	}
}

func TestPolicyFields(t *testing.T) {
	for _, raw := range []string{`{"url":"first","url":"second"}`, `{"URL":"alternate"}`, `{"url":"a","cert":"unexpected"}`} {
		if policyFields([]byte(raw), "url") != nil {
			t.Fatal("accepted ambiguous or unsupported policy", raw)
		}
	}
}
