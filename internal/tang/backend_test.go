package tang

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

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
	if !validBinding(testBinding(t, relayURL, "tang", nil)) {
		t.Fatal("expected Tang envelope")
	}
	for _, b := range [][]byte{testBinding(t, "https://other.example", "tang", nil), testBinding(t, relayURL, "other", nil),
		testBinding(t, relayURL, "tang", map[string]string{"cacert": "unexpected"}), []byte("{}"), make([]byte, maxBinding+1)} {
		if validBinding(b) {
			t.Error("accepted unsupported metadata")
		}
	}
}

func TestRelayRoutesAndBounds(t *testing.T) {
	var nextStatus int = http.StatusOK
	payload := "ok"
	var calls int
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if !strings.HasPrefix(r.URL.Path, "/prefix/") || r.Header.Get("Authorization") != "" {
			t.Error("unexpected upstream request")
		}
		w.WriteHeader(nextStatus)
		w.Write([]byte(payload))
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL + "/prefix")
	client := up.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p := relay{upstream: u, thumbprint: testPin, client: client, slots: make(chan struct{}, 1)}
	request := func(method, path, body string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = relayAddr
		r.Header.Set("Authorization", "ignored")
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w.Code
	}
	for _, test := range []struct {
		method, path, body string
		code               int
	}{
		{"GET", "/adv/" + testPin, "", 200}, {"POST", "/rec/" + testPin, "{}", 200},
		{"POST", "/rec/" + testPin, strings.Repeat("a", 8193), 400}, {"GET", "/version", "", 404},
		{"GET", "/adv/" + testPin + "?query", "", 400}, {"GET", "/rec/" + testPin, "", 404},
		{"GET", "/adv/untrusted", "", 404}, {"POST", "/rec/" + testPin + "/extra", "{}", 404},
	} {
		if got := request(test.method, test.path, test.body); got != test.code {
			t.Errorf("%s %s = %d, want %d", test.method, test.path, got, test.code)
		}
	}
	if calls != 2 {
		t.Errorf("expected exactly two authorized upstream requests, got %d", calls)
	}
	payload = strings.Repeat("a", 65<<10)
	if got := request("GET", "/adv/"+testPin, ""); got != 502 {
		t.Errorf("large response: %d", got)
	}
	nextStatus = 302
	if got := request("GET", "/adv/"+testPin, ""); got != 502 {
		t.Errorf("redirect response: %d", got)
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
