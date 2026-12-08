// Package tang provides Tang-only key binding using the distribution's Clevis
// and José packages on Linux. It requires /usr/bin/clevis-{encrypt,decrypt}-tang,
// their packaged helpers, and a writable /tmp for shell here-documents.
//
// Only the internal loopback URL is recorded in a binding. Every replica reserves
// the same port in its own network namespace, so tokens survive failover. The Go
// relay connects to the configured upstream with the system CA roots (including
// SSL_CERT_FILE when set). Children receive no proxy, credential or TLS environment.
// The caller authenticates the entire stored binding before passing it to Unseal.
package tang

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	relayAddr    = "127.0.0.1:18465"
	relayURL     = "http://" + relayAddr
	maxBinding   = 8192
	maxPlaintext = 2048
	maxDuration  = 8 * time.Second
	encryptPin   = "/usr/bin/clevis-encrypt-tang"
	decryptPin   = "/usr/bin/clevis-decrypt-tang"
)

type Backend struct {
	server    *http.Server
	transport *http.Transport
	config    string
}

func New(endpoint, thumbprint string) (*Backend, error) {
	upstream, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if !validThumbprint(thumbprint) {
		return nil, errors.New("Tang signing thumbprint must be an unpadded base64url SHA-256 thumbprint")
	}
	for _, path := range []string{encryptPin, decryptPin} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			return nil, fmt.Errorf("required executable unavailable: %s", path)
		}
	}

	l, err := net.Listen("tcp4", relayAddr)
	if err != nil {
		return nil, fmt.Errorf("listen for local Tang helper: %w", err)
	}
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 8, MaxConnsPerHost: 16,
		MaxResponseHeaderBytes: 16 << 10, DisableCompression: true,
	}
	client := &http.Client{Transport: transport, Timeout: maxDuration,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	cfg, _ := json.Marshal(map[string]string{"url": relayURL, "thp": thumbprint})
	b := &Backend{transport: transport, config: string(cfg), server: &http.Server{
		Handler:           &relay{upstream: upstream, thumbprint: thumbprint, client: client, slots: make(chan struct{}, 16)},
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second,
		WriteTimeout: 9 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192,
	}}
	go b.server.Serve(l)
	return b, nil
}

func (b *Backend) Close() error {
	err := b.server.Close()
	b.transport.CloseIdleConnections()
	return err
}

func parseEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(raw, "?#%\\") || u.Opaque != "" {
		return nil, errors.New("Tang endpoint must be an absolute HTTP(S) URL without credentials, escapes, query or fragment")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	for _, part := range strings.Split(strings.TrimPrefix(u.Path, "/"), "/") {
		if part == "." || part == ".." || (part == "" && u.Path != "") {
			return nil, errors.New("invalid Tang endpoint path")
		}
	}
	return u, nil
}

func validThumbprint(s string) bool {
	if len(s) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == 32
}

func (b *Backend) Seal(ctx context.Context, data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > maxPlaintext {
		return nil, errors.New("invalid Tang plaintext size")
	}
	// Do not pass -y: Clevis must verify the signing-key thumbprint.
	out, err := runPin(ctx, encryptPin, []string{b.config}, data, maxBinding)
	if err != nil {
		return nil, err
	}
	out = bytes.TrimSpace(out)
	if !validBinding(out) {
		return nil, errors.New("unexpected Tang binding format")
	}
	return out, nil
}

func (b *Backend) Unseal(ctx context.Context, data []byte) ([]byte, error) {
	if !validBinding(data) {
		return nil, errors.New("unexpected Tang binding format")
	}
	return runPin(ctx, decryptPin, nil, data, maxPlaintext)
}

// Constrain both the pin and the helper's outbound HTTP request. Only metadata
// emitted by Seal is supported. In particular no caller-supplied TLS paths,
// nested pins, compression algorithms, query components or alternative URL.
func validBinding(binding []byte) bool {
	if len(binding) == 0 || len(binding) > maxBinding {
		return false
	}
	p := bytes.SplitN(binding, []byte("."), 6)
	if len(p) != 5 || len(p[1]) != 0 || len(p[3]) == 0 {
		return false
	}
	b64 := base64.RawURLEncoding.Strict()
	h, err := b64.DecodeString(string(p[0]))
	if err != nil {
		return false
	}
	for _, i := range []int{2, 3, 4} {
		v, err := b64.DecodeString(string(p[i]))
		if err != nil || (i == 2 && len(v) != 12) || (i == 4 && len(v) != 16) {
			return false
		}
	}
	header := policyFields(h, "alg", "enc", "kid", "epk", "clevis")
	clevis := policyFields(header["clevis"], "pin", "tang")
	tang := policyFields(clevis["tang"], "url", "adv")
	return stringField(header["alg"]) == "ECDH-ES" && stringField(header["enc"]) == "A256GCM" &&
		validThumbprint(stringField(header["kid"])) && objectField(header["epk"]) &&
		stringField(clevis["pin"]) == "tang" && stringField(tang["url"]) == relayURL && objectField(tang["adv"])
}

// The Go validator and the native JOSE parser must agree on security-relevant
// fields. Require exact, case-sensitive names and reject duplicates at each
// level where the application selects a pin, destination or algorithm.
func policyFields(raw []byte, allowed ...string) map[string]json.RawMessage {
	if !json.Valid(raw) {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return nil
	}
	fields := make(map[string]json.RawMessage, len(allowed))
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || !slices.Contains(allowed, name) || fields[name] != nil {
			return nil
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil
		}
		fields[name] = value
	}
	return fields
}

func stringField(raw json.RawMessage) string {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value
}

func objectField(raw json.RawMessage) bool { return len(raw) > 0 && raw[0] == '{' }

type limitedOutput struct {
	data     bytes.Buffer
	limit    int
	exceeded bool
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.data.Len() {
		w.exceeded = true
		return 0, errors.New("helper output too large")
	}
	return w.data.Write(p)
}

func runPin(ctx context.Context, path string, args []string, in []byte, limit int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "CURL_HOME=/nonexistent", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(in)
	out := limitedOutput{limit: limit}
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// The upstream CLI's diagnostics are intentionally excluded: they
		// may contain token-derived data. Callers can safely log this error.
		return nil, errors.New("Tang helper failed")
	}
	if out.exceeded || out.data.Len() == 0 {
		return nil, errors.New("invalid Tang helper output")
	}
	return out.data.Bytes(), nil
}
