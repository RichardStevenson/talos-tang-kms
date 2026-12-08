package tang

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Pin binaries know only relayURL. The upstream destination and allowed request
// shapes are chosen here. The optional newer /version probe deliberately sees a
// 404; this keeps the exchange advertisement in the encrypted binding so older
// hidden exchange keys remain recoverable across rotation.
type relay struct {
	upstream   *url.URL
	thumbprint string
	client     *http.Client
	slots      chan struct{}
}

func (p *relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if r.Host != relayAddr || r.RequestURI != path || r.URL.IsAbs() {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	seal := r.Method == http.MethodGet && path == "/adv/"+p.thumbprint
	kid, recoveryPath := strings.CutPrefix(path, "/rec/")
	recoverKey := r.Method == http.MethodPost && recoveryPath && validThumbprint(kid)
	if !seal && !recoverKey {
		http.NotFound(w, r)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	var body []byte
	if recoverKey {
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		if err != nil || len(body) == 0 {
			http.Error(w, "invalid recovery request", http.StatusBadRequest)
			return
		}
	}
	u := *p.upstream
	u.Path += path
	req, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, "invalid upstream", http.StatusInternalServerError)
		return
	}
	if recoverKey {
		req.Header.Set("Content-Type", "application/jwk+json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		http.Error(w, "Tang unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		http.Error(w, "Tang unavailable", http.StatusBadGateway)
		return
	}
	const maxResponse = 64 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		http.Error(w, "invalid Tang response", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}
