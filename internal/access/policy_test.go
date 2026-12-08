package access

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/url"
	"testing"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

const id = "3e56362a-159b-4791-a05c-c691ebcce738"

func peerContext(ip string, verified bool, identity string) context.Context {
	st := tls.ConnectionState{HandshakeComplete: true}
	if verified {
		u, _ := url.Parse("urn:uuid:" + identity)
		st.VerifiedChains = [][]*x509.Certificate{{{URIs: []*url.URL{u}}}}
	}
	return peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 51111}, AuthInfo: credentials.TLSInfo{State: st}})
}
func TestPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, ips, ip, certID string
		mtls, verified, want  bool
	}{
		{"source IP", `["192.0.2.12"]`, "192.0.2.12", "", false, false, true},
		{"unlisted IP", `["192.0.2.12"]`, "192.0.2.11", "", false, false, false},
		{"cert identity", `[]`, "192.0.2.11", id, true, true, true},
		{"cert mismatch", `[]`, "192.0.2.11", "different", true, true, false},
		{"cert required", `[]`, "192.0.2.11", id, true, false, false},
		{"cert and IP", `["192.0.2.12"]`, "192.0.2.11", id, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := parse([]byte(`{"nodes":{"`+id+`":`+tc.ips+`}}`), tc.mtls)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.Authorize(peerContext(tc.ip, tc.verified, tc.certID), id); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			if p.Authorize(context.Background(), id) || p.Authorize(peerContext(tc.ip, tc.verified, tc.certID), "unknown") {
				t.Fatal("unidentified peer allowed")
			}
		})
	}
}
func TestRejectBadPolicy(t *testing.T) {
	for _, doc := range []string{`{}`, `{"nodes":{}}`, `{"nodes":{"` + id + `":[]}}`, `{"nodes":{"` + id + `":null}}`, `{"nodes":{}, "nodes":{}}`, `{"Nodes":{},"nodes":{"` + id + `":["192.0.2.10"]}}`, `{"nodes":{"` + id + `":["0.0.0.0/0"]}}`, `{"nodes":{"` + id + `":["192.0.2.10"],"3e56362a-159b-4791-a05c-c691ebcce739":["192.0.2.10"]}}`} {
		if _, err := parse([]byte(doc), false); err == nil {
			t.Fatal("accepted invalid policy", doc)
		}
	}
}
