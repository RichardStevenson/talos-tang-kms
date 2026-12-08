// Package access binds each KMS request to a provisioned node identity.
package access

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

var uuidPattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

type Policy struct {
	nodes       map[string]map[netip.Addr]bool
	requireCert bool
}

func Load(path string, requireCert bool) (*Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open node policy: %w", err)
	}
	defer f.Close()
	const maxSize = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(data) > maxSize {
		return nil, errors.New("cannot read node policy within 1 MiB limit")
	}
	return parse(data, requireCert)
}

func parse(data []byte, requireCert bool) (*Policy, error) {
	var doc struct {
		Nodes map[string][]string `json:"nodes"`
	}
	if err := decodeStrict(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid node policy: %w", err)
	}
	if len(doc.Nodes) == 0 {
		return nil, errors.New("node policy requires enrolled nodes")
	}
	p := &Policy{nodes: make(map[string]map[netip.Addr]bool), requireCert: requireCert}
	owners := map[netip.Addr]string{}
	for id, addrs := range doc.Nodes {
		if !uuidPattern.MatchString(id) {
			return nil, errors.New("node policy requires lowercase canonical UUIDs")
		}
		if addrs == nil || (!requireCert && len(addrs) == 0) {
			return nil, errors.New("node policy requires a peer address list (nonempty in IP mode)")
		}
		set := map[netip.Addr]bool{}
		for _, entry := range addrs {
			addr, err := netip.ParseAddr(entry)
			if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
				return nil, errors.New("node policy requires unicast IP literals")
			}
			addr = addr.Unmap()
			if set[addr] {
				return nil, errors.New("repeated peer IP in node entry")
			}
			if _, ok := owners[addr]; ok && !requireCert {
				return nil, errors.New("peer IP assigned to multiple nodes in IP mode")
			}
			set[addr] = true
			owners[addr] = id
		}
		p.nodes[id] = set
	}
	return p, nil
}

// Authorize uses only transport-authenticated inputs or the kernel-observed peer address.
// Forwarded gRPC metadata is deliberately outside the trust boundary.
func (p *Policy) Authorize(ctx context.Context, id string) bool {
	allowed, ok := p.nodes[id]
	if !ok {
		return false
	}
	pr, ok := peer.FromContext(ctx)
	if !ok || pr == nil {
		return false
	}
	ti, ok := pr.AuthInfo.(credentials.TLSInfo)
	if !ok || !ti.State.HandshakeComplete {
		return false
	}
	if p.requireCert && !certMatches(ti.State, id) {
		return false
	}
	if len(allowed) == 0 {
		return p.requireCert
	}
	addr, ok := pr.Addr.(*net.TCPAddr)
	if !ok || addr == nil {
		return false
	}
	return allowed[addr.AddrPort().Addr().Unmap()]
}

func certMatches(state tls.ConnectionState, id string) bool {
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return false
	}
	uris := state.VerifiedChains[0][0].URIs
	return len(uris) == 1 && uris[0] != nil && uris[0].String() == "urn:uuid:"+id
}
