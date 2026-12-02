package server

import (
	"net/http"
	"sync/atomic"

	"github.com/opentdf/platform/service/internal/server/memhttp"
)

// Independent connections reduce contention on the shared HTTP/2 request-write path.
const ipcTransportCount = 4

type ipcTransportPool struct {
	transports [ipcTransportCount]http.RoundTripper
	next       atomic.Uint64
}

func newIPCTransportPool(server *memhttp.Server) *ipcTransportPool {
	pool := new(ipcTransportPool)
	for i := range pool.transports {
		transport := server.Transport()
		// The in-memory transport should not negotiate gzip.
		transport.DisableCompression = true //nolint:staticcheck // memhttp uses http2.Transport for its cleartext HTTP/2 listener.
		pool.transports[i] = transport
	}
	return pool
}

func (p *ipcTransportPool) RoundTrip(req *http.Request) (*http.Response, error) {
	index := (p.next.Add(1) - 1) % uint64(len(p.transports))
	return p.transports[index].RoundTrip(req)
}

func (p *ipcTransportPool) CloseIdleConnections() {
	for _, transport := range p.transports {
		if closer, ok := transport.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}
}
