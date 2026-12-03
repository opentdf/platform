package server

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIPCTransportPoolReusesTransportsInOrder(t *testing.T) {
	pool := new(ipcTransportPool)
	var visited []int
	for i := range pool.transports {
		pool.transports[i] = recordingIPCRoundTripper(func(req *http.Request) (*http.Response, error) {
			visited = append(visited, i)
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, nil
		})
	}
	for range 2 * len(pool.transports) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://opentdf.io/policy.Service/Read", nil)
		require.NoError(t, err)
		resp, err := pool.RoundTrip(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Same(t, req, resp.Request)
	}
	assert.Equal(t, []int{0, 1, 2, 3, 0, 1, 2, 3}, visited)
}

type recordingIPCRoundTripper func(*http.Request) (*http.Response, error)

func (f recordingIPCRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
