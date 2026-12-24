package backends

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// loadCAPool trusts only the file, not the system roots.
func TestLoadCAPool(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	pool, err := loadCAPool(writeCA(t, srv))
	require.NoError(t, err)
	require.Len(t, pool.Subjects(), 1) //nolint:staticcheck // only the count matters

	_, err = loadCAPool(writeCA(t, srv) + ".missing")
	require.ErrorContains(t, err, "cannot read the CA file")
}
