package backends

import (
	"crypto/x509"
	"os"

	"github.com/pkg/errors"
)

// loadCAPool returns the system roots plus the PEM certificates in path.
func loadCAPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(err, "cannot read the CA file")
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.Errorf("%s has no PEM certificate", path)
	}
	return pool, nil
}
