package backends

import (
	"crypto/x509"
	"os"

	"github.com/pkg/errors"
)

// loadCAPool returns a pool with only the PEM certificates in path. Like curl --cacert and
// Mosquitto's cafile, the file replaces the system roots: a public CA must not be able to issue a
// certificate that the plugin accepts for a server with a private CA.
func loadCAPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(err, "cannot read the CA file")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.Errorf("%s has no PEM certificate", path)
	}
	return pool, nil
}
