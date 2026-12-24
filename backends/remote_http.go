package backends

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	h "net/http"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
)

const (
	// maxRemoteBody is the largest response body that a remote check reads.
	maxRemoteBody = 1 << 20
	// maxRemoteDrain is the largest number of unread bytes that are discarded
	// before a body is closed, so the connection can be used again.
	maxRemoteDrain = 4096
)

var errRemoteBodyTooLarge = errors.New("remote check: response body too large")

// newRemoteClient builds the client of a remote backend. With verifyPeer false the server
// certificate is not checked. With roots set, the server certificate is checked against roots
// (otherwise against the system roots). Redirects are not followed: a 3xx response is returned
// as it is.
func newRemoteClient(timeout int, verifyPeer bool, roots *x509.CertPool) *h.Client {
	tr, ok := h.DefaultTransport.(*h.Transport)
	if ok {
		tr = tr.Clone()
	} else {
		tr = &h.Transport{}
	}
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: !verifyPeer, RootCAs: roots}
	return &h.Client{
		Timeout:       time.Duration(timeout) * time.Second,
		Transport:     tr,
		CheckRedirect: func(*h.Request, []*h.Request) error { return h.ErrUseLastResponse },
	}
}

// warnNoEffect warns that a TLS file option is set but not used, so a typo or a leftover does not
// pass unnoticed.
func warnNoEffect(option, reason string) {
	log.Warnf("%s has no effect: %s", option, reason)
}

// remoteRootCAs checks the TLS options of a remote backend (prefix is "http" or "jwt") and returns
// the roots for the server certificate: the pool of <prefix>_ca_cert, or nil for the system roots.
// The file is read only if it takes effect (with_tls and verify_peer true): then a bad file is an
// error. Otherwise a set file only gets a warning.
func remoteRootCAs(prefix string, withTLS, verifyPeer bool, caCert string) (*x509.CertPool, error) {
	if withTLS && !verifyPeer {
		log.Warnf("%s_with_tls is true and %s_verify_peer is false: the plugin does not check the server certificate. "+
			"Set %s_verify_peer to true (and %s_ca_cert for a private CA).", prefix, prefix, prefix, prefix)
	}
	if caCert == "" {
		return nil, nil
	}
	switch {
	case !withTLS:
		warnNoEffect(prefix+"_ca_cert", prefix+"_with_tls is false")
	case !verifyPeer:
		warnNoEffect(prefix+"_ca_cert", prefix+"_verify_peer is false")
	default:
		pool, err := loadCAPool(caCert)
		return pool, errors.Wrap(err, prefix+"_ca_cert")
	}
	return nil, nil
}

// doRemote sends req and returns the status code and the body. A 3xx (the client does not follow
// redirects) and a 5xx status are errors ("error code: N", with no URL or header in the text), so
// they are never taken for a denial. Another status that is not 2xx (a 4xx) is returned without
// a body. The body of a 2xx is read, and at most maxRemoteBody bytes are accepted: a longer body
// gives errRemoteBodyTooLarge. The response body is always closed.
func doRemote(c *h.Client, req *h.Request) (int, []byte, error) {
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		_, _ = io.CopyN(io.Discard, resp.Body, maxRemoteDrain)
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= 500 || resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, nil, errors.Errorf("error code: %d", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteBody+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if len(body) > maxRemoteBody {
		return resp.StatusCode, nil, errRemoteBodyTooLarge
	}
	return resp.StatusCode, body, nil
}
