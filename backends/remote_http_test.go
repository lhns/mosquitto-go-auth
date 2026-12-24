package backends

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

// closeTracker counts the response bodies that the client closes.
type closeTracker struct {
	rt     http.RoundTripper
	opened atomic.Int32
	closed atomic.Int32
}

type trackedBody struct {
	io.ReadCloser
	t *closeTracker
}

func (b trackedBody) Close() error { b.t.closed.Add(1); return b.ReadCloser.Close() }

func (c *closeTracker) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.rt.RoundTrip(r)
	if err == nil {
		c.opened.Add(1)
		resp.Body = trackedBody{resp.Body, c}
	}
	return resp, err
}

// remoteBackend is one remote backend (http or jwt) under test: its check call, client and body tracker.
type remoteBackend struct {
	name    string
	call    func() (bool, error)
	client  *http.Client
	tracker *closeTracker
}

// newRemoteBackends returns the http backend and the jwt remote checker for srv, with extra options.
func newRemoteBackends(t *testing.T, srv *httptest.Server, mode string, extra map[string]string) []remoteBackend {
	t.Helper()
	host, port := splitHostPort(t, srv.URL)
	tls := "false"
	if strings.HasPrefix(srv.URL, "https") {
		tls = "true"
	}
	opts := map[string]string{
		"http_host": host, "http_port": port, "http_getuser_uri": "/user", "http_aclcheck_uri": "/acl",
		"http_response_mode": mode, "http_with_tls": tls,
		"jwt_host": host, "jwt_port": port, "jwt_getuser_uri": "/user", "jwt_aclcheck_uri": "/acl",
		"jwt_response_mode": mode, "jwt_with_tls": tls,
	}
	for k, v := range extra {
		opts[k] = v
	}
	hb, err := NewHTTP(opts, log.GetLevel(), "test")
	require.NoError(t, err)
	hb.Client.Transport = &closeTracker{rt: hb.Client.Transport}
	jc, err := NewRemoteJWTChecker(opts, tkOptions, "test")
	require.NoError(t, err)
	jr := jc.(*remoteJWTChecker)
	jr.client.Transport = &closeTracker{rt: jr.client.Transport}
	return []remoteBackend{
		{"http", func() (bool, error) { return hb.GetUser("u", "p", "c") }, hb.Client, hb.Client.Transport.(*closeTracker)},
		{"jwt", func() (bool, error) { return jr.GetUser("a.b.c") }, jr.client, jr.client.Transport.(*closeTracker)},
	}
}

func TestRemoteBodyLimit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mode   string
		status int
		body   string
		ok     bool
		err    bool
	}{
		{"json at the limit", "json", 200, `{"ok":true}` + strings.Repeat(" ", maxRemoteBody-11), true, false},
		{"json over the limit", "json", 200, `{"ok":true}` + strings.Repeat(" ", maxRemoteBody-10), false, true},
		{"text over the limit", "text", 200, "ok" + strings.Repeat(" ", maxRemoteBody), false, true},
		{"status over the limit", "status", 200, strings.Repeat("x", maxRemoteBody+1), false, true},
		{"large body of a 403", "status", 403, strings.Repeat("x", 4*maxRemoteBody), false, false},
		{"large body of a 500", "status", 500, strings.Repeat("x", 4*maxRemoteBody), false, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		}))
		for _, s := range newRemoteBackends(t, srv, tc.mode, nil) {
			ok, err := s.call()
			require.Equal(t, tc.ok, ok, "%s %s", s.name, tc.name)
			require.Equal(t, tc.err, err != nil, "%s %s: %v", s.name, tc.name, err)
			require.EqualValues(t, 1, s.tracker.opened.Load(), "%s %s", s.name, tc.name)
			require.EqualValues(t, 1, s.tracker.closed.Load(), "%s %s: body not closed", s.name, tc.name)
		}
		srv.Close()
	}
}

// redirectServer counts its requests and answers each one with a 307 to location.
func redirectServer(t *testing.T, hits *atomic.Int32, location string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, location, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A redirect is not followed, and the 3xx is an error: it is not a denial that the cache keeps.
func TestRemoteRedirectNotFollowed(t *testing.T) {
	var targetHits, srcHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetHits.Add(1) }))
	t.Cleanup(target.Close)
	src := redirectServer(t, &srcHits, target.URL+"/user")
	for _, s := range newRemoteBackends(t, src, "status", nil) {
		ok, err := s.call()
		require.False(t, ok, s.name)
		require.EqualError(t, err, "error code: 307", s.name)
		require.EqualValues(t, 1, s.tracker.closed.Load(), s.name)
	}
	require.EqualValues(t, 2, srcHits.Load())
	require.Zero(t, targetHits.Load())
}

// The client parses the Location header, and the error of a bad one quotes it. When the token or
// username is hidden, neither the error nor the logs hold it.
func TestRemoteRedirectLocationHidden(t *testing.T) {
	prev := log.GetLevel()
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() { log.SetLevel(prev) })
	const secret = "sentinel-secret-token"
	var hits atomic.Int32
	srv := redirectServer(t, &hits, "http://[::1/"+secret)
	host, port := splitHostPort(t, srv.URL)
	opts := map[string]string{
		"http_host": host, "http_port": port, "http_getuser_uri": "/user", "http_aclcheck_uri": "/acl",
		"jwt_host": host, "jwt_port": port, "jwt_getuser_uri": "/user", "jwt_aclcheck_uri": "/acl",
	}
	hb, err := NewHTTP(opts, log.GetLevel(), "test")
	require.NoError(t, err)
	hb.hideToken = true
	jc, err := NewRemoteJWTChecker(opts, tkOptions, "test")
	require.NoError(t, err)
	for name, call := range map[string]func() (bool, error){
		"http": func() (bool, error) { return hb.GetUser(secret, "p", "c") },
		"jwt":  func() (bool, error) { return jc.GetUser(secret) },
	} {
		hook := logtest.NewGlobal()
		ok, err := call()
		require.False(t, ok, name)
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), secret, name)
		require.Contains(t, err.Error(), "Location", name) // the error is the parse error
		for _, e := range hook.AllEntries() {
			require.NotContains(t, e.Message, secret, name)
		}
		hook.Reset()
	}
}

// A 3xx without a Location header, and a 5xx, are errors for every check; a 4xx is a denial.
func TestRemoteStatusClassification(t *testing.T) {
	for status, wantErr := range map[int]bool{300: true, 304: true, 500: true, 503: true, 401: false, 403: false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		host, port := splitHostPort(t, srv.URL)
		opts := map[string]string{
			"http_host": host, "http_port": port, "http_getuser_uri": "/u", "http_superuser_uri": "/s", "http_aclcheck_uri": "/a",
			"jwt_host": host, "jwt_port": port, "jwt_getuser_uri": "/u", "jwt_superuser_uri": "/s", "jwt_aclcheck_uri": "/a",
		}
		hb, err := NewHTTP(opts, log.GetLevel(), "test")
		require.NoError(t, err)
		jc, err := NewRemoteJWTChecker(opts, tkOptions, "test")
		require.NoError(t, err)
		calls := map[string]func() (bool, error){
			"http user":      func() (bool, error) { return hb.GetUser("u", "p", "c") },
			"http superuser": func() (bool, error) { return hb.GetSuperuser("u") },
			"http acl":       func() (bool, error) { return hb.CheckAcl("u", "t", "c", 1) },
			"jwt user":       func() (bool, error) { return jc.GetUser("a.b.c") },
			"jwt superuser":  func() (bool, error) { return jc.GetSuperuser("a.b.c") },
			"jwt acl":        func() (bool, error) { return jc.CheckAcl("a.b.c", "t", "c", 1) },
		}
		for name, call := range calls {
			ok, err := call()
			require.False(t, ok, "%s %d", name, status)
			if wantErr {
				require.EqualError(t, err, fmt.Sprintf("error code: %d", status), name)
			} else {
				require.NoError(t, err, "%s %d", name, status)
			}
		}
		srv.Close()
	}
}
