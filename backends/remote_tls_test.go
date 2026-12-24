package backends

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRemoteTLSOptions(t *testing.T) {
	// The warning checks need the warn level and a clean hook list, whatever
	// earlier tests set. Restore both at the end.
	oldLevel := log.GetLevel()
	oldHooks := log.StandardLogger().ReplaceHooks(make(log.LevelHooks))
	log.SetLevel(log.WarnLevel)
	t.Cleanup(func() {
		log.SetLevel(oldLevel)
		log.StandardLogger().ReplaceHooks(oldHooks)
	})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	ca := writeCA(t, srv)
	wrongCA := writeOtherCA(t)
	badPEM := filepath.Join(t.TempDir(), "bad.pem")
	require.NoError(t, os.WriteFile(badPEM, []byte("not a certificate"), 0o600))
	host, port := splitHostPort(t, srv.URL)

	for _, prefix := range []string{"http_", "jwt_"} {
		// build returns the check function of one backend with the TLS options kv.
		build := func(kv ...string) (func() (bool, error), error) {
			o := map[string]string{
				prefix + "host": host, prefix + "port": port, prefix + "with_tls": "true",
				prefix + "getuser_uri": "/u", prefix + "aclcheck_uri": "/a",
			}
			for i := 0; i < len(kv); i += 2 {
				o[prefix+kv[i]] = kv[i+1]
			}
			if prefix == "http_" {
				b, err := NewHTTP(o, log.GetLevel(), "test")
				return func() (bool, error) { return b.GetUser("u", "p", "c") }, err
			}
			c, err := NewRemoteJWTChecker(o, tkOptions, "test")
			return func() (bool, error) { return c.GetUser("a.b.c") }, err
		}

		t.Run(prefix+"verify with CA", func(t *testing.T) {
			call, err := build("verify_peer", "true", "ca_cert", ca)
			require.NoError(t, err)
			ok, err := call()
			assert.NoError(t, err)
			assert.True(t, ok)
		})
		t.Run(prefix+"verify without CA fails", func(t *testing.T) {
			call, err := build("verify_peer", "true")
			require.NoError(t, err)
			ok, err := call()
			assert.False(t, ok)
			assert.Error(t, err)
		})
		t.Run(prefix+"verify with wrong CA fails", func(t *testing.T) {
			call, err := build("verify_peer", "true", "ca_cert", wrongCA)
			require.NoError(t, err)
			ok, err := call()
			assert.False(t, ok)
			assert.Error(t, err)
		})
		t.Run(prefix+"verify with CA and host name mismatch fails", func(t *testing.T) {
			// The test certificate covers 127.0.0.1 and not localhost.
			call, err := build("verify_peer", "true", "ca_cert", ca, "host", "localhost")
			require.NoError(t, err)
			ok, err := call()
			assert.False(t, ok)
			assert.Error(t, err)
		})
		t.Run(prefix+"verify off with unrelated CA succeeds", func(t *testing.T) {
			call, err := build("ca_cert", wrongCA)
			require.NoError(t, err)
			ok, err := call()
			assert.NoError(t, err)
			assert.True(t, ok)
		})
		t.Run(prefix+"verify off warns once", func(t *testing.T) {
			hook := logtest.NewGlobal()
			call, err := build()
			require.NoError(t, err)
			ok, err := call()
			assert.NoError(t, err)
			assert.True(t, ok)
			assert.Equal(t, 1, countWarn(hook, "does not check the server certificate"))
			assert.Equal(t, 0, countWarn(hook, "has no effect"))
		})
		t.Run(prefix+"CA with verify off warns, stays unverified", func(t *testing.T) {
			hook := logtest.NewGlobal()
			call, err := build("ca_cert", ca)
			require.NoError(t, err)
			ok, err := call()
			assert.NoError(t, err)
			assert.True(t, ok)
			assert.Equal(t, 1, countWarn(hook, "does not check the server certificate"))
			assert.Equal(t, 1, countWarn(hook, prefix+"ca_cert has no effect: "+prefix+"verify_peer is false"))
		})
		t.Run(prefix+"CA with TLS off warns", func(t *testing.T) {
			hook := logtest.NewGlobal()
			_, err := build("with_tls", "false", "verify_peer", "true", "ca_cert", ca)
			require.NoError(t, err)
			assert.Equal(t, 1, countWarn(hook, prefix+"ca_cert has no effect: "+prefix+"with_tls is false"))
		})
		t.Run(prefix+"bad CA file", func(t *testing.T) {
			missing := filepath.Join(t.TempDir(), "missing.pem")
			// The file would be used: the start fails.
			for _, p := range []string{missing, badPEM} {
				_, err := build("verify_peer", "true", "ca_cert", p)
				require.Error(t, err)
				assert.Contains(t, err.Error(), prefix+"ca_cert")
				assert.NotContains(t, err.Error(), "not a certificate")
			}
			// The file has no effect (verify_peer false, or no TLS): it is not read, the start works.
			for _, kv := range [][]string{{"ca_cert", missing}, {"ca_cert", badPEM}, {"with_tls", "false", "verify_peer", "true", "ca_cert", badPEM}} {
				hook := logtest.NewGlobal()
				_, err := build(kv...)
				require.NoError(t, err, kv)
				assert.Equal(t, 1, countWarn(hook, prefix+"ca_cert has no effect"), kv)
			}
		})
	}
}
