package backends

import (
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

func TestGRPCWithTLSOption(t *testing.T) {
	_, port := startGRPC(t, NewAuthServiceAPI())

	prev := log.GetLevel()
	log.SetLevel(log.WarnLevel) // the checks below need the warnings
	t.Cleanup(func() { log.SetLevel(prev) })
	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)
	opts := func(kv ...string) map[string]string {
		m := map[string]string{"grpc_host": "127.0.0.1", "grpc_port": port, "grpc_dial_timeout_ms": "300", "grpc_fail_on_dial_error": "true"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	warned := func(sub string) bool {
		for _, e := range hook.AllEntries() {
			if e.Level == log.WarnLevel && strings.Contains(e.Message, sub) {
				return true
			}
		}
		return false
	}

	// Not set, no CA: plaintext as before, with a warning.
	hook.Reset()
	g, err := NewGRPC(opts(), log.InfoLevel)
	require.NoError(t, err)
	g.Halt()
	require.True(t, warned("no grpc_ca_cert"))

	// false: plaintext, with a warning.
	hook.Reset()
	g, err = NewGRPC(opts("grpc_with_tls", "false"), log.InfoLevel)
	require.NoError(t, err)
	g.Halt()
	require.True(t, warned("grpc_with_tls is false"))

	// true: TLS is required, so the dial to a plaintext server fails (system roots, no CA).
	hook.Reset()
	_, err = NewGRPC(opts("grpc_with_tls", "true"), log.InfoLevel)
	require.Error(t, err)
	require.False(t, warned("insecure grpc client"))

	// false with a TLS file option: plaintext, and a warning that the file has no effect. The file
	// is not read.
	for _, option := range []string{"grpc_ca_cert", "grpc_tls_cert", "grpc_tls_key"} {
		hook.Reset()
		g, err = NewGRPC(opts("grpc_with_tls", "false", option, "/nonexistent"), log.InfoLevel)
		require.NoError(t, err, option)
		g.Halt()
		require.True(t, warned(option+" has no effect"), option)
	}

	// A value that is not true or false: an init error.
	for _, v := range []string{"maybe", ""} {
		_, err = NewGRPC(opts("grpc_with_tls", v), log.InfoLevel)
		require.ErrorContains(t, err, "grpc_with_tls", v)
	}
}

// With a CA, grpc_with_tls true and unset (a CA selects TLS) reach a TLS server. Without that CA
// the dial fails: the server certificate is not signed by a system root, nor by another CA.
func TestGRPCWithTLSServer(t *testing.T) {
	// The httptest server only provides a self-signed certificate for 127.0.0.1.
	certSrv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certSrv.Close)
	ca := writeCA(t, certSrv)
	_, port := startGRPC(t, NewAuthServiceAPI(), grpc.Creds(credentials.NewServerTLSFromCert(&certSrv.TLS.Certificates[0])))

	opts := func(kv ...string) map[string]string {
		m := map[string]string{"grpc_host": "127.0.0.1", "grpc_port": port, "grpc_dial_timeout_ms": "1000", "grpc_fail_on_dial_error": "true"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for name, o := range map[string]map[string]string{
		"unset with CA": opts("grpc_ca_cert", ca),
		"true with CA":  opts("grpc_with_tls", "true", "grpc_ca_cert", ca),
	} {
		g, err := NewGRPC(o, log.InfoLevel)
		require.NoError(t, err, name)
		ok, err := g.GetUser("u", "p", "c")
		require.NoError(t, err, name)
		require.False(t, ok, name) // the stub service answers, whatever its verdict
		g.Halt()
	}
	// The CA file replaces the system roots: another CA does not verify the server, with or
	// without grpc_with_tls.
	otherCA := writeOtherCA(t)
	for name, o := range map[string]map[string]string{
		"true without CA":     opts("grpc_with_tls", "true"),
		"unset with other CA": opts("grpc_ca_cert", otherCA),
		"true with other CA":  opts("grpc_with_tls", "true", "grpc_ca_cert", otherCA),
	} {
		_, err := NewGRPC(o, log.InfoLevel)
		require.Error(t, err, name)
	}
}
