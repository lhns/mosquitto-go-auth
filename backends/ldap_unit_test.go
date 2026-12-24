package backends

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// These tests use the fake LDAP server of ldap_fake_test.go and need no LDAP server.

var errLDAPNet = ldap.NewError(ldap.ErrorNetwork, errors.New("network down"))

// A search error that is not an answer of the server fails the request and drops the service
// connection: the next request connects again, and nothing repeats the search.
func TestLDAPSearchConnectionErrors(t *testing.T) {
	for name, e := range map[string]error{
		"network error":   errLDAPNet,
		"plain error":     errors.New("unable to send request: write: broken pipe"),
		"EOF":             io.EOF,
		"net error":       &net.OpError{Op: "read", Err: errors.New("reset")},
		"wrapped timeout": ldap.NewError(ldap.ErrorNetwork, errors.New("ldap: connection timed out")),
	} {
		t.Run(name, func(t *testing.T) {
			srv := &fakeLDAPServer{searchErrs: []error{nil, e}}
			l := newFakeLDAP(t, srv)

			ok, err := l.GetSuperuser("user")
			require.NoError(t, err)
			require.True(t, ok)
			ok, err = l.GetSuperuser("user")
			require.Error(t, err)
			require.False(t, ok)
			require.Nil(t, l.client)
			require.True(t, srv.conns[0].closed)
			require.Equal(t, 2, srv.conns[0].searches, "the search is not repeated")
			require.Len(t, srv.conns, 1, "no reconnect inside the failed request")

			ok, err = l.GetSuperuser("user")
			require.NoError(t, err)
			require.True(t, ok)
			require.Len(t, srv.conns, 2)
			require.Equal(t, []string{fakeServiceDN}, srv.conns[1].binds)
			require.Zero(t, srv.closedSearches, "a search ran on a closed connection")
		})
	}

	t.Run("answer of the server keeps the connection", func(t *testing.T) {
		srv := &fakeLDAPServer{searchErrs: []error{ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))}}
		l := newFakeLDAP(t, srv)
		ok, err := l.GetSuperuser("user")
		require.NoError(t, err)
		require.False(t, ok)
		require.NotNil(t, l.client)
		require.Len(t, srv.conns, 1)

		// Any other server result is an error, and the connection stays.
		srv.searchErrs = []error{ldap.NewError(ldap.LDAPResultBusy, errors.New("busy"))}
		_, err = l.GetSuperuser("user")
		require.Error(t, err)
		require.NotNil(t, l.client)
		require.False(t, srv.conns[0].closed)
	})

	t.Run("a user connection never serves a search", func(t *testing.T) {
		srv := &fakeLDAPServer{}
		l := newFakeLDAP(t, srv)
		for i := 0; i < 3; i++ {
			_, err := l.GetUser("user", "secret", "c")
			require.NoError(t, err)
		}
		l.Halt()
		for _, c := range srv.conns[1:] {
			require.Equal(t, []string{fakeUserDN}, c.binds)
			require.Zero(t, c.searches)
			require.Zero(t, c.probes, "only the service bind is checked")
			require.True(t, c.closed, "a user connection is closed after the bind")
		}
	})
}

// The halted-backend error is gone on purpose: after Halt no check is called, so Halt only closes.
func TestLDAPHalt(t *testing.T) {
	srv := &fakeLDAPServer{}
	l := newFakeLDAP(t, srv)
	l.Halt()
	l.Halt()
	require.True(t, srv.conns[0].closed)
	require.Nil(t, l.client)
}

func TestLDAPTimeoutOption(t *testing.T) {
	for v, want := range map[string]time.Duration{
		// Not set and invalid values: 10 seconds.
		"":   10 * time.Second,
		"3":  3 * time.Second,
		"0":  0, // no plugin limit
		"-1": 10 * time.Second,
		"x":  10 * time.Second,
		// The largest number of seconds that a duration holds, and the first one above it.
		"9223372036": 9223372036 * time.Second,
		"9223372037": 10 * time.Second,
	} {
		opts := map[string]string{
			"ldap_user_dn": "ou=people", "ldap_bind_dn": fakeServiceDN, "ldap_bind_password": "pw", "ldap_user_filter": "(cn=%s)",
		}
		if v != "" {
			opts["ldap_timeout"] = v
		}
		l, err := NewLDAPWithFactory(opts, log.ErrorLevel, (&fakeLDAPServer{}).factory)
		require.NoError(t, err)
		require.Equal(t, want, l.Timeout, v)
	}
}

// A server that accepts the connection but never answers: the service bind ends at ldap_timeout.
func TestLDAPTimeoutStalledServer(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	var conns []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})

	start := time.Now()
	_, err = NewLDAP(map[string]string{
		"ldap_url": "ldap://" + lis.Addr().String(), "ldap_timeout": "1",
		"ldap_user_dn": "ou=people", "ldap_bind_dn": fakeServiceDN, "ldap_bind_password": "pw", "ldap_user_filter": "(cn=%s)",
	}, log.ErrorLevel)
	require.Error(t, err)
	require.Less(t, time.Since(start), 5*time.Second)
}

// A failed search does not log the username: with a jwt backend it can be a token. The network
// error quotes the filter, which holds the username.
func TestLDAPNetworkErrorRedaction(t *testing.T) {
	srv := &fakeLDAPServer{onSearch: func(r *ldap.SearchRequest) error {
		return ldap.NewError(ldap.ErrorNetwork, fmt.Errorf("bad filter %s", r.Filter))
	}}
	l := newFakeLDAP(t, srv)
	l.hideToken = true
	hook := captureDebugLogs(t)

	_, userErr := l.GetUser(longToken, "pw", "cid")
	_, superErr := l.GetSuperuser(longToken)
	_, aclErr := l.CheckAcl(longToken, "t", "cid", 1)
	for _, err := range []error{userErr, superErr, aclErr} {
		require.Error(t, err)
	}
	requireNoTokenLeak(t, hook, longToken, userErr, superErr, aclErr)
}

// wireLDAPServer answers a bind with success. On the first connection it resets the socket when
// the search after verifyBind comes. On a later connection it answers a search with one entry.
func wireLDAPServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	var conns atomic.Int32
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			n := conns.Add(1)
			go func(c net.Conn, first bool) {
				defer c.Close()
				searches := 0
				buf := make([]byte, 4096)
				for {
					m, err := c.Read(buf)
					if err != nil || m < 2 {
						return
					}
					// LDAPMessage: SEQUENCE, length, messageID (INTEGER, 1 byte), protocolOp tag.
					off := 2
					if buf[1]&0x80 != 0 {
						off += int(buf[1] & 0x7f)
					}
					id, op := buf[off+2], buf[off+3]
					switch op {
					case 0x60: // bind request: success
						_, _ = c.Write([]byte{0x30, 0x0c, 0x02, 0x01, id, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
					case 0x63: // search request
						searches++
						// The first search is verifyBind.
						if first && searches == 2 {
							_ = c.(*net.TCPConn).SetLinger(0) // reset, not a clean close
							return
						}
						_, _ = c.Write([]byte{0x30, 0x0a, 0x02, 0x01, id, 0x64, 0x05, 0x04, 0x01, 'a', 0x30, 0x00})
						_, _ = c.Write([]byte{0x30, 0x0c, 0x02, 0x01, id, 0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
					default: // unbind and others
						return
					}
				}
			}(c, n == 1)
		}
	}()
	return lis.Addr().String(), &conns
}

// A real socket reset during a search: go-ldap returns a plain error, the request fails and the
// next request reconnects.
func TestLDAPSocketResetReconnects(t *testing.T) {
	addr, conns := wireLDAPServer(t)
	l, err := NewLDAP(map[string]string{
		"ldap_url": "ldap://" + addr, "ldap_timeout": "5",
		"ldap_user_dn": "ou=people", "ldap_bind_dn": fakeServiceDN, "ldap_bind_password": "pw",
		"ldap_user_filter": "(cn=%s)", "ldap_superuser_filter": "(cn=%s)",
	}, log.ErrorLevel)
	require.NoError(t, err)
	defer l.Halt()

	ok, err := l.GetSuperuser("user")
	require.Error(t, err)
	require.False(t, ok)
	require.EqualValues(t, 1, conns.Load())

	ok, err = l.GetSuperuser("user")
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 2, conns.Load())
}

// The result codes of the user bind: a refusal is a denial, any other result is an error.
func TestLDAPUserBindResultCodes(t *testing.T) {
	srv := &fakeLDAPServer{}
	l := newFakeLDAP(t, srv)
	for c, denial := range map[uint16]bool{
		ldap.LDAPResultInvalidCredentials:          true,
		ldap.LDAPResultNoSuchObject:                true,
		ldap.LDAPResultInvalidDNSyntax:             true,
		ldap.ErrorEmptyPassword:                    true,
		ldap.LDAPResultConstraintViolation:         true,
		ldap.LDAPResultInappropriateAuthentication: true,
		ldap.LDAPResultInsufficientAccessRights:    true,
		ldap.LDAPResultBusy:                        false,
		ldap.LDAPResultUnavailable:                 false,
		ldap.LDAPResultUnwillingToPerform:          false,
		ldap.LDAPResultOther:                       false,
	} {
		srv.bindErrs = []error{ldap.NewError(c, errors.New("bind result"))}
		ok, err := l.GetUser("user", "secret", "c")
		require.False(t, ok, c)
		require.Equal(t, !denial, err != nil, "code %d: %v", c, err)
	}

	// A network error, also a plain one, is an error and not a denial.
	for _, e := range []error{errLDAPNet, &net.OpError{Op: "read", Err: errors.New("reset")}} {
		srv.bindErrs = []error{e}
		ok, err := l.GetUser("user", "secret", "c")
		require.Error(t, err)
		require.False(t, ok)
	}

	// The service bind is not a user bind: a refusal there is an error.
	srv.bindErrs = []error{ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("refused"))}
	_, err := NewLDAPWithFactory(map[string]string{
		"ldap_user_dn": "ou=people", "ldap_bind_dn": fakeServiceDN, "ldap_bind_password": "pw", "ldap_user_filter": "(cn=%s)",
	}, log.ErrorLevel, srv.factory)
	require.Error(t, err)
}

// A refused user bind is logged at debug level only, with the result code name and no message of the server.
func TestLDAPUserBindRefusalLog(t *testing.T) {
	srv := &fakeLDAPServer{}
	l := newFakeLDAP(t, srv)
	srv.bindErrs = []error{ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials for "+fakeUserDN))}
	hook := captureDebugLogs(t)
	ok, err := l.GetUser("user", "bad", "c")
	require.NoError(t, err)
	require.False(t, ok)
	for _, e := range hook.AllEntries() {
		require.Less(t, log.ErrorLevel, e.Level, "a refusal must not log at error level: %s", e.Message)
		require.NotContains(t, e.Message, fakeUserDN)
	}
	require.True(t, logsContain(hook, "LDAP user bind refused: Invalid Credentials"))
}

// With a jwt backend, the error of a user bind that is not a refusal does not hold the username.
func TestLDAPUserBindErrorRedaction(t *testing.T) {
	srv := &fakeLDAPServer{}
	l := newFakeLDAP(t, srv)
	l.hideToken = true
	srv.bindErrs = []error{ldap.NewError(ldap.LDAPResultUnwillingToPerform, fmt.Errorf("unwilling for %s", longToken))}
	hook := captureDebugLogs(t)
	ok, err := l.GetUser(longToken, "pw", "c")
	require.Error(t, err)
	require.False(t, ok)
	requireNoTokenLeak(t, hook, longToken, err)
}
