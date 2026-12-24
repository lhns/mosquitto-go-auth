package backends

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// fakeLDAPConn answers searches from a script. Each connection made by the factory shares it.
type fakeLDAPConn struct {
	srv *fakeLDAPServer
}

type fakeLDAPServer struct {
	dials    int
	binds    int
	searches int
	// searchErrs are returned by the first searches, in order; later searches succeed.
	searchErrs []error
	// bindErrs are returned by the binds of the service account, in order (nil: success).
	bindErrs []error
}

func (c *fakeLDAPConn) Close() error { return nil }

func (c *fakeLDAPConn) Bind(username, password string) error {
	s := c.srv
	s.binds++
	if len(s.bindErrs) > 0 {
		err := s.bindErrs[0]
		s.bindErrs = s.bindErrs[1:]
		return err
	}
	return nil
}

func (c *fakeLDAPConn) Search(*ldap.SearchRequest) (*ldap.SearchResult, error) {
	s := c.srv
	s.searches++
	if len(s.searchErrs) > 0 {
		err := s.searchErrs[0]
		s.searchErrs = s.searchErrs[1:]
		if err != nil {
			return nil, err
		}
	}
	return &ldap.SearchResult{Entries: []*ldap.Entry{{DN: "uid=test,ou=people,dc=example,dc=com"}}}, nil
}

func newFakeLDAP(t *testing.T, srv *fakeLDAPServer) *LDAP {
	t.Helper()
	authOpts := map[string]string{
		"ldap_user_dn":          "ou=people,dc=example,dc=com",
		"ldap_group_dn":         "ou=groups,dc=example,dc=com",
		"ldap_bind_dn":          "uid=mosquitto,ou=people,dc=example,dc=com",
		"ldap_bind_password":    "secret",
		"ldap_user_filter":      "(uid=%s)",
		"ldap_superuser_filter": "(uid=%s)",
		// Without an ACL attribute, CheckAcl allows everything without a search.
		"ldap_acl_topic_pattern_attribute": "mqtt_topic_pattern",
	}
	l, err := NewLDAPWithFactory(authOpts, log.GetLevel(), func(LDAP) (LDAPClient, error) {
		srv.dials++
		return &fakeLDAPConn{srv: srv}, nil
	})
	require.NoError(t, err)
	return l
}

func lostBind() error {
	return ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("No user currently bound"))
}

// A server that drops the bind of the service connection without closing it answers code 50.
// The backend binds again on a new connection and runs the search once more (issue #184).
func TestLDAPServiceSearchRebindsAfterLostBind(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check func(l *LDAP) (bool, error)
	}{
		{"superuser", func(l *LDAP) (bool, error) { return l.GetSuperuser("test") }},
		{"acl", func(l *LDAP) (bool, error) { return l.CheckAcl("test", "a/b", "c", 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &fakeLDAPServer{}
			l := newFakeLDAP(t, srv)
			srv.searchErrs = []error{lostBind()}

			_, err := tc.check(l)
			require.NoError(t, err)
			require.Equal(t, 2, srv.dials, "one new connection")
			require.Equal(t, 2, srv.binds, "bound again as the service account")
			require.Equal(t, 2, srv.searches, "the search ran once more")
		})
	}

	t.Run("user", func(t *testing.T) {
		srv := &fakeLDAPServer{}
		l := newFakeLDAP(t, srv)
		srv.searchErrs = []error{lostBind()}

		ok, err := l.GetUser("test", "pw", "c")
		require.NoError(t, err)
		require.True(t, ok)
		// Service connection twice, plus the separate connection for the user bind.
		require.Equal(t, 3, srv.dials)
		require.Equal(t, 2, srv.searches)
	})
}

// If the search is refused again after the new bind, the request fails with an error (not a
// cached denial) and there is no further retry.
func TestLDAPServiceSearchRetriesLostBindOnlyOnce(t *testing.T) {
	srv := &fakeLDAPServer{}
	l := newFakeLDAP(t, srv)
	srv.searchErrs = []error{lostBind(), lostBind()}

	ok, err := l.GetSuperuser("test")
	require.Error(t, err)
	require.False(t, ok)
	require.Equal(t, 2, srv.searches)
	require.Equal(t, 2, srv.dials)
}

// If the new bind fails, the request fails, and the next request connects again.
func TestLDAPServiceSearchRebindFailureReconnectsLater(t *testing.T) {
	srv := &fakeLDAPServer{}
	l := newFakeLDAP(t, srv)
	srv.searchErrs = []error{lostBind()}
	srv.bindErrs = []error{ldap.NewError(ldap.LDAPResultUnavailable, errors.New("unavailable"))}

	_, err := l.GetSuperuser("test")
	require.Error(t, err)
	require.Equal(t, 1, srv.searches)

	ok, err := l.GetSuperuser("test")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 3, srv.dials)
}
