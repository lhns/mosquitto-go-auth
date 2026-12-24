package backends

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

const (
	fakeServiceDN = "uid=mosquitto,ou=people,dc=example,dc=com"
	fakeServicePW = "secret"
	fakeUserDN    = "uid=test,ou=people,dc=example,dc=com"
)

// fakeLDAPServer scripts the answers of all connections that the factory opens.
type fakeLDAPServer struct {
	dials    int
	closes   int
	searches int
	binds    []string // "dn/password" of each bind, in order
	// dialErrs, bindErrs and searchErrs are returned by the first calls, in order (nil: success).
	dialErrs   []error
	bindErrs   []error
	searchErrs []error
}

func nextErr(errs *[]error) error {
	if len(*errs) == 0 {
		return nil
	}
	err := (*errs)[0]
	*errs = (*errs)[1:]
	return err
}

type fakeLDAPConn struct{ srv *fakeLDAPServer }

func (c *fakeLDAPConn) Close() error {
	c.srv.closes++
	return nil
}

func (c *fakeLDAPConn) Bind(username, password string) error {
	c.srv.binds = append(c.srv.binds, username+"/"+password)
	return nextErr(&c.srv.bindErrs)
}

func (c *fakeLDAPConn) Search(*ldap.SearchRequest) (*ldap.SearchResult, error) {
	c.srv.searches++
	if err := nextErr(&c.srv.searchErrs); err != nil {
		return nil, err
	}
	return &ldap.SearchResult{Entries: []*ldap.Entry{{DN: fakeUserDN}}}, nil
}

func newFakeLDAP(t *testing.T, srv *fakeLDAPServer) *LDAP {
	t.Helper()
	authOpts := map[string]string{
		"ldap_user_dn":          "ou=people,dc=example,dc=com",
		"ldap_group_dn":         "ou=groups,dc=example,dc=com",
		"ldap_bind_dn":          fakeServiceDN,
		"ldap_bind_password":    fakeServicePW,
		"ldap_user_filter":      "(uid=%s)",
		"ldap_superuser_filter": "(uid=%s)",
		// Without an ACL attribute, CheckAcl allows everything without a search.
		"ldap_acl_topic_pattern_attribute": "mqtt_topic_pattern",
	}
	l, err := NewLDAPWithFactory(authOpts, log.GetLevel(), func(LDAP) (LDAPClient, error) {
		srv.dials++
		if err := nextErr(&srv.dialErrs); err != nil {
			return nil, err
		}
		return &fakeLDAPConn{srv: srv}, nil
	})
	require.NoError(t, err)
	return l
}

func lostBind() error {
	return ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("No user currently bound"))
}

const serviceBind = fakeServiceDN + "/" + fakeServicePW

// A server that drops the bind of the service connection without closing it answers code 50.
// The backend closes that connection, binds a new one as the service account and runs the search
// once more (issue #184).
func TestLDAPServiceSearchRebindsAfterLostBind(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check func(l *LDAP) (bool, error)
	}{
		{"superuser", func(l *LDAP) (bool, error) { return l.GetSuperuser("test") }},
		// The fake entry has no topic attribute, so the ACL check denies; it must not fail.
		{"acl", func(l *LDAP) (bool, error) { return l.CheckAcl("test", "a/b", "c", 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &fakeLDAPServer{}
			l := newFakeLDAP(t, srv)
			srv.searchErrs = []error{lostBind()}

			_, err := tc.check(l)
			require.NoError(t, err)
			require.Equal(t, 2, srv.dials)
			require.Equal(t, []string{serviceBind, serviceBind}, srv.binds)
			require.Equal(t, 1, srv.closes, "the old connection is closed")
			require.Equal(t, 2, srv.searches)
		})
	}

	t.Run("user", func(t *testing.T) {
		srv := &fakeLDAPServer{}
		l := newFakeLDAP(t, srv)
		srv.searchErrs = []error{lostBind()}

		ok, err := l.GetUser("test", "pw", "c")
		require.NoError(t, err)
		require.True(t, ok)
		// The service connection twice, then the separate connection for the user bind.
		require.Equal(t, []string{serviceBind, serviceBind, fakeUserDN + "/pw"}, srv.binds)
		require.Equal(t, 2, srv.closes, "the old service connection and the user connection")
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
	require.Equal(t, 2, srv.closes, "the old connection and the one whose bind failed")

	ok, err := l.GetSuperuser("test")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 3, srv.dials)
}

// A network error in the retry closes the new connection too, and a failed dial leaves no
// connection: each later request connects again instead of using a dead or missing client.
func TestLDAPServiceSearchNetworkErrorReconnectsLater(t *testing.T) {
	srv := &fakeLDAPServer{}
	l := newFakeLDAP(t, srv)
	network := ldap.NewError(ldap.ErrorNetwork, errors.New("connection reset"))
	srv.searchErrs = []error{lostBind(), network}

	_, err := l.GetSuperuser("test")
	require.Error(t, err)
	require.Equal(t, 2, srv.closes)

	srv.dialErrs = []error{errors.New("connection refused")}
	_, err = l.GetSuperuser("test")
	require.Error(t, err)

	ok, err := l.GetSuperuser("test")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 4, srv.dials)
}

// A failed service bind is an error, also when its result code is noSuchObject: the callers must
// not take it for a search that found no user, which would be cached as a denial.
func TestLDAPServiceBindNoSuchObjectIsAnError(t *testing.T) {
	noSuchObject := ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("bind DN deleted"))
	for _, tc := range []struct {
		name  string
		check func(l *LDAP) (bool, error)
	}{
		{"user", func(l *LDAP) (bool, error) { return l.GetUser("test", "pw", "c") }},
		{"superuser", func(l *LDAP) (bool, error) { return l.GetSuperuser("test") }},
		{"acl", func(l *LDAP) (bool, error) { return l.CheckAcl("test", "a/b", "c", 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &fakeLDAPServer{}
			l := newFakeLDAP(t, srv)
			srv.searchErrs = []error{lostBind()}
			srv.bindErrs = []error{noSuchObject}

			ok, err := tc.check(l)
			require.Error(t, err)
			require.False(t, ok)
		})
	}
}

// The service connection error must not unwrap to the bind's result code.
func TestLDAPServiceConnectErrorDoesNotUnwrap(t *testing.T) {
	srv := &fakeLDAPServer{}
	l := newFakeLDAP(t, srv)
	srv.searchErrs = []error{lostBind()}
	srv.bindErrs = []error{ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("bind DN deleted"))}

	_, err := l.search(&ldap.SearchRequest{})
	require.Error(t, err)
	var ldapErr *ldap.Error
	require.False(t, errors.As(err, &ldapErr))
}
