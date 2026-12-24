package backends

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func lostBind() error {
	return ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("No user currently bound"))
}

const serviceBind = fakeServiceDN + "/" + fakeServicePW

// A server that drops the bind of the service connection without closing it answers code 50.
// The backend closes that connection, binds a new one as the service account and runs the search
// once more.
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
			require.Equal(t, 2, srv.probes, "each service bind is checked")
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
	require.Nil(t, l.client)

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

	_, err := l.searchWithRebind(&ldap.SearchRequest{})
	require.Error(t, err)
	var ldapErr *ldap.Error
	require.False(t, errors.As(err, &ldapErr))
}

// A server can answer the service bind with Success and still leave the connection unbound (lldap
// when it cannot load the permissions). The search after the bind is then refused with code 50,
// and the bind counts as failed.
func TestLDAPServiceBindVerified(t *testing.T) {
	t.Run("startup", func(t *testing.T) {
		srv := &fakeLDAPServer{probeErrs: []error{lostBind()}}
		l, err := NewLDAPWithFactory(fakeLDAPOpts(), log.GetLevel(), srv.factory)
		require.Error(t, err)
		require.Nil(t, l.client)
		require.Equal(t, 1, srv.closes)
	})

	t.Run("rebind", func(t *testing.T) {
		srv := &fakeLDAPServer{}
		l := newFakeLDAP(t, srv)
		srv.searchErrs = []error{lostBind()}
		srv.probeErrs = []error{lostBind()}

		ok, err := l.GetSuperuser("test")
		require.Error(t, err)
		require.False(t, ok)
		require.Equal(t, 1, srv.searches, "no search on the unbound connection")
		require.Equal(t, 2, srv.closes, "the old connection and the unbound one")
		require.Nil(t, l.client)

		ok, err = l.GetSuperuser("test")
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, 3, srv.dials)
	})

	t.Run("network error", func(t *testing.T) {
		srv := &fakeLDAPServer{probeErrs: []error{ldap.NewError(ldap.ErrorNetwork, errors.New("connection reset"))}}
		_, err := NewLDAPWithFactory(fakeLDAPOpts(), log.GetLevel(), srv.factory)
		require.Error(t, err)
		require.Equal(t, 1, srv.closes)
	})

	// The check asks for what the checks need: the subtree of ldap_user_dn, one entry, no
	// attributes.
	t.Run("request", func(t *testing.T) {
		srv := &fakeLDAPServer{}
		newFakeLDAP(t, srv)
		r := srv.probeRequest
		require.NotNil(t, r)
		require.Equal(t, "ou=people,dc=example,dc=com", r.BaseDN)
		require.Equal(t, ldap.ScopeWholeSubtree, r.Scope)
		require.Equal(t, 1, r.SizeLimit)
		require.False(t, r.EnforceSizeLimit, "go-ldap reports its own size limit as a network error")
		require.Equal(t, []string{"1.1"}, r.Attributes)
	})

	// Another answer shows that the server took the request as bound: sizeLimitExceeded is the
	// usual one, noSuchObject comes for example with an ldap_user_dn that the account may not read.
	for _, code := range []uint16{ldap.LDAPResultSizeLimitExceeded, ldap.LDAPResultNoSuchObject, ldap.LDAPResultInvalidDNSyntax} {
		t.Run("answer "+ldap.LDAPResultCodeMap[code], func(t *testing.T) {
			srv := &fakeLDAPServer{probeErrs: []error{ldap.NewError(code, errors.New("refused"))}}
			l := newFakeLDAP(t, srv)
			require.NotNil(t, l.client)
			require.Zero(t, srv.closes)
		})
	}
}
