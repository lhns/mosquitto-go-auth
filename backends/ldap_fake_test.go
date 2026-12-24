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

// fakeLDAPServer scripts the answers of all connections that the factory opens, and records what
// happens on them. No LDAP server is needed.
type fakeLDAPServer struct {
	conns          []*fakeLDAPConn // every connection that the factory opened, in order
	dials          int
	closes         int
	searches       int                 // the searches of the checks
	probes         int                 // the searches of verifyBind
	probeRequest   *ldap.SearchRequest // the last search of verifyBind
	closedSearches int                 // searches that ran on a closed connection
	binds          []string            // "dn/password" of each bind, in order
	// dialErrs, bindErrs, searchErrs and probeErrs are returned by the first calls, in order
	// (nil: success).
	dialErrs   []error
	bindErrs   []error
	searchErrs []error
	probeErrs  []error
	// onSearch, if set, returns the error of each search before searchErrs does.
	onSearch func(*ldap.SearchRequest) error
}

func nextErr(errs *[]error) error {
	if len(*errs) == 0 {
		return nil
	}
	err := (*errs)[0]
	*errs = (*errs)[1:]
	return err
}

// fakeLDAPConn is one connection. It records its own binds, searches and close.
type fakeLDAPConn struct {
	srv      *fakeLDAPServer
	binds    []string // the DNs bound on this connection
	searches int
	probes   int
	closed   bool
}

func (c *fakeLDAPConn) Close() error {
	c.closed = true
	c.srv.closes++
	return nil
}

func (c *fakeLDAPConn) Bind(username, password string) error {
	c.binds = append(c.binds, username)
	c.srv.binds = append(c.srv.binds, username+"/"+password)
	return nextErr(&c.srv.bindErrs)
}

func (c *fakeLDAPConn) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if isBindCheck(r) {
		c.probes++
		c.srv.probes++
		c.srv.probeRequest = r
		return &ldap.SearchResult{}, nextErr(&c.srv.probeErrs)
	}
	c.searches++
	c.srv.searches++
	if c.closed {
		c.srv.closedSearches++
		return nil, errors.New("search on a closed connection")
	}
	if c.srv.onSearch != nil {
		if err := c.srv.onSearch(r); err != nil {
			return nil, err
		}
	}
	if err := nextErr(&c.srv.searchErrs); err != nil {
		return nil, err
	}
	return &ldap.SearchResult{Entries: []*ldap.Entry{{DN: fakeUserDN}}}, nil
}

// factory is an LDAPClientFactory.
func (s *fakeLDAPServer) factory(LDAP) (LDAPClient, error) {
	s.dials++
	if err := nextErr(&s.dialErrs); err != nil {
		return nil, err
	}
	c := &fakeLDAPConn{srv: s}
	s.conns = append(s.conns, c)
	return c, nil
}

func newFakeLDAP(t *testing.T, srv *fakeLDAPServer) *LDAP {
	t.Helper()
	l, err := NewLDAPWithFactory(fakeLDAPOpts(), log.GetLevel(), srv.factory)
	require.NoError(t, err)
	return l
}

func fakeLDAPOpts() map[string]string {
	return map[string]string{
		"ldap_user_dn":          "ou=people,dc=example,dc=com",
		"ldap_group_dn":         "ou=groups,dc=example,dc=com",
		"ldap_bind_dn":          fakeServiceDN,
		"ldap_bind_password":    fakeServicePW,
		"ldap_user_filter":      "(uid=%s)",
		"ldap_superuser_filter": "(uid=%s)",
		// Without an ACL attribute, CheckAcl allows everything without a search.
		"ldap_acl_topic_pattern_attribute": "mqtt_topic_pattern",
	}
}

// isBindCheck tells the search of verifyBind from the searches of the checks.
func isBindCheck(r *ldap.SearchRequest) bool {
	return r.Filter == "(objectClass=*)" && len(r.Attributes) == 1 && r.Attributes[0] == "1.1"
}
