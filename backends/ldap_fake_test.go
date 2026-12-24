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
	searches       int
	closedSearches int      // searches that ran on a closed connection
	binds          []string // "dn/password" of each bind, in order
	// dialErrs, bindErrs and searchErrs are returned by the first calls, in order (nil: success).
	dialErrs   []error
	bindErrs   []error
	searchErrs []error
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
	l, err := NewLDAPWithFactory(authOpts, log.GetLevel(), srv.factory)
	require.NoError(t, err)
	return l
}
