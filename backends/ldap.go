package backends

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"github.com/go-ldap/ldap/v3"
	"github.com/iegomez/mosquitto-go-auth/backends/topics"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
)

// defaultLDAPTimeout bounds the connect and the wait for the response of each bind and each search
// (ldap_timeout, in seconds).
const defaultLDAPTimeout = 10 * time.Second

type LDAPClientFactory func(LDAP) (LDAPClient, error)

type LDAPClient interface {
	Close() error
	Bind(username, password string) error
	Search(request *ldap.SearchRequest) (*ldap.SearchResult, error)
}

type LDAP struct {
	factory                  LDAPClientFactory
	client                   LDAPClient
	Timeout                  time.Duration // the connect and each bind and search, 0: no limit
	Url                      string
	UserDN                   string
	GroupDN                  string
	BindDN                   string
	BindPass                 string
	UserFilter               string
	GroupFilter              string
	SuperuserFilter          string
	AclTopicPatternAttribute string
	AclAccAttribute          string
	hideToken                bool // a jwt backend is configured: the username can be a token
	rootCAs                  *x509.CertPool
}

func NewLDAP(authOpts map[string]string, logLevel log.Level) (*LDAP, error) {

	l, err := NewLDAPWithFactory(authOpts, logLevel, func(l LDAP) (LDAPClient, error) {
		// The dialer is always set: without it, go-ldap uses its own connect limit of 60 seconds,
		// also for ldap_timeout 0.
		opts := []ldap.DialOpt{ldap.DialWithDialer(&net.Dialer{Timeout: l.Timeout})}
		if l.rootCAs != nil {
			// ldap_ca_cert. The server name for the certificate check comes from the dialed address.
			opts = append(opts, ldap.DialWithTLSConfig(&tls.Config{RootCAs: l.rootCAs}))
		}
		conn, err := ldap.DialURL(l.Url, opts...)
		if err != nil {
			// Return a nil interface, not a nil *ldap.Conn.
			return nil, err
		}
		conn.SetTimeout(l.Timeout)
		return conn, nil
	})

	return l, err
}

func NewLDAPWithFactory(authOpts map[string]string, logLevel log.Level, ldapClientFactory LDAPClientFactory) (*LDAP, error) {

	log.SetLevel(logLevel)

	ldapOk := true
	missingOptions := ""

	var l = LDAP{
		factory:                  ldapClientFactory,
		Timeout:                  defaultLDAPTimeout,
		Url:                      "ldap://localhost:389",
		GroupDN:                  "",
		GroupFilter:              "(member=%s)",
		SuperuserFilter:          "",
		AclTopicPatternAttribute: "",
		AclAccAttribute:          "",
	}

	if host, ok := authOpts["ldap_url"]; ok {
		l.Url = host
	}

	if caPath := authOpts["ldap_ca_cert"]; caPath != "" {
		if strings.HasPrefix(strings.ToLower(l.Url), "ldaps://") {
			pool, err := loadCAPool(caPath)
			if err != nil {
				return &l, errors.Wrap(err, "LDAP backend error: ldap_ca_cert")
			}
			l.rootCAs = pool
		} else {
			// There is no StartTLS: with another URL the passwords go in plaintext.
			warnNoEffect("ldap_ca_cert", "ldap_url is not an ldaps:// URL, so the connection is not encrypted")
		}
	}

	if baseDN, ok := authOpts["ldap_user_dn"]; ok {
		l.UserDN = baseDN
	} else {
		ldapOk = false
		missingOptions += " ldap_user_dn"
	}

	if groupBaseDN, ok := authOpts["ldap_group_dn"]; ok {
		l.GroupDN = groupBaseDN
	}

	if bindDN, ok := authOpts["ldap_bind_dn"]; ok {
		l.BindDN = bindDN
	} else {
		ldapOk = false
		missingOptions += " ldap_bind_dn"
	}

	if bindPass, ok := authOpts["ldap_bind_password"]; ok {
		l.BindPass = bindPass
	} else {
		ldapOk = false
		missingOptions += " ldap_bind_password"
	}

	if userFilter, ok := authOpts["ldap_user_filter"]; ok {
		l.UserFilter = userFilter
	} else {
		ldapOk = false
		missingOptions += " ldap_user_filter"
	}

	if groupFilter, ok := authOpts["ldap_group_filter"]; ok {
		l.GroupFilter = groupFilter
	}

	if superuserFilter, ok := authOpts["ldap_superuser_filter"]; ok {
		l.SuperuserFilter = superuserFilter
	}

	if aclTopicPatternAttribute, ok := authOpts["ldap_acl_topic_pattern_attribute"]; ok {
		l.AclTopicPatternAttribute = aclTopicPatternAttribute
	}

	if aclAccAttribute, ok := authOpts["ldap_acl_acc_attribute"]; ok {
		l.AclAccAttribute = aclAccAttribute
	}

	// ldap_timeout: seconds for the connect and for the wait for the response of each bind and each
	// search (0: no limit for both). A write that blocks is not bounded.
	if v, ok := authOpts["ldap_timeout"]; ok {
		if secs, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && secs >= 0 && secs <= math.MaxInt64/int64(time.Second) {
			l.Timeout = time.Duration(secs) * time.Second
		} else {
			log.Warnf("option ldap_timeout must be a number of seconds (0 or more) in the range of a duration, the default (%d) is used", int(defaultLDAPTimeout/time.Second))
		}
	}

	//Exit if any mandatory option is missing.
	if !ldapOk {
		return &l, errors.Errorf("LDAP backend error: missing options:%s", missingOptions)
	}

	// Connect to the LDAP server and bind with the provided credentials.
	err := l.connect()

	return &l, err
}

// connect opens the service connection, binds it as ldap_bind_dn and checks the bind with
// verifyBind. It is called when there is no service connection, and after an error there still is
// none.
func (l *LDAP) connect() error {

	log.Debugf("Connecting to LDAP server at %s", l.Url)

	ldapClient, err := l.factory(*l)

	if err != nil {
		log.Errorf("LDAP connection error: %s", err)

		return err
	}

	err = ldapClient.Bind(l.BindDN, l.BindPass)

	if err == nil {
		err = l.verifyBind(ldapClient)
	}

	if err != nil {
		log.Errorf("LDAP bind error: %s", err)

		if closeErr := ldapClient.Close(); closeErr != nil {
			log.Errorf("LDAP cleanup error: %s", closeErr)
		}

		return err
	}

	l.client = ldapClient

	return nil
}

// verifyBind checks a fresh service bind with a search that needs it, so a bind that the server
// answers with success but does not keep is a failed bind (lldap when it cannot load the
// permissions refuses every search on such a connection with insufficientAccessRights). The search
// asks for what the checks need: the subtree of ldap_user_dn, at most one entry, no attributes.
// sizeLimitExceeded is the usual answer of a healthy server; like any other answer of the server
// except insufficientAccessRights, it is accepted. WhoAmI is not used: lldap sends the authzId in
// the diagnostic message, which go-ldap drops.
func (l *LDAP) verifyBind(c LDAPClient) error {

	_, err := c.Search(ldap.NewSearchRequest(l.UserDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{"1.1"}, nil))

	if err == nil {
		return nil
	}

	if code, _ := ldapResultCode(err); !isServerAnswer(err) || code == ldap.LDAPResultInsufficientAccessRights {
		return errors.Wrap(err, "search after the bind")
	}

	return nil
}

// isServerAnswer tells an answer of the server (an *ldap.Error with a result code) from a failed
// or closed connection: go-ldap reports those as ErrorNetwork or as plain errors.
func isServerAnswer(err error) bool {
	code, ok := ldapResultCode(err)
	return ok && code != ldap.ErrorNetwork
}

// bindRefusalCode tells whether the error of a user bind refuses the login, and returns the result
// code. That is a wrong user or password, but also a refusal such as a locked account or a
// password policy (constraintViolation, inappropriateAuthentication, insufficientAccessRights).
// busy, unavailable and unwillingToPerform are not a refusal: a short directory problem must not
// cache a denial. Any other error (a network error) is not a decision either: GetUser returns it.
func bindRefusalCode(err error) (code uint16, refused bool) {
	code, ok := ldapResultCode(err)
	if !ok {
		return 0, false
	}

	switch code {
	case ldap.LDAPResultInvalidCredentials, ldap.LDAPResultNoSuchObject, ldap.LDAPResultInvalidDNSyntax, ldap.ErrorEmptyPassword,
		ldap.LDAPResultConstraintViolation, ldap.LDAPResultInappropriateAuthentication, ldap.LDAPResultInsufficientAccessRights:
		return code, true
	}

	return 0, false
}

// ldapResultCode returns the result code of the *ldap.Error in err. ok is false if there is none.
func ldapResultCode(err error) (code uint16, ok bool) {
	var ldapErr *ldap.Error
	if errors.As(err, &ldapErr) {
		return ldapErr.ResultCode, true
	}

	return 0, false
}

// searchEntries runs a search on the service connection and returns its entries. kind names the
// check in the logs. A noSuchObject answer is no match: no entries and no error. Any other error
// is returned (without the username if a jwt backend is configured), so that nothing caches a
// denial for it.
func (l *LDAP) searchEntries(kind string, request *ldap.SearchRequest, username string) ([]*ldap.Entry, error) {

	result, err := l.searchWithRebind(request)

	if err != nil {
		if code, _ := ldapResultCode(err); code == ldap.LDAPResultNoSuchObject {
			log.Debugf("LDAP %s search returned no such object (code 32)", kind)

			return nil, nil
		}

		err = hideToken(l.hideToken, err, username)
		log.Errorf("LDAP %s search error: %s", kind, err)

		return nil, err
	}

	return result.Entries, nil
}

// disconnect closes the service connection, if there is one.
func (l *LDAP) disconnect() {

	if l.client != nil {
		err := l.client.Close()

		if err != nil {
			log.Errorf("LDAP cleanup error: %s", err)
		}

		l.client = nil
	}
}

// searchWithRebind runs a search on the service connection. Some servers (for example lldap
// after a database outage) forget the bind of a connection but keep it open; every search on it
// is then refused with insufficientAccessRights (code 50). On that code, it binds a new
// connection and runs the search once more. A refusal right after a fresh bind means that the
// service account lacks the rights, so that error is returned.
func (l *LDAP) searchWithRebind(request *ldap.SearchRequest) (*ldap.SearchResult, error) {

	result, err := l.search(request)

	if code, _ := ldapResultCode(err); code == ldap.LDAPResultInsufficientAccessRights {
		log.Warn("LDAP search refused (code 50): binding the service connection again")

		l.disconnect()

		return l.search(request)
	}

	return result, err
}

// search runs one search on the service connection, connecting first if there is none. An error
// that is not an answer of the server (a network error, a timeout, a closed or broken connection:
// go-ldap reports these as ErrorNetwork or as plain errors) closes the connection, so that the
// next request connects again. The search is not repeated: go-ldap reports a response timeout as
// ErrorNetwork too, and a repeat would double the wait on a slow server. The checks call
// searchWithRebind instead.
func (l *LDAP) search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {

	if l.client == nil {
		if err := l.connect(); err != nil {
			// A new error that does not unwrap to the *ldap.Error: the callers must not take a
			// result code of the service bind (such as noSuchObject for a deleted bind DN) for
			// an answer to the search.
			return nil, errors.Errorf("LDAP service connection: %s", err)
		}
	}

	result, err := l.client.Search(request)

	if err != nil && !isServerAnswer(err) {
		l.disconnect()
	}

	return result, err
}

func (l *LDAP) GetUser(username, password, clientid string) (bool, error) {

	searchRequest := ldap.NewSearchRequest(
		l.UserDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		fmt.Sprintf(l.UserFilter, ldap.EscapeFilter(username)),
		[]string{"dn"},
		nil,
	)

	entries, err := l.searchEntries("user", searchRequest, username)

	if err != nil {
		return false, err
	}

	if len(entries) != 1 {
		log.Debugf("LDAP user search returned %d entries", len(entries))

		return false, nil
	}

	userDN := entries[0].DN

	userLdapClient, err := l.factory(*l)

	if err != nil {
		log.Errorf("LDAP user connection error: %s", err)

		return false, err
	}

	defer func(ldapClient LDAPClient) {
		err := ldapClient.Close()

		if err != nil {
			log.Errorf("LDAP user cleanup error: %s", err)
		}
	}(userLdapClient)

	err = userLdapClient.Bind(userDN, password)

	if err != nil {
		// Classify first: hideToken can replace the *ldap.Error and lose its result code.
		// Only a refusal is a denial. Any other error (a network error, also a plain one) is
		// returned, so that nothing caches a denial for it.
		if code, refused := bindRefusalCode(err); refused {
			// Log the result code name only: the diagnostic message of the server may echo the DN.
			log.Debugf("LDAP user bind refused: %s", ldap.LDAPResultCodeMap[code])

			return false, nil
		}

		err = hideToken(l.hideToken, err, username)
		log.Errorf("LDAP user bind error: %s", err)

		return false, err
	}

	return true, nil
}

func (l *LDAP) GetSuperuser(username string) (bool, error) {

	//If there's no superuser filter, return false.
	if l.SuperuserFilter == "" {
		return false, nil
	}

	searchRequest := ldap.NewSearchRequest(
		l.UserDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		fmt.Sprintf(l.SuperuserFilter, ldap.EscapeFilter(username)),
		[]string{"dn"},
		nil,
	)

	entries, err := l.searchEntries("superuser", searchRequest, username)

	if err != nil {
		return false, err
	}

	if len(entries) != 1 {
		log.Debugf("LDAP superuser search returned %d entries", len(entries))

		return false, err
	}

	return true, nil
}

func (l *LDAP) CheckAcl(username, topic, clientid string, acc int32) (bool, error) {

	attributes := []string{}

	if l.AclTopicPatternAttribute != "" {
		attributes = append(attributes, l.AclTopicPatternAttribute)
	}

	if l.AclAccAttribute != "" {
		attributes = append(attributes, l.AclAccAttribute)
	}

	//If there are no acl attributes defined, assume all privileges for all users.
	if len(attributes) == 0 {
		return true, nil
	}

	//If there is no groupBaseDN, return false.
	if l.GroupDN == "" {
		log.Errorf("ldap_group_base_dn not set, cannot check ACL")
		return false, nil
	}

	searchRequest := ldap.NewSearchRequest(
		l.GroupDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		fmt.Sprintf(l.GroupFilter, ldap.EscapeFilter(username)),
		attributes,
		nil,
	)

	entries, err := l.searchEntries("acl", searchRequest, username)

	if err != nil {
		return false, err
	}

	if len(entries) == 0 {
		log.Debugf("LDAP acl search returned no entries")
	}

	// Iterate through the results and check for topic access
	for _, entry := range entries {
		// If there is an acc attribute, check if the access level matches.
		if l.AclAccAttribute != "" {
			accessStr := entry.GetAttributeValue(l.AclAccAttribute)

			if accessStr != "" {
				access, err := strconv.ParseInt(accessStr, 10, 32)

				if err != nil {
					log.Errorf("LDAP acl failed to parse %s as int32: %s", accessStr, err)

					continue
				}

				// Check if all bits in acc are present in access
				if int32(access)&acc != acc {
					continue
				}
			}
		}

		var topicPatterns []string

		if l.AclTopicPatternAttribute != "" {
			topicPatterns = entry.GetAttributeValues(l.AclTopicPatternAttribute)
		}

		// Check the access levels and topic patterns for a match
		for _, pattern := range topicPatterns {
			if topics.Match(pattern, topic) {
				return true, nil
			}
		}
	}

	// No matching topic pattern found
	return false, nil
}

// GetName returns the backend's name
func (l *LDAP) GetName() string {
	return "LDAP"
}

// Halt closes the ldap connection.
func (l *LDAP) Halt() {
	l.disconnect()
}
