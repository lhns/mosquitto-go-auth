package backends

import (
	"context"
	"crypto/tls"
	"fmt"
	"math"
	"strconv"
	"time"

	"google.golang.org/grpc/credentials/insecure"

	"github.com/golang/protobuf/ptypes/empty"
	grpc_logrus "github.com/grpc-ecosystem/go-grpc-middleware/logging/logrus"
	gs "github.com/iegomez/mosquitto-go-auth/grpc"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
)

// GRPC holds a client for the service and implements the Backend interface.
type GRPC struct {
	client           gs.AuthServiceClient
	conn             *grpc.ClientConn
	disableSuperuser bool
	dialOptions      []grpc.DialOption
	hostname         string
	dialTimeoutMs    int
	callTimeout      time.Duration // limit of each check RPC, see grpc_timeout_ms; 0 means no limit
	name             string
	hideToken        bool // a jwt backend is configured: the error text can echo the token
}

const (
	defaultGRPCDialTimeoutMs = 500
	defaultGRPCCallTimeoutMs = 5000
)

// NewGRPC tries to connect to the gRPC service at the given host.
func NewGRPC(authOpts map[string]string, logLevel log.Level) (*GRPC, error) {
	g := &GRPC{
		dialTimeoutMs: defaultGRPCDialTimeoutMs,
		callTimeout:   defaultGRPCCallTimeoutMs * time.Millisecond,
	}

	if authOpts["grpc_host"] == "" || authOpts["grpc_port"] == "" {
		return nil, errors.New("grpc must have a host and port")
	}

	if authOpts["grpc_disable_superuser"] == "true" {
		g.disableSuperuser = true
	}

	if timeout, ok := authOpts["grpc_dial_timeout_ms"]; ok {
		timeoutMs, err := strconv.Atoi(timeout)

		if err != nil {
			log.Warnf("invalid grpc dial timeout value: %s", err)
		} else {
			g.dialTimeoutMs = timeoutMs
		}
	}

	if v, ok := authOpts["grpc_timeout_ms"]; ok {
		if ms, err := strconv.ParseInt(v, 10, 64); err == nil && ms >= 0 && ms <= math.MaxInt64/int64(time.Millisecond) {
			g.callTimeout = time.Duration(ms) * time.Millisecond
		} else {
			log.Warnf("option grpc_timeout_ms must be a number of milliseconds (0 for no limit) in the range of a duration, the default (%d) is used", defaultGRPCCallTimeoutMs)
		}
	}

	caCert := authOpts["grpc_ca_cert"]
	tlsCert := authOpts["grpc_tls_cert"]
	tlsKey := authOpts["grpc_tls_key"]
	addr := fmt.Sprintf("%s:%s", authOpts["grpc_host"], authOpts["grpc_port"])
	withBlock := authOpts["grpc_fail_on_dial_error"] == "true"

	tlsMode, err := parseGRPCTLSMode(authOpts, caCert, tlsCert, tlsKey)
	if err != nil {
		return nil, err
	}

	options, err := setup(addr, tlsMode, caCert, tlsCert, tlsKey, withBlock, func() bool { return g.hideToken })
	if err != nil {
		return nil, err
	}

	g.dialOptions = options
	g.hostname = addr

	err = g.initClient()
	if err != nil {
		return nil, err
	}

	return g, nil
}

// GetUser checks that the username exists and the given password hashes to the same password.
func (o *GRPC) GetUser(username, password, clientid string) (bool, error) {
	req := gs.GetUserRequest{
		Username: username,
		Password: password,
		Clientid: clientid,
	}

	ctx, cancel := o.callContext()
	defer cancel()
	resp, err := o.client.GetUser(ctx, &req)

	if err != nil {
		err = hideToken(o.hideToken, err, username)
		log.Errorf("grpc get user error: %s", err)
		return false, err
	}

	return resp.Ok, nil

}

// GetSuperuser checks that the user is a superuser.
func (o *GRPC) GetSuperuser(username string) (bool, error) {
	if o.disableSuperuser {
		return false, nil
	}

	req := gs.GetSuperuserRequest{
		Username: username,
	}

	ctx, cancel := o.callContext()
	defer cancel()
	resp, err := o.client.GetSuperuser(ctx, &req)

	if err != nil {
		err = hideToken(o.hideToken, err, username)
		log.Errorf("grpc get superuser error: %s", err)
		return false, err
	}

	return resp.Ok, nil

}

// CheckAcl checks if the user has access to the given topic.
func (o *GRPC) CheckAcl(username, topic, clientid string, acc int32) (bool, error) {
	req := gs.CheckAclRequest{
		Username: username,
		Topic:    topic,
		Clientid: clientid,
		Acc:      acc,
	}

	ctx, cancel := o.callContext()
	defer cancel()
	resp, err := o.client.CheckAcl(ctx, &req)

	if err != nil {
		err = hideToken(o.hideToken, err, username)
		log.Errorf("grpc check acl error: %s", err)
		return false, err
	}

	return resp.Ok, nil

}

// callContext limits one RPC of a check to grpc_timeout_ms. With 0 there is no deadline.
func (o *GRPC) callContext() (context.Context, context.CancelFunc) {
	if o.callTimeout == 0 {
		return context.Background(), func() {}
	}
	return context.WithTimeout(context.Background(), o.callTimeout)
}

// GetName gets the gRPC backend's name.
func (o *GRPC) GetName() string {
	if len(o.name) == 0 {
		ctx, cancel := o.callContext()
		defer cancel()
		resp, err := o.client.GetName(ctx, &empty.Empty{})

		if err != nil {
			o.name = "gRPC"
		} else {
			o.name = resp.Name
		}
	}

	return o.name
}

// Halt signals the gRPC backend that mosquitto is halting.
func (o *GRPC) Halt() {
	_, err := o.client.Halt(context.Background(), &empty.Empty{})
	if err != nil {
		log.Errorf("grpc halt: %s", err)
	}

	if o.conn != nil {
		o.conn.Close()
	}
}

// grpcTLSMode is the value of grpc_with_tls.
type grpcTLSMode int

const (
	grpcTLSAuto grpcTLSMode = iota // not set: a CA selects TLS, no CA selects plaintext
	grpcTLSOn                      // true: TLS, with the system roots when there is no CA
	grpcTLSOff                     // false: plaintext
)

// parseGRPCTLSMode reads grpc_with_tls. With false, a TLS file option that is set only gets a
// warning.
func parseGRPCTLSMode(authOpts map[string]string, caCert, tlsCert, tlsKey string) (grpcTLSMode, error) {
	v, ok := authOpts["grpc_with_tls"]
	switch {
	case !ok:
		return grpcTLSAuto, nil
	case v == "true":
		return grpcTLSOn, nil
	case v == "false":
		for _, f := range []struct{ option, value string }{
			{"grpc_ca_cert", caCert}, {"grpc_tls_cert", tlsCert}, {"grpc_tls_key", tlsKey},
		} {
			if f.value != "" {
				warnNoEffect(f.option, "grpc_with_tls is false, so plaintext is used")
			}
		}
		return grpcTLSOff, nil
	}
	// This includes an empty value: it is not "not set".
	return 0, errors.New("grpc_with_tls must be true or false")
}

// setup builds the dial options for the TLS mode: plaintext, or TLS with the CA in caCert (the
// system roots when there is none) and the client certificate in tlsCert and tlsKey.
func setup(
	hostname string, mode grpcTLSMode, caCert, tlsCert, tlsKey string, withBlock bool, hideToken func() bool,
) ([]grpc.DialOption, error) {
	useTLS := mode == grpcTLSOn || mode == grpcTLSAuto && caCert != ""

	logrusEntry := log.NewEntry(log.StandardLogger())
	logrusOpts := []grpc_logrus.Option{
		grpc_logrus.WithLevels(grpc_logrus.DefaultCodeToLevel),
		// The call log keeps the code but not the error, whose text comes from the remote server
		// and can echo the token. hideToken is read per call: backends.go sets it after the dial.
		grpc_logrus.WithMessageProducer(
			func(ctx context.Context, format string, level log.Level, code codes.Code, err error, fields log.Fields) {
				if hideToken() {
					err = nil
				}
				grpc_logrus.DefaultMessageProducer(ctx, format, level, code, err, fields)
			}),
	}

	nsOpts := []grpc.DialOption{
		grpc.WithUnaryInterceptor(
			grpc_logrus.UnaryClientInterceptor(logrusEntry, logrusOpts...),
		),
	}

	if withBlock {
		nsOpts = append(nsOpts, grpc.WithBlock())
	}

	if !useTLS {
		nsOpts = append(nsOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if mode == grpcTLSOff {
			log.WithField("server", hostname).Warning("creating insecure grpc client: grpc_with_tls is false, so the traffic and the credentials are not encrypted")
		} else {
			log.WithField("server", hostname).Warning("creating insecure grpc client: no grpc_ca_cert is set. Set grpc_with_tls to true to require TLS, or to false to confirm plaintext")
		}
	} else {
		log.WithField("server", hostname).Info("creating grpc client")

		// Without a CA, RootCAs stays nil: the system roots verify the server.
		tlsConfig := &tls.Config{}
		if caCert != "" {
			pool, err := loadCAPool(caCert)
			if err != nil {
				return nil, errors.Wrap(err, "grpc_ca_cert")
			}
			tlsConfig.RootCAs = pool
		}

		if len(tlsCert) != 0 && len(tlsKey) != 0 {
			cert, err := tls.LoadX509KeyPair(tlsCert, tlsKey)
			if err != nil {
				return nil, errors.Wrap(err, "load x509 keypair error")
			}
			certificates := []tls.Certificate{cert}
			tlsConfig.Certificates = certificates
		} else if len(tlsCert) != 0 || len(tlsKey) != 0 {
			log.Warn("gRPC backend warning: mutual TLS was disabled due to missing client certificate (grpc_tls_cert) or client key (grpc_tls_key)")
		}

		nsOpts = append(nsOpts, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
	}

	return nsOpts, nil
}

func (g *GRPC) initClient() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(g.dialTimeoutMs)*time.Millisecond)
	defer cancel()

	gsClient, err := grpc.DialContext(ctx, g.hostname, g.dialOptions...)

	if err != nil {
		return err
	}

	g.conn = gsClient
	g.client = gs.NewAuthServiceClient(gsClient)

	return nil
}
