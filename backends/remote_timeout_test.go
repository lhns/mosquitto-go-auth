package backends

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang/protobuf/ptypes/empty"
	gs "github.com/iegomez/mosquitto-go-auth/grpc"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// http_timeout and jwt_http_timeout: 5 seconds by default, 0 means no limit, and a value that is
// not a number keeps the default.
func TestHTTPAndJWTTimeoutOptions(t *testing.T) {
	for v, want := range map[string]time.Duration{"3": 3 * time.Second, "0": 0, "abc": 5 * time.Second} {
		be, err := NewHTTP(map[string]string{
			"http_host": "h", "http_port": "1", "http_getuser_uri": "/u", "http_aclcheck_uri": "/a", "http_timeout": v,
		}, log.ErrorLevel, "test")
		require.NoError(t, err)
		require.Equal(t, want, be.Client.Timeout, v)

		c, err := NewRemoteJWTChecker(map[string]string{
			"jwt_host": "h", "jwt_port": "1", "jwt_getuser_uri": "/u", "jwt_aclcheck_uri": "/a", "jwt_http_timeout": v,
		}, tokenOptions{}, "test")
		require.NoError(t, err)
		require.Equal(t, want, c.(*remoteJWTChecker).client.Timeout, v)
	}
}

// slowGRPC never answers a check before the context of the call ends. It counts the requests.
type slowGRPC struct {
	gs.UnimplementedAuthServiceServer
	calls atomic.Int32
}

func (s *slowGRPC) wait(ctx context.Context) error {
	s.calls.Add(1)
	<-ctx.Done()
	return ctx.Err()
}

func (s *slowGRPC) GetUser(ctx context.Context, _ *gs.GetUserRequest) (*gs.AuthResponse, error) {
	return nil, s.wait(ctx)
}

func (s *slowGRPC) GetSuperuser(ctx context.Context, _ *gs.GetSuperuserRequest) (*gs.AuthResponse, error) {
	return nil, s.wait(ctx)
}

func (s *slowGRPC) CheckAcl(ctx context.Context, _ *gs.CheckAclRequest) (*gs.AuthResponse, error) {
	return nil, s.wait(ctx)
}

func (s *slowGRPC) GetName(ctx context.Context, _ *empty.Empty) (*gs.NameResponse, error) {
	return nil, s.wait(ctx)
}

func (*slowGRPC) Halt(context.Context, *empty.Empty) (*empty.Empty, error) {
	return &empty.Empty{}, nil
}

// A gRPC check ends at grpc_timeout_ms.
func TestGRPCCallTimeout(t *testing.T) {
	srv := &slowGRPC{}
	host, port := startGRPC(t, srv)
	be, err := NewGRPC(map[string]string{"grpc_host": host, "grpc_port": port, "grpc_timeout_ms": "200"}, log.ErrorLevel)
	require.NoError(t, err)
	defer be.Halt()

	for name, check := range map[string]func() (bool, error){
		"user":      func() (bool, error) { return be.GetUser("u", "p", "c") },
		"superuser": func() (bool, error) { return be.GetSuperuser("u") },
		"acl":       func() (bool, error) { return be.CheckAcl("u", "t", "c", 1) },
	} {
		before := srv.calls.Load()
		start := time.Now()
		ok, err := check()
		elapsed := time.Since(start)
		require.False(t, ok, name)
		require.Equal(t, codes.DeadlineExceeded, status.Code(err), name)
		require.Equal(t, before+1, srv.calls.Load(), "%s: the server did not get the request", name)
		require.GreaterOrEqual(t, elapsed, 150*time.Millisecond, name)
		require.Less(t, elapsed, 2*time.Second, "%s: the check waited for the stalled server", name)
	}

	// GetName runs when a backend is registered, so a stalled server must not block it either.
	start := time.Now()
	require.Equal(t, "gRPC", be.GetName())
	elapsed := time.Since(start)
	require.GreaterOrEqual(t, elapsed, 150*time.Millisecond)
	require.Less(t, elapsed, 2*time.Second, "GetName waited for the stalled server")
}

func TestGRPCTimeoutOption(t *testing.T) {
	host, port := startGRPC(t, NewAuthServiceAPI())
	prev := log.GetLevel()
	log.SetLevel(log.WarnLevel) // NewGRPC does not set the level
	t.Cleanup(func() { log.SetLevel(prev) })
	for v, want := range map[string]time.Duration{"": 5 * time.Second, "1500": 1500 * time.Millisecond, "0": 0, "-5": 5 * time.Second, "x": 5 * time.Second,
		"9223372036854": 9223372036854 * time.Millisecond, "9223372036855": 5 * time.Second} {
		hook := logtest.NewGlobal()
		opts := map[string]string{"grpc_host": host, "grpc_port": port}
		if v != "" {
			opts["grpc_timeout_ms"] = v
		}
		be, err := NewGRPC(opts, log.WarnLevel)
		require.NoError(t, err)
		require.Equal(t, want, be.callTimeout, v)
		ctx, cancel := be.callContext()
		_, hasDeadline := ctx.Deadline()
		cancel()
		require.Equal(t, want != 0, hasDeadline, v)
		be.Halt()
		warned := false
		for _, e := range hook.AllEntries() {
			warned = warned || e.Level == log.WarnLevel && e.Message == "option grpc_timeout_ms must be a number of milliseconds (0 for no limit) in the range of a duration, the default (5000) is used"
		}
		require.Equal(t, v != "" && want == 5*time.Second, warned, v)
	}
}
