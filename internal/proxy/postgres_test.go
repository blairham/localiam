// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/kindstack-io/localiam/internal/proxy"
	"github.com/kindstack-io/localiam/verify"
)

const (
	pgHost     = "postgres"
	pgPort     = 5432
	pgDBUser   = "reports" // a member of rds_iam, granted to the role
	pgMaster   = "admin"   // a password user
	pgPassword = "master-password"
	pgOutsider = "outsider" // exists, has a password, is not in rds_iam; the role is granted it
	pgNever    = "never"    // never created; the role is granted it
)

// pgVerifier is the in-process RDS verifier, granting the role every user
// in dbUsers.
type pgVerifier struct {
	store   *verify.Store
	dbUsers []string
}

func (v pgVerifier) VerifyRDS(
	_ context.Context, token, host string, port int, dbUser string,
) (proxy.Identity, error) {
	res, err := verify.RDS(token, host, port, dbUser, region, v.store, time.Now().UTC())
	if err != nil {
		return proxy.Identity{}, err
	}
	granted := false
	for _, u := range v.dbUsers {
		granted = granted || u == dbUser
	}
	if !granted {
		return proxy.Identity{}, fmt.Errorf("not granted %s", dbUser)
	}
	return proxy.Identity{
		Service:     res.Service,
		Principal:   res.Principal,
		AccessKeyID: res.AccessKeyID,
		ExpiresAt:   res.ExpiresAt,
	}, nil
}

// fakePostgres answers logins as a Postgres with the pg_hba.conf kind-aws
// writes would: a member of rds_iam is let in at once (peer), anyone else is
// asked for SCRAM-SHA-256, and a user that does not exist fails at its end.
// It records everything a client sent it.
type fakePostgres struct {
	startups chan map[string]string
	// sent holds every message the proxy sent after a startup packet.
	sent    chan []byte
	cancels chan []byte
	members map[string]bool
	secrets map[string]string
	socket  string
	mu      sync.Mutex
	dials   int
}

func (f *fakePostgres) dialCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dials
}

func newFakePostgres(t *testing.T) *fakePostgres {
	t.Helper()
	// t.TempDir() is too long for a Unix socket's path on macOS.
	dir, err := os.MkdirTemp("", "pg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f := &fakePostgres{
		startups: make(chan map[string]string, 16),
		sent:     make(chan []byte, 64),
		cancels:  make(chan []byte, 4),
		members:  map[string]bool{pgDBUser: true},
		secrets:  map[string]string{pgMaster: pgPassword, pgOutsider: "outsider-password"},
		socket:   filepath.Join(dir, ".s.PGSQL.5432"),
	}
	ln, err := net.Listen("unix", f.socket)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.dials++
			f.mu.Unlock()
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakePostgres) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	body := make([]byte, binary.BigEndian.Uint32(lenBuf[:])-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return
	}
	if binary.BigEndian.Uint32(body) == 80877102 {
		f.cancels <- body
		return
	}
	params := startupParams(body[4:])
	f.startups <- params
	user := params["user"]

	ok := pgMessage('R', beInt32(0))
	ok = append(ok, pgMessage('K', append(beInt32(1), beInt32(2)...))...)
	ok = append(ok, pgMessage('Z', []byte{'I'})...)
	if f.members[user] {
		_, _ = conn.Write(ok)
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	if !f.scram(conn, user) {
		fail := pgMessage('E', []byte("SFATAL\x00C28P01\x00Mpassword authentication failed for user \""+user+"\"\x00\x00"))
		_, _ = conn.Write(fail)
		return
	}
	_, _ = conn.Write(ok)
	_, _ = io.Copy(io.Discard, conn)
}

// scram is the server's side of SCRAM-SHA-256, written from RFC 5802 apart
// from the proxy's client.
func (f *fakePostgres) scram(conn net.Conn, user string) bool {
	_, _ = conn.Write(pgMessage('R', append(beInt32(10), "SCRAM-SHA-256\x00\x00"...)))
	initial, err := f.read(conn)
	if err != nil {
		return false
	}
	mech, rest, _ := bytes.Cut(initial, []byte{0})
	if string(mech) != "SCRAM-SHA-256" || len(rest) < 4 {
		return false
	}
	clientFirst := string(rest[4:])
	bare := strings.TrimPrefix(clientFirst, "n,,")
	clientNonce := bare[strings.Index(bare, "r=")+2:]
	salt, iter := []byte("fake-salt-123456"), 4096
	serverFirst := fmt.Sprintf("r=%sSERVER,s=%s,i=%d", clientNonce, base64.StdEncoding.EncodeToString(salt), iter)
	_, _ = conn.Write(pgMessage('R', append(beInt32(11), serverFirst...)))
	final, err := f.read(conn)
	if err != nil {
		return false
	}
	secret, known := f.secrets[user]
	withoutProof, proof64, _ := strings.Cut(string(final), ",p=")
	salted, _ := pbkdf2.Key(sha256.New, secret, salt, iter, 32)
	mac := func(key []byte, s string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(s))
		return h.Sum(nil)
	}
	authMessage := bare + "," + serverFirst + "," + withoutProof
	clientKey := mac(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	sig := mac(stored[:], authMessage)
	proof, _ := base64.StdEncoding.DecodeString(proof64)
	if !known || len(proof) != len(sig) {
		return false
	}
	for i := range proof {
		proof[i] ^= sig[i]
	}
	if got := sha256.Sum256(proof); !hmac.Equal(got[:], stored[:]) {
		return false
	}
	v := base64.StdEncoding.EncodeToString(mac(mac(salted, "Server Key"), authMessage))
	_, _ = conn.Write(pgMessage('R', append(beInt32(12), "v="+v...)))
	return true
}

func (f *fakePostgres) read(conn net.Conn) ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint32(head[1:])-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	f.sent <- append([]byte{head[0]}, body...)
	return body, nil
}

func startupParams(b []byte) map[string]string {
	params := map[string]string{}
	fields := strings.Split(string(b), "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] == "" {
			break
		}
		params[fields[i]] = fields[i+1]
	}
	return params
}

func pgMessage(kind byte, body []byte) []byte {
	msg := make([]byte, 5+len(body))
	msg[0] = kind
	binary.BigEndian.PutUint32(msg[1:], uint32(len(body)+4))
	copy(msg[5:], body)
	return msg
}

func beInt32(v int32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(v))
	return b
}

// syncBuffer is a log sink the proxy's goroutines write while a test reads.
type syncBuffer struct {
	buf bytes.Buffer
	mu  sync.Mutex
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type pgHarnessOpts struct {
	forceSSL bool
}

// pgHarness stands the proxy up in front of the fake backend's socket.
func pgHarness(t *testing.T, o pgHarnessOpts) (string, *fakePostgres, *syncBuffer) {
	t.Helper()
	be := newFakePostgres(t)

	store := verify.NewStore()
	store.Add(verify.Principal{
		AccessKeyID: accessKey,
		SecretKey:   secretKey,
		Service:     "reports",
		ARN:         "arn:aws:iam::000000000000:role/reports",
		Expiration:  time.Now().UTC().Add(time.Hour),
	})
	logs := &syncBuffer{}
	p, err := proxy.NewPostgres(proxy.PostgresOptions{
		Verify:        pgVerifier{store: store, dbUsers: []string{pgDBUser, pgOutsider, pgNever, pgMaster}},
		BackendSocket: be.socket,
		Host:          pgHost,
		Port:          pgPort,
		ForceSSL:      o.forceSSL,
		Logger:        slog.New(slog.NewTextHandler(logs, nil)),
	})
	if err != nil {
		t.Fatalf("NewPostgres: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = p.Serve(ctx, ln) }()
	return ln.Addr().String(), be, logs
}

// rdsToken mints through aws-sdk-go-v2/feature/rds/auth — the exact function
// pgx-based services call, so the token is byte-identical to what they send.
func rdsToken(t *testing.T, dbUser string) string {
	t.Helper()
	provider := credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")
	tok, err := auth.BuildAuthToken(
		context.Background(), fmt.Sprintf("%s:%d", pgHost, pgPort), region, dbUser, provider,
	)
	if err != nil {
		t.Fatalf("BuildAuthToken: %v", err)
	}
	return tok
}

func pgConnect(t *testing.T, addr, user, password, sslmode string) error {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("splitting %q: %v", addr, err)
	}
	cfg, err := pgx.ParseConfig(
		fmt.Sprintf("host=%s port=%s dbname=reports user=%s sslmode=%s", host, port, user, sslmode),
	)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Password = password
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	return conn.Close(ctx)
}

func wantPGError(t *testing.T, err error, code, text string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("got %v, want a server error %s", err, code)
	}
	if pgErr.Code != code || !strings.Contains(pgErr.Message, text) {
		t.Fatalf("got %s %q, want %s containing %q", pgErr.Code, pgErr.Message, code, text)
	}
}

// drained reports every message the proxy sent the backend so far.
func drained(be *fakePostgres) [][]byte {
	var out [][]byte
	for {
		select {
		case m := <-be.sent:
			out = append(out, m)
		case <-time.After(100 * time.Millisecond):
			return out
		}
	}
}

// TestPgxAuthenticatesWithAnRdsIamToken is the IAM path end to end: the real
// pgx client, TLS, a token from the real RDS signer, and the proxy logging in
// over the socket as the user, replaying the client's startup packet.
func TestPgxAuthenticatesWithAnRdsIamToken(t *testing.T) {
	t.Parallel()
	addr, be, _ := pgHarness(t, pgHarnessOpts{})

	if err := pgConnect(t, addr, pgDBUser, rdsToken(t, pgDBUser), "require"); err != nil {
		t.Fatalf("connect: %v", err)
	}
	params := <-be.startups
	// The backend must see the CLIENT's startup packet, not one the proxy
	// invented — otherwise the database and user a workload asked for could
	// silently differ from what it got.
	if params["user"] != pgDBUser || params["database"] != "reports" {
		t.Errorf("backend saw %v, want user %s and database reports", params, pgDBUser)
	}
	if sent := drained(be); len(sent) != 0 {
		t.Errorf("the backend was sent %q after the startup; a peer login takes nothing", sent)
	}
}

// TestPgxIsRejectedWithABadToken: an expired or tampered token, a token for
// another user, and one for a user the role is not granted are refused with
// RDS's error, and the backend is never dialed.
func TestPgxIsRejectedWithABadToken(t *testing.T) {
	t.Parallel()
	tampered := strings.Replace(rdsToken(t, pgDBUser), "X-Amz-Expires=900", "X-Amz-Expires=9000", 1)
	for name, tc := range map[string]struct{ user, token string }{
		"tampered":       {pgDBUser, tampered},
		"another user's": {pgDBUser, rdsToken(t, "someone_else")},
		"not granted":    {"ungranted", rdsToken(t, "ungranted")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			addr, be, _ := pgHarness(t, pgHarnessOpts{})
			wantPGError(t, pgConnect(t, addr, tc.user, tc.token, "require"), "28000",
				fmt.Sprintf("PAM authentication failed for user %q", tc.user))
			if n := be.dialCount(); n != 0 {
				t.Errorf("the backend was dialed %d times for a token that does not verify", n)
			}
		})
	}
}

// TestATokenForAUserOutsideRdsIamNeverReachesTheBackend is localiam#81 for
// Postgres: a valid token for a user that is not an IAM user (one with a
// password, or one never created) is refused at the IAM layer, and the backend
// is sent no password and no SCRAM message made from it.
func TestATokenForAUserOutsideRdsIamNeverReachesTheBackend(t *testing.T) {
	t.Parallel()
	for _, user := range []string{pgOutsider, pgNever} {
		t.Run(user, func(t *testing.T) {
			t.Parallel()
			addr, be, logs := pgHarness(t, pgHarnessOpts{})
			wantPGError(t, pgConnect(t, addr, user, rdsToken(t, user), "require"), "28000", "PAM authentication failed")
			if sent := drained(be); len(sent) != 0 {
				t.Fatalf("the backend was sent %q", sent)
			}
			if !strings.Contains(logs.String(), "not a member of rds_iam") {
				t.Errorf("no IAM refusal logged: %s", logs.String())
			}
		})
	}
}

// TestPasswordLogins: the master user and every user outside rds_iam log in
// with their password beside the IAM users, as on RDS, over TLS (the proxy
// answers the backend's SCRAM) and without it (the exchange is relayed).
func TestPasswordLogins(t *testing.T) {
	t.Parallel()
	for _, sslmode := range []string{"require", "disable"} {
		t.Run(sslmode, func(t *testing.T) {
			t.Parallel()
			addr, be, _ := pgHarness(t, pgHarnessOpts{})
			if err := pgConnect(t, addr, pgMaster, pgPassword, sslmode); err != nil {
				t.Fatalf("connect: %v", err)
			}
			if got := (<-be.startups)["user"]; got != pgMaster {
				t.Errorf("backend saw %s", got)
			}
			wantPGError(t, pgConnect(t, addr, pgMaster, "not-the-password", sslmode), "28P01",
				"password authentication failed")
		})
	}
}

// TestAPasswordIsRefusedForAMemberOfRdsIam: RDS takes only a token for an IAM
// user, with TLS or without.
func TestAPasswordIsRefusedForAMemberOfRdsIam(t *testing.T) {
	t.Parallel()
	for _, sslmode := range []string{"require", "disable"} {
		t.Run(sslmode, func(t *testing.T) {
			t.Parallel()
			addr, _, _ := pgHarness(t, pgHarnessOpts{})
			wantPGError(t, pgConnect(t, addr, pgDBUser, pgPassword, sslmode), "28000", "PAM authentication failed")
		})
	}
}

// TestNoTokenIsAskedForInTheClear: without TLS the proxy never sends
// AuthenticationCleartextPassword for an IAM user, so a client never sends its
// token over the network unencrypted.
func TestNoTokenIsAskedForInTheClear(t *testing.T) {
	t.Parallel()
	addr, _, _ := pgHarness(t, pgHarnessOpts{})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	body := append(beInt32(196608), "user\x00"+pgDBUser+"\x00\x00"...)
	if _, err = conn.Write(append(beInt32(int32(len(body)+4)), body...)); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 1)
	if _, err = io.ReadFull(conn, head); err != nil {
		t.Fatal(err)
	}
	if head[0] != 'E' {
		t.Fatalf("the proxy answered %q, want an ErrorResponse before anything is asked", head)
	}
}

// TestForceSSLRefusesAClientWithoutTLS is rds.force_ssl: pg_hba's refusal,
// and the backend never dialed.
func TestForceSSLRefusesAClientWithoutTLS(t *testing.T) {
	t.Parallel()
	addr, be, _ := pgHarness(t, pgHarnessOpts{forceSSL: true})
	wantPGError(t, pgConnect(t, addr, pgMaster, pgPassword, "disable"), "28000", "no encryption")
	if n := be.dialCount(); n != 0 {
		t.Errorf("the backend was dialed %d times", n)
	}
	if err := pgConnect(t, addr, pgMaster, pgPassword, "require"); err != nil {
		t.Fatalf("with TLS: %v", err)
	}
}

// TestACancelRequestReachesTheBackend: a client cancels with the backend's
// own key, which reached it unchanged, over TLS or not.
func TestACancelRequestReachesTheBackend(t *testing.T) {
	t.Parallel()
	addr, be, _ := pgHarness(t, pgHarnessOpts{})
	cancel := append(beInt32(16), beInt32(80877102)...)
	cancel = append(cancel, append(beInt32(1), beInt32(2)...)...)
	for _, overTLS := range []bool{false, true} {
		raw, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conn := raw
		if overTLS {
			if _, err = raw.Write(append(beInt32(8), beInt32(80877103)...)); err != nil {
				t.Fatal(err)
			}
			if _, err = io.ReadFull(raw, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			conn = tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // self-signed
		}
		if _, err = conn.Write(cancel); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-be.cancels:
			if !bytes.Equal(got, cancel[4:]) {
				t.Errorf("backend got %x, want %x", got, cancel[4:])
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no cancel reached the backend (tls=%v)", overTLS)
		}
		_ = conn.Close()
	}
}

func TestNewPostgresRequiresItsTargets(t *testing.T) {
	t.Parallel()
	v := pgVerifier{store: verify.NewStore()}

	tests := []struct {
		name string
		opts proxy.PostgresOptions
	}{
		{name: "no verifier", opts: proxy.PostgresOptions{Backend: "x:1", Host: "h"}},
		{name: "no backend", opts: proxy.PostgresOptions{Verify: v, Host: "h"}},
		// The token is signed against Host:Port; without it the proxy would
		// accept one minted for any other database in the account.
		{name: "no signed host", opts: proxy.PostgresOptions{Verify: v, Backend: "x:1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := proxy.NewPostgres(tc.opts); err == nil {
				t.Error("expected an error")
			}
		})
	}
}
