// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"
	"github.com/go-sql-driver/mysql"

	"github.com/kindstack-io/localiam/internal/proxy"
	"github.com/kindstack-io/localiam/verify"
)

const (
	myHost   = "mysql"
	myPort   = 3306
	myDBUser = "orders_app"
	myDB     = "orders"
)

// myVerifier is the in-process RDS verifier, with a clock the expiry test can
// move.
type myVerifier struct {
	store *verify.Store
	now   func() time.Time
}

func (v myVerifier) VerifyRDS(
	_ context.Context, token, host string, port int, dbUser string,
) (proxy.Identity, error) {
	res, err := verify.RDS(token, host, port, dbUser, region, v.store, v.now())
	if err != nil {
		return proxy.Identity{}, err
	}
	return proxy.Identity{
		Service: res.Service, Principal: res.Principal,
		AccessKeyID: res.AccessKeyID, ExpiresAt: res.ExpiresAt,
	}, nil
}

type myHarnessOpts struct {
	tls        *tls.Config
	backendTLS *tls.Config
	now        func() time.Time
	logs       *syncBuffer
}

// myHarness is the proxy in front of a fake backend. Given o.backendTLS, the
// fake must be told its half with newFakeMySQL; see myProxyIn.
func myHarness(t *testing.T, o myHarnessOpts) (string, *fakeMySQL) {
	t.Helper()
	be := newFakeMySQL(t, nil)
	return myProxyIn(t, be.tcp, be.socket, o), be
}

func myProxyIn(t *testing.T, backendAddr, socket string, o myHarnessOpts) string {
	t.Helper()
	store := verify.NewStore()
	store.Add(verify.Principal{
		AccessKeyID: accessKey, SecretKey: secretKey, Service: "orders",
		ARN: "arn:aws:iam::000000000000:role/orders", Expiration: time.Now().UTC().Add(time.Hour),
	})
	if o.now == nil {
		o.now = func() time.Time { return time.Now().UTC() }
	}
	opts := proxy.MySQLOptions{
		Verify: myVerifier{store: store, now: o.now}, Backend: backendAddr, BackendSocket: socket,
		BackendTLS: o.backendTLS, Host: myHost, Port: myPort, TLS: o.tls,
	}
	if o.logs != nil {
		opts.Logger = slog.New(slog.NewTextHandler(o.logs, nil))
	}
	p, err := proxy.NewMySQL(opts)
	if err != nil {
		t.Fatalf("NewMySQL: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = p.Serve(ctx, ln) }()
	return ln.Addr().String()
}

// myToken mints through aws-sdk-go-v2/feature/rds/auth — the same builder a
// Go service hands go-sql-driver as its password.
func myToken(t *testing.T, endpoint, dbUser string) string {
	t.Helper()
	provider := credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")
	tok, err := auth.BuildAuthToken(context.Background(), endpoint, region, dbUser, provider)
	if err != nil {
		t.Fatalf("BuildAuthToken: %v", err)
	}
	return tok
}

// myConnect connects the way an RDS IAM client is configured: TLS without
// verification (the proxy's certificate is self-signed) and the cleartext
// plugin allowed, which go-sql-driver refuses otherwise.
func myConnect(addr, token string, useTLS bool) error {
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName = myDBUser, token, "tcp", addr, myDB
	cfg.AllowCleartextPasswords = true
	cfg.Timeout = 5 * time.Second
	if useTLS {
		cfg.TLS = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the IAM client posture under test
	}
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		return err
	}
	db := sql.OpenDB(conn)
	defer func() { _ = db.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return db.PingContext(ctx)
}

func wantAccessDenied(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("a bad token was accepted")
	}
	var me *mysql.MySQLError
	if !errors.As(err, &me) || me.Number != 1045 {
		t.Fatalf("got %v, want MySQL error 1045 (access denied)", err)
	}
}

// TestMySQLAuthenticatesWithAnRdsIamToken is the whole path: the real
// go-sql-driver client, TLS, a token from the real RDS signer, the auth switch
// to mysql_clear_password, and a backend session of the user the token names,
// over the Unix socket.
func TestMySQLAuthenticatesWithAnRdsIamToken(t *testing.T) {
	t.Parallel()
	addr, be := myHarness(t, myHarnessOpts{})

	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	if err := myConnect(addr, tok, true); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if got := <-be.logins; got != (backendLogin{user: myDBUser, network: "unix"}) {
		t.Errorf("backend saw %+v, want %s over the socket", got, myDBUser)
	}
	if got := <-be.commands; string(got) != "\x02"+myDB {
		t.Errorf("first command %q, want COM_INIT_DB %s", got, myDB)
	}
}

// TestMySQLRejectsAnExpiredToken is the mint-once-never-refresh bug: a token
// past its 15 minutes reaches the proxy as access denied, the error RDS sends.
func TestMySQLRejectsAnExpiredToken(t *testing.T) {
	t.Parallel()
	later := func() time.Time { return time.Now().UTC().Add(16 * time.Minute) }
	addr, _ := myHarness(t, myHarnessOpts{now: later})

	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	wantAccessDenied(t, myConnect(addr, tok, true))
}

func TestMySQLRejectsATamperedToken(t *testing.T) {
	t.Parallel()
	addr, _ := myHarness(t, myHarnessOpts{})

	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	i := strings.Index(tok, "X-Amz-Signature=") + len("X-Amz-Signature=")
	flipped := byte('0')
	if tok[i] == '0' {
		flipped = '1'
	}
	tampered := tok[:i] + string(flipped) + tok[i+1:]
	wantAccessDenied(t, myConnect(addr, tampered, true))
}

// A validly signed token for another database user must not log in as this
// one: the user on the wire is checked against the token's DBUser.
func TestMySQLRejectsATokenForAnotherUser(t *testing.T) {
	t.Parallel()
	addr, _ := myHarness(t, myHarnessOpts{})

	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), "someone_else")
	wantAccessDenied(t, myConnect(addr, tok, true))
}

// A token signed for a different database endpoint — host or port — is a
// credential for that database, not this one.
func TestMySQLRejectsATokenForAnotherEndpoint(t *testing.T) {
	t.Parallel()
	addr, _ := myHarness(t, myHarnessOpts{})

	for _, endpoint := range []string{"other-mysql:3306", fmt.Sprintf("%s:5432", myHost)} {
		t.Run(endpoint, func(t *testing.T) {
			t.Parallel()
			wantAccessDenied(t, myConnect(addr, myToken(t, endpoint, myDBUser), true))
		})
	}
}

// TestMySQLRefusesPlaintext pins the TLS requirement at the client-library
// level: a client that does not ask for TLS gets access denied, not a login.
func TestMySQLRefusesPlaintext(t *testing.T) {
	t.Parallel()
	addr, be := myHarness(t, myHarnessOpts{})

	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	wantAccessDenied(t, myConnect(addr, tok, false))
	select {
	case <-be.logins:
		t.Error("a plaintext client was logged in")
	default:
	}
}

// TestMySQLNeverAsksForTheTokenInTheClear speaks the wire directly, because
// what matters is what the proxy did NOT send: on a plaintext connection it
// must answer the handshake response with an error, never with the auth switch
// that would make the client put its token on the wire unencrypted.
func TestMySQLNeverAsksForTheTokenInTheClear(t *testing.T) {
	t.Parallel()
	addr, _ := myHarness(t, myHarnessOpts{})
	conn, _ := dial(t, addr)

	if _, _, err := readMyPacket(conn); err != nil {
		t.Fatalf("reading greeting: %v", err)
	}
	flags := uint32(1<<9 | 1<<15 | 1<<19) // PROTOCOL_41, SECURE_CONNECTION, PLUGIN_AUTH; no SSL
	resp := handshakeResponse(flags, myDBUser, []byte("x"), "mysql_native_password")
	if err := writeMyPacket(conn, 1, resp); err != nil {
		t.Fatalf("writing handshake response: %v", err)
	}
	pkt, _, err := readMyPacket(conn)
	if err != nil {
		t.Fatalf("reading reply: %v", err)
	}
	if len(pkt) < 3 || pkt[0] != 0xff || binary.LittleEndian.Uint16(pkt[1:]) != 1045 {
		t.Fatalf("got packet %q, want an ERR 1045 — anything else invites a cleartext token", pkt)
	}
}

// TestMySQLAcceptsTheCleartextPluginUpFront covers a client that names
// mysql_clear_password in its handshake response, so no switch is needed. The
// mysql CLI with --enable-cleartext-plugin can do this; go-sql-driver takes the
// switch path above.
func TestMySQLAcceptsTheCleartextPluginUpFront(t *testing.T) {
	t.Parallel()
	addr, be := myHarness(t, myHarnessOpts{})
	raw, _ := dial(t, addr)

	if _, _, err := readMyPacket(raw); err != nil {
		t.Fatalf("reading greeting: %v", err)
	}
	flags := uint32(1<<9 | 1<<11 | 1<<15 | 1<<19 | 1<<21 | 1<<3) // + SSL, LENENC auth, CONNECT_WITH_DB
	sslReq := handshakeResponse(flags, "", nil, "")[:32]
	if err := writeMyPacket(raw, 1, sslReq); err != nil {
		t.Fatalf("writing SSLRequest: %v", err)
	}
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // the IAM client posture
	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	resp := handshakeResponse(flags, myDBUser, append([]byte(tok), 0), "mysql_clear_password")
	if err := writeMyPacket(conn, 2, resp); err != nil {
		t.Fatalf("writing handshake response: %v", err)
	}
	pkt, seq, err := readMyPacket(conn)
	if err != nil {
		t.Fatalf("reading reply: %v", err)
	}
	if len(pkt) == 0 || pkt[0] != 0x00 {
		t.Fatalf("got packet %q, want OK", pkt)
	}
	if seq != 3 {
		t.Errorf("OK carried sequence %d, want 3", seq)
	}
	// The backend's own status bits, not ones the proxy made up.
	if status := binary.LittleEndian.Uint16(pkt[3:]); status != 0x22 {
		t.Errorf("status = %#x, want the backend's 0x22", status)
	}
	if got := <-be.logins; got.user != myDBUser {
		t.Errorf("backend saw user %q, want %q", got.user, myDBUser)
	}
}

// handshakeResponse builds a HandshakeResponse41, with a length-encoded auth
// field when flags carry PLUGIN_AUTH_LENENC_CLIENT_DATA — an IAM token is too
// long for the 1-byte form.
func handshakeResponse(flags uint32, user string, authData []byte, plugin string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, flags)
	b = binary.LittleEndian.AppendUint32(b, 1<<24)
	b = append(b, 255)
	b = append(b, make([]byte, 23)...)
	b = append(b, user...)
	b = append(b, 0)
	if flags&(1<<21) != 0 {
		b = append(b, 0xfc)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(authData)))
	} else {
		b = append(b, byte(len(authData)))
	}
	b = append(b, authData...)
	if flags&(1<<3) != 0 {
		b = append(b, myDB...)
		b = append(b, 0)
	}
	b = append(b, plugin...)
	return append(b, 0)
}

func TestNewMySQLRequiresItsTargets(t *testing.T) {
	t.Parallel()
	v := myVerifier{store: verify.NewStore(), now: time.Now}
	for _, tc := range []struct {
		name string
		opts proxy.MySQLOptions
	}{
		{name: "no verifier", opts: proxy.MySQLOptions{Backend: "x:1", BackendSocket: "s", Host: "h"}},
		{name: "no backend", opts: proxy.MySQLOptions{Verify: v, BackendSocket: "s", Host: "h"}},
		{name: "no backend socket", opts: proxy.MySQLOptions{Verify: v, Backend: "x:1", Host: "h"}},
		// Without the signed host a token for any database in the account works.
		{name: "no signed host", opts: proxy.MySQLOptions{Verify: v, Backend: "x:1", BackendSocket: "s"}},
		// It is written into SQL.
		{name: "an os user with a quote", opts: proxy.MySQLOptions{
			Verify: v, Backend: "x:1", BackendSocket: "s", Host: "h", BackendOSUser: "my'sql",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := proxy.NewMySQL(tc.opts); err == nil {
				t.Error("expected an error")
			}
		})
	}
}
