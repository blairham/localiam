// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // mysql_native_password is defined over SHA-1
	"crypto/tls"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"
	"github.com/go-sql-driver/mysql"

	"github.com/blairham/localiam/internal/proxy"
	"github.com/blairham/localiam/verify"
)

const (
	myHost   = "mysql"
	myPort   = 3306
	myDBUser = "orders_app"
	myDB     = "orders"

	// myStorePassword is the BACKEND's own credential, which the proxy holds
	// and the client never sees.
	myStorePassword = "store-secret"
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

// backendLogin is what the fake backend saw a login ask for.
type backendLogin struct {
	user, database string
	flags          uint32
}

// fakeMySQL is a backend that checks a mysql_native_password login against
// myStorePassword and then answers COM_PING, which is all go-sql-driver's
// Ping needs. Like fakePostgres it does not run queries: the proxy's job ends
// at login, and the real-server test is TestMySQLAgainstARealServer.
func fakeMySQL(t *testing.T) (string, chan backendLogin) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	logins := make(chan backendLogin, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeMySQL(conn, logins)
		}
	}()
	return ln.Addr().String(), logins
}

func serveFakeMySQL(conn net.Conn, logins chan backendLogin) {
	defer func() { _ = conn.Close() }()
	scramble := []byte("abcdefghijklmnopqrst")
	caps := uint32(0xffffffff) &^ (1<<5 | 1<<11 | 1<<26) // no compression, no TLS

	g := []byte{10}
	g = append(g, "8.4.0-fake"...)
	g = append(g, 0)
	g = binary.LittleEndian.AppendUint32(g, 7)
	g = append(g, scramble[:8]...)
	g = append(g, 0)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps&0xffff))
	g = append(g, 255)
	g = binary.LittleEndian.AppendUint16(g, 2)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps>>16))
	g = append(g, 21)
	g = append(g, make([]byte, 10)...)
	g = append(g, scramble[8:]...)
	g = append(g, 0)
	g = append(g, "mysql_native_password\x00"...)
	if writeMyPacket(conn, 0, g) != nil {
		return
	}

	pkt, seq, err := readMyPacket(conn)
	if err != nil || len(pkt) < 33 {
		return
	}
	flags := binary.LittleEndian.Uint32(pkt)
	rest := pkt[32:]
	user, rest, _ := bytes.Cut(rest, []byte{0})
	n := int(rest[0])
	authResp := rest[1 : 1+n]
	rest = rest[1+n:]
	var db []byte
	if flags&(1<<3) != 0 {
		db, _, _ = bytes.Cut(rest, []byte{0})
	}
	logins <- backendLogin{user: string(user), database: string(db), flags: flags}

	if !bytes.Equal(authResp, nativeScramble(myStorePassword, scramble)) {
		e := append([]byte{0xff, 0x15, 0x04, '#'}, "28000Access denied (fake backend)"...)
		_ = writeMyPacket(conn, seq+1, e)
		return
	}
	// OK, with a status the client would not see unless the proxy forwarded
	// the backend's own OK: SERVER_STATUS_AUTOCOMMIT | SERVER_STATUS_NO_INDEX_USED.
	if writeMyPacket(conn, seq+1, []byte{0, 0, 0, 0x22, 0, 0, 0}) != nil {
		return
	}
	for {
		cmd, _, err := readMyPacket(conn)
		if err != nil || len(cmd) == 0 || cmd[0] == 0x01 { // COM_QUIT
			return
		}
		if writeMyPacket(conn, 1, []byte{0, 0, 0, 2, 0, 0, 0}) != nil {
			return
		}
	}
}

func nativeScramble(pw string, scramble []byte) []byte {
	h1 := sha1.Sum([]byte(pw)) //nolint:gosec // the protocol fixes SHA-1
	h2 := sha1.Sum(h1[:])      //nolint:gosec // the protocol fixes SHA-1
	h := sha1.New()            //nolint:gosec // the protocol fixes SHA-1
	h.Write(scramble)
	h.Write(h2[:])
	out := h.Sum(nil)
	for i := range out {
		out[i] ^= h1[i]
	}
	return out
}

func readMyPacket(r io.Reader) ([]byte, byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, 0, err
	}
	n := int(head[0]) | int(head[1])<<8 | int(head[2])<<16
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return body, head[3], err
}

func writeMyPacket(w io.Writer, seq byte, p []byte) error {
	buf := []byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), seq}
	_, err := w.Write(append(buf, p...))
	return err
}

type myHarnessOpts struct {
	tls           *tls.Config
	now           func() time.Time
	backendUser   string
	backendPass   string
	passwordLogin bool
}

func myHarness(t *testing.T, o myHarnessOpts) (string, chan backendLogin) {
	t.Helper()
	backendAddr, logins := fakeMySQL(t)
	return myProxyIn(t, backendAddr, o), logins
}

func myProxyIn(t *testing.T, backendAddr string, o myHarnessOpts) string {
	t.Helper()
	store := verify.NewStore()
	store.Add(verify.Principal{
		AccessKeyID: accessKey, SecretKey: secretKey, Service: "orders",
		ARN: "arn:aws:iam::000000000000:role/orders", Expiration: time.Now().UTC().Add(time.Hour),
	})
	if o.now == nil {
		o.now = func() time.Time { return time.Now().UTC() }
	}
	p, err := proxy.NewMySQL(proxy.MySQLOptions{
		Verify: myVerifier{store: store, now: o.now}, Backend: backendAddr,
		BackendUser: o.backendUser, BackendPassword: o.backendPass, PasswordLogin: o.passwordLogin,
		Host: myHost, Port: myPort, TLS: o.tls,
	})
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
// to mysql_clear_password, and a backend login with the store's own password.
func TestMySQLAuthenticatesWithAnRdsIamToken(t *testing.T) {
	t.Parallel()
	addr, logins := myHarness(t, myHarnessOpts{backendPass: myStorePassword})

	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	if err := myConnect(addr, tok, true); err != nil {
		t.Fatalf("connect: %v", err)
	}
	select {
	case got := <-logins:
		// With no BackendUser the proxy logs in as the user the token names, so
		// the backend's per-user grants still mean something.
		if got.user != myDBUser || got.database != myDB {
			t.Errorf("backend saw user %q db %q, want %q %q", got.user, got.database, myDBUser, myDB)
		}
		if got.flags&(1<<11) != 0 {
			t.Error("the backend login asked for TLS the backend never offered")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the backend never saw a login")
	}
}

func TestMySQLLogsInAsTheConfiguredBackendUser(t *testing.T) {
	t.Parallel()
	addr, logins := myHarness(t, myHarnessOpts{backendUser: "proxy", backendPass: myStorePassword})

	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	if err := myConnect(addr, tok, true); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if got := <-logins; got.user != "proxy" {
		t.Errorf("backend saw user %q, want proxy", got.user)
	}
}

// TestMySQLRejectsAnExpiredToken is the mint-once-never-refresh bug: a token
// past its 15 minutes reaches the proxy as access denied, the error RDS sends.
func TestMySQLRejectsAnExpiredToken(t *testing.T) {
	t.Parallel()
	later := func() time.Time { return time.Now().UTC().Add(16 * time.Minute) }
	addr, _ := myHarness(t, myHarnessOpts{backendPass: myStorePassword, now: later})

	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	wantAccessDenied(t, myConnect(addr, tok, true))
}

func TestMySQLRejectsATamperedToken(t *testing.T) {
	t.Parallel()
	addr, _ := myHarness(t, myHarnessOpts{backendPass: myStorePassword})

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
	addr, _ := myHarness(t, myHarnessOpts{backendPass: myStorePassword})

	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), "someone_else")
	wantAccessDenied(t, myConnect(addr, tok, true))
}

// A token signed for a different database endpoint — host or port — is a
// credential for that database, not this one.
func TestMySQLRejectsATokenForAnotherEndpoint(t *testing.T) {
	t.Parallel()
	addr, _ := myHarness(t, myHarnessOpts{backendPass: myStorePassword})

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
	addr, logins := myHarness(t, myHarnessOpts{backendPass: myStorePassword})

	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	wantAccessDenied(t, myConnect(addr, tok, false))
	select {
	case <-logins:
		t.Error("a plaintext client reached the backend")
	default:
	}
}

// TestMySQLNeverAsksForTheTokenInTheClear speaks the wire directly, because
// what matters is what the proxy did NOT send: on a plaintext connection it
// must answer the handshake response with an error, never with the auth switch
// that would make the client put its token on the wire unencrypted.
func TestMySQLNeverAsksForTheTokenInTheClear(t *testing.T) {
	t.Parallel()
	addr, _ := myHarness(t, myHarnessOpts{backendPass: myStorePassword})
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
	addr, logins := myHarness(t, myHarnessOpts{backendPass: myStorePassword})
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
	if got := <-logins; got.database != myDB {
		t.Errorf("backend saw db %q, want %q", got.database, myDB)
	}
}

// TestMySQLDeniesWhenTheBackendRefusesTheStoreCredential: a good token is not
// enough if the proxy's own backend login fails, and the client must not be
// left hanging.
func TestMySQLDeniesWhenTheBackendRefusesTheStoreCredential(t *testing.T) {
	t.Parallel()
	addr, _ := myHarness(t, myHarnessOpts{backendPass: "wrong"})

	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	wantAccessDenied(t, myConnect(addr, tok, true))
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
		{name: "no verifier", opts: proxy.MySQLOptions{Backend: "x:1", Host: "h"}},
		{name: "no backend", opts: proxy.MySQLOptions{Verify: v, Host: "h"}},
		// Without the signed host a token for any database in the account works.
		{name: "no signed host", opts: proxy.MySQLOptions{Verify: v, Backend: "x:1"}},
		// Password login is for one named user; with none it would be no one's.
		{name: "password login without a user", opts: proxy.MySQLOptions{
			Verify: v, Backend: "x:1", Host: "h", PasswordLogin: true,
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
