// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// myPasswordConnect logs in the way a setup script does: a stock client, a
// password, no cleartext plugin.
func myPasswordConnect(addr, user, password string, useTLS bool) error {
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr = user, password, "tcp", addr
	cfg.Timeout = 5 * time.Second
	if useTLS {
		cfg.TLS = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the proxy's certificate is self-signed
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

// TestMySQLRelaysPasswordLogins: accounts with a password keep using it beside
// the IAM users, as the master user and every other one does on RDS, and the
// proxy holds none of them. A client without TLS reaches the backend without
// it, over TCP, so the backend decides what that connection may carry.
func TestMySQLRelaysPasswordLogins(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		user    string
		network string
		useTLS  bool
	}{
		{user: myMaster, useTLS: true, network: "unix"},
		{user: myMaster, useTLS: false, network: "tcp"},
		// caching_sha2_password: full authentication, which sends the password
		// over TLS, then the fast path, which sends the client two packets in
		// a row.
		{user: myReporter, useTLS: true, network: "unix"},
	} {
		t.Run(fmt.Sprintf("%s tls=%v", tc.user, tc.useTLS), func(t *testing.T) {
			t.Parallel()
			addr, be := myHarness(t, myHarnessOpts{})
			for range 2 {
				if err := myPasswordConnect(addr, tc.user, myPassword, tc.useTLS); err != nil {
					t.Fatalf("connect: %v", err)
				}
				if got := <-be.logins; got.user != tc.user || got.network != tc.network {
					t.Errorf("backend saw %+v, want %s over %s", got, tc.user, tc.network)
				}
			}
			wantAccessDenied(t, myPasswordConnect(addr, tc.user, "not-the-password", tc.useTLS))
		})
	}
}

// TestMySQLRefusesAUserTheDatabaseDoesNotHave: a valid token for a role
// granted the user is not enough when no one created it, as on RDS.
func TestMySQLRefusesAUserTheDatabaseDoesNotHave(t *testing.T) {
	t.Parallel()
	addr, be := myHarness(t, myHarnessOpts{})
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr = "never_created", "tcp", addr
	cfg.Passwd = myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), "never_created")
	cfg.AllowCleartextPasswords = true
	cfg.TLS = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the IAM client posture
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(conn)
	defer func() { _ = db.Close() }()
	wantAccessDenied(t, db.PingContext(context.Background()))
	select {
	case got := <-be.logins:
		t.Errorf("the backend let %+v in", got)
	default:
	}
}

// TestMySQLTellsAnUnverifiedClientNothing: the backend has opened the session
// before the token is checked, so what matters is that nothing of it, nor of
// the databases behind it, is reachable or visible until then.
func TestMySQLTellsAnUnverifiedClientNothing(t *testing.T) {
	t.Parallel()
	addr, be := myHarness(t, myHarnessOpts{})
	wantAccessDenied(t, myConnect(addr, "not-a-token", true))
	<-be.logins
	select {
	case cmd := <-be.commands:
		t.Errorf("an unverified client's login sent the backend %q", cmd)
	default:
	}
}

// TestMySQLPassesOnAnUnknownDatabase: the error is the backend's own, after
// the login, not an access denied the application would misread.
func TestMySQLPassesOnAnUnknownDatabase(t *testing.T) {
	t.Parallel()
	addr, _ := myHarness(t, myHarnessOpts{})
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName = myMaster, myPassword, "tcp", addr, "nope"
	cfg.TLS = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the proxy's certificate is self-signed
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(conn)
	defer func() { _ = db.Close() }()
	var me *mysql.MySQLError
	if err = db.PingContext(context.Background()); !errors.As(err, &me) || me.Number != 1049 {
		t.Errorf("got %v, want the backend's 1049", err)
	}
}

// TestMySQLCarriesTLSOverTheSocket: an account with REQUIRE SSL, which is how
// AWS documents an IAM user, is refused on a socket without it. The backend's
// certificate is verified.
func TestMySQLCarriesTLSOverTheSocket(t *testing.T) {
	t.Parallel()
	server, client := fakeBackendTLS(t)
	_, stranger := fakeBackendTLS(t)
	be := newFakeMySQL(t, server)
	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)

	if err := myConnect(myProxyIn(t, be.tcp, be.socket, myHarnessOpts{backendTLS: client}), tok, true); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if got := <-be.logins; !got.tls {
		t.Errorf("backend saw %+v, want TLS", got)
	}
	wantAccessDenied(t, myConnect(myProxyIn(t, be.tcp, be.socket, myHarnessOpts{backendTLS: stranger}), tok, true))
}

// TestMySQLGreetsAsTheBackend: clients read the version, and KILL QUERY needs
// the connection id, so both are the backend's.
func TestMySQLGreetsAsTheBackend(t *testing.T) {
	t.Parallel()
	addr, _ := myHarness(t, myHarnessOpts{})
	conn, _ := dial(t, addr)
	g, _, err := readMyPacket(conn)
	if err != nil {
		t.Fatal(err)
	}
	version, rest, _ := bytes.Cut(g[1:], []byte{0})
	if string(version) != fakeVersion || binary.LittleEndian.Uint32(rest) != fakeConnID {
		t.Errorf("greeting %q, want the backend's version and connection id", g)
	}
}

// mySession logs in over the wire and returns the connection, for the
// commands no client library sends on request.
func mySession(t *testing.T, addr, user, password string, useTLS bool) net.Conn {
	t.Helper()
	conn, _ := dial(t, addr)
	if _, _, err := readMyPacket(conn); err != nil {
		t.Fatal(err)
	}
	flags := uint32(1<<9 | 1<<15 | 1<<19)
	seq := byte(1)
	if useTLS {
		flags |= 1 << 11
		if err := writeMyPacket(conn, seq, handshakeResponse(flags, "", nil, "")[:32]); err != nil {
			t.Fatal(err)
		}
		conn = tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // the IAM client posture
		seq++
	}
	if err := writeMyPacket(conn, seq, handshakeResponse(flags, user, nil, "mysql_native_password")); err != nil {
		t.Fatal(err)
	}
	pkt, seq, err := readMyPacket(conn)
	if err != nil || pkt[0] != 0xfe {
		t.Fatalf("got %q, %v; want an auth switch", pkt, err)
	}
	answer := []byte(password + "\x00")
	if bytes.HasPrefix(pkt[1:], []byte("mysql_native_password")) {
		answer = nativeScramble(password, []byte(fakeScramble2))
	}
	if err = writeMyPacket(conn, seq+1, answer); err != nil {
		t.Fatal(err)
	}
	if pkt, _, err = readMyPacket(conn); err != nil || pkt[0] != 0 {
		t.Fatalf("got %q, %v; want OK", pkt, err)
	}
	return conn
}

// TestMySQLRefusesToChangeUserOverTheSocket: 🚨 a COM_CHANGE_USER that reached
// the socket would make any session that of any IAM user, because auth_socket
// asks the proxy's OS user and not the client. Over TCP the backend refuses
// those accounts itself, so there it passes.
func TestMySQLRefusesToChangeUserOverTheSocket(t *testing.T) {
	t.Parallel()
	change := append([]byte{0x11}, myOtherIAMUser+"\x00\x00\x00"...)
	for _, tc := range []struct {
		user, name string
		useTLS     bool
	}{
		{name: "an iam session", user: myDBUser, useTLS: true},
		{name: "a password session", user: myMaster, useTLS: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			addr, be := myHarness(t, myHarnessOpts{})
			password := myPassword
			if tc.user == myDBUser {
				password = myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
			}
			conn := mySession(t, addr, tc.user, password, tc.useTLS)
			if err := writeMyPacket(conn, 0, change); err != nil {
				t.Fatal(err)
			}
			pkt, seq, err := readMyPacket(conn)
			if err != nil || pkt[0] != 0xff || binary.LittleEndian.Uint16(pkt[1:]) != 1235 || seq != 1 {
				t.Fatalf("got %q seq %d, %v; want ERR 1235", pkt, seq, err)
			}
			if _, _, err = readMyPacket(conn); err == nil {
				t.Error("the session is still open")
			}
			select {
			case cmd := <-be.commands:
				t.Errorf("the backend got %q", cmd)
			default:
			}
		})
	}
}

func TestMySQLPassesChangeUserOnOverTCP(t *testing.T) {
	t.Parallel()
	addr, be := myHarness(t, myHarnessOpts{})
	conn := mySession(t, addr, myMaster, myPassword, false)
	if err := writeMyPacket(conn, 0, []byte("\x11someone\x00\x00\x00")); err != nil {
		t.Fatal(err)
	}
	if pkt, _, err := readMyPacket(conn); err != nil || pkt[0] != 0 {
		t.Fatalf("got %q, %v; want the backend's answer", pkt, err)
	}
	if got := <-be.commands; got[0] != 0x11 {
		t.Errorf("the backend got %q", got)
	}
}

// TestMySQLRewritesRDSsCreateUser through a session: the packet's length
// follows the statement, and the command after it still arrives whole.
func TestMySQLRewritesRDSsCreateUser(t *testing.T) {
	t.Parallel()
	addr, be := myHarness(t, myHarnessOpts{})
	conn := mySession(t, addr, myMaster, myPassword, true)
	for _, tc := range []struct{ send, want string }{
		{
			"\x03CREATE USER jane IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'",
			"\x03CREATE USER jane IDENTIFIED WITH auth_socket AS 'mysql'",
		},
		{
			"\x16ALTER USER jane IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'",
			"\x16ALTER USER jane IDENTIFIED WITH auth_socket AS 'mysql'",
		},
		{"\x03SELECT 'AWSAuthenticationPlugin'", "\x03SELECT 'AWSAuthenticationPlugin'"},
		{"\x0e", "\x0e"},
	} {
		if err := writeMyPacket(conn, 0, []byte(tc.send)); err != nil {
			t.Fatal(err)
		}
		if pkt, _, err := readMyPacket(conn); err != nil || pkt[0] != 0 {
			t.Fatalf("reply %q, %v", pkt, err)
		}
		if got := <-be.commands; string(got) != tc.want {
			t.Errorf("the backend got %q, want %q", got, tc.want)
		}
	}
}

// TestMySQLStreamsWhatIsNotACommand: a LOAD DATA LOCAL's packets count past
// 255 and start again at 0, and a file may hold anything, a
// COM_CHANGE_USER's first byte included.
func TestMySQLStreamsWhatIsNotACommand(t *testing.T) {
	t.Parallel()
	addr, be := myHarness(t, myHarnessOpts{})
	conn := mySession(t, addr, myMaster, myPassword, true)
	for seq := 2; seq <= 0x100; seq++ {
		if err := writeMyPacket(conn, byte(seq), []byte{0x11}); err != nil {
			t.Fatalf("packet %d: %v", seq, err)
		}
	}
	// The backend's answer first: a proxy that took a packet for a command
	// answers it itself and closes, and the backend then hears nothing.
	if pkt, _, err := readMyPacket(conn); err != nil || pkt[0] != 0 {
		t.Fatalf("reply %q, %v", pkt, err)
	}
	if got := <-be.commands; !bytes.Equal(got, []byte{0x11}) { // the one numbered 0
		t.Errorf("the backend got %q", got)
	}
}

// TestMySQLNeverRelaysATokenAsAPassword is localiam#81: a valid token for a
// user that is not an IAM user (one with a password, or one never created) is
// refused at the IAM layer, and mysqld never receives it as a password.
func TestMySQLNeverRelaysATokenAsAPassword(t *testing.T) {
	t.Parallel()
	for _, user := range []string{myReporter, "never_created"} {
		t.Run(user, func(t *testing.T) {
			t.Parallel()
			logs := &syncBuffer{}
			addr, be := myHarness(t, myHarnessOpts{logs: logs})
			cfg := mysql.NewConfig()
			cfg.User, cfg.Net, cfg.Addr = user, "tcp", addr
			cfg.Passwd = myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), user)
			cfg.AllowCleartextPasswords = true
			cfg.TLS = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the IAM client posture
			conn, err := mysql.NewConnector(cfg)
			if err != nil {
				t.Fatal(err)
			}
			db := sql.OpenDB(conn)
			defer func() { _ = db.Close() }()
			wantAccessDenied(t, db.PingContext(context.Background()))
			select {
			case got := <-be.cleartext:
				t.Fatalf("the backend received %q as a password", got)
			default:
			}
			if !strings.Contains(logs.String(), "not an IAM user") {
				t.Errorf("no IAM refusal logged: %s", logs.String())
			}
		})
	}
}
