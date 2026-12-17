// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// myMaster is the backend user that PasswordLogin lets in by password, as an
// RDS master user.
const myMaster = "admin"

func masterHarness(t *testing.T, passwordLogin bool) (string, chan backendLogin) {
	t.Helper()
	return myHarness(t, myHarnessOpts{
		backendUser: myMaster, backendPass: myStorePassword, passwordLogin: passwordLogin,
	})
}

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

// TestMySQLLetsTheMasterUserInByPassword is RDS's master user once IAM auth
// is on: the same endpoint, a stock client, its password, TLS or not.
func TestMySQLLetsTheMasterUserInByPassword(t *testing.T) {
	t.Parallel()
	for _, useTLS := range []bool{true, false} {
		t.Run(fmt.Sprintf("tls=%v", useTLS), func(t *testing.T) {
			t.Parallel()
			addr, logins := masterHarness(t, true)
			if err := myPasswordConnect(addr, myMaster, myStorePassword, useTLS); err != nil {
				t.Fatalf("connect: %v", err)
			}
			if got := <-logins; got.user != myMaster {
				t.Errorf("backend saw user %q, want %q", got.user, myMaster)
			}
		})
	}
}

func TestMySQLRefusesTheMasterUsersWrongPassword(t *testing.T) {
	t.Parallel()
	addr, logins := masterHarness(t, true)
	wantAccessDenied(t, myPasswordConnect(addr, myMaster, "not-the-password", true))
	select {
	case <-logins:
		t.Error("a wrong password reached the backend")
	default:
	}
}

// Without PasswordLogin the master user is just another user: its password is
// taken as a token and refused.
func TestMySQLPasswordLoginIsOptIn(t *testing.T) {
	t.Parallel()
	addr, _ := masterHarness(t, false)
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr = myMaster, myStorePassword, "tcp", addr
	cfg.AllowCleartextPasswords = true
	cfg.TLS = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the proxy's certificate is self-signed
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(conn)
	defer func() { _ = db.Close() }()
	wantAccessDenied(t, db.PingContext(context.Background()))
}

// Password login is for the master user only: every other user still needs
// a token, and still gets one checked.
func TestMySQLPasswordLoginLeavesOtherUsersOnTokens(t *testing.T) {
	t.Parallel()
	addr, _ := masterHarness(t, true)
	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	if err := myConnect(addr, tok, true); err != nil {
		t.Fatalf("a token login with password login on: %v", err)
	}
	wantAccessDenied(t, myConnect(addr, myStorePassword, true))
}

// greetingScramble reads the 20-byte scramble out of a protocol-10 greeting.
func greetingScramble(t *testing.T, g []byte) []byte {
	t.Helper()
	_, rest, ok := bytes.Cut(g[1:], []byte{0})
	if !ok || len(rest) < 31+12 {
		t.Fatalf("malformed greeting %q", g)
	}
	return append(append([]byte{}, rest[4:12]...), rest[31:31+12]...)
}

func sha2Scramble(pw string, scramble []byte) []byte {
	h1 := sha256.Sum256([]byte(pw))
	h2 := sha256.Sum256(h1[:])
	h := sha256.New()
	h.Write(h2[:])
	h.Write(scramble)
	out := h.Sum(nil)
	for i := range out {
		out[i] ^= h1[i]
	}
	return out
}

// TestMySQLMasterUserOverCachingSHA2 speaks the wire, because it is the
// packets that matter: a client that answers with caching_sha2_password is
// told fast auth succeeded before the OK, and a client naming a plugin the
// proxy cannot check is switched to caching_sha2_password with the greeting's
// scramble.
func TestMySQLMasterUserOverCachingSHA2(t *testing.T) {
	t.Parallel()
	for _, plugin := range []string{"caching_sha2_password", "auth_gssapi_client"} {
		t.Run(plugin, func(t *testing.T) {
			t.Parallel()
			addr, logins := masterHarness(t, true)
			conn, _ := dial(t, addr)
			g, _, err := readMyPacket(conn)
			if err != nil {
				t.Fatalf("reading greeting: %v", err)
			}
			scramble := greetingScramble(t, g)
			flags := uint32(1<<9 | 1<<15 | 1<<19) // PROTOCOL_41, SECURE_CONNECTION, PLUGIN_AUTH
			auth := []byte("x")
			if plugin == "caching_sha2_password" {
				auth = sha2Scramble(myStorePassword, scramble)
			}
			if err = writeMyPacket(conn, 1, handshakeResponse(flags, myMaster, auth, plugin)); err != nil {
				t.Fatalf("writing handshake response: %v", err)
			}
			pkt, seq, err := readMyPacket(conn)
			if err != nil {
				t.Fatalf("reading reply: %v", err)
			}
			if plugin != "caching_sha2_password" {
				want := append([]byte("\xfecaching_sha2_password\x00"), scramble...)
				if !bytes.Equal(pkt, append(want, 0)) {
					t.Fatalf("got %q, want a switch to caching_sha2_password with the greeting's scramble", pkt)
				}
				if err = writeMyPacket(conn, seq+1, sha2Scramble(myStorePassword, scramble)); err != nil {
					t.Fatalf("writing switch response: %v", err)
				}
				if pkt, _, err = readMyPacket(conn); err != nil {
					t.Fatalf("reading reply: %v", err)
				}
			}
			if !bytes.Equal(pkt, []byte{0x01, 0x03}) {
				t.Fatalf("got %q, want fast auth success", pkt)
			}
			if pkt, _, err = readMyPacket(conn); err != nil || len(pkt) < 5 || pkt[0] != 0x00 {
				t.Fatalf("got %q, %v; want the backend's OK", pkt, err)
			}
			if status := binary.LittleEndian.Uint16(pkt[3:]); status != 0x22 {
				t.Errorf("status = %#x, want the backend's 0x22", status)
			}
			if got := <-logins; got.user != myMaster {
				t.Errorf("backend saw user %q, want %q", got.user, myMaster)
			}
		})
	}
}
