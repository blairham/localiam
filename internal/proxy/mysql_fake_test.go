// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // mysql_native_password is defined over SHA-1
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/kindstack-io/localiam/internal/proxy"
)

// The fake backend's accounts. myDBUser and myOtherIAMUser are auth_socket
// accounts, as RDS's IAM users are here; myMaster has a
// mysql_native_password and myReporter a caching_sha2_password, which the
// server can check by its scramble only once a login has cached it.
const (
	myOtherIAMUser = "billing_app"
	myMaster       = "admin"
	myReporter     = "reporter"
	myPassword     = "their-own-password"

	fakeVersion = "8.4.99-fake"
	fakeConnID  = 4242
	// fakeStatus is a status the client would not see unless the proxy
	// forwarded the backend's own OK: SERVER_STATUS_AUTOCOMMIT |
	// SERVER_STATUS_NO_INDEX_USED.
	fakeStatus = 0x22

	fakeScramble  = "abcdefghijklmnopqrst"
	fakeScramble2 = "ABCDEFGHIJKLMNOPQRST"
)

// backendLogin is what the fake backend saw a login ask for.
type backendLogin struct {
	user    string
	network string
	tls     bool
}

// fakeMySQL is a backend that answers logins as a real MySQL was measured to
// (blairham/kind-aws#53): an account is named its plugin whatever the client
// claims to use, except that auth_socket lets the peer in at once over the
// Unix socket and refuses it over TCP. It answers pings and selects databases
// but runs no queries; TestMySQLAgainstARealServer does.
type fakeMySQL struct {
	tls      *tls.Config
	logins   chan backendLogin
	commands chan []byte
	// cleartext holds every password a client sent in the clear (over TLS)
	// through caching_sha2_password's full authentication.
	cleartext chan string
	tcp       string
	socket    string
	cached    atomic.Bool
}

func newFakeMySQL(t *testing.T, cfg *tls.Config) *fakeMySQL {
	t.Helper()
	// t.TempDir() is too long for a Unix socket's path on macOS.
	dir, err := os.MkdirTemp("", "my")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f := &fakeMySQL{
		tls: cfg, logins: make(chan backendLogin, 8), commands: make(chan []byte, 64),
		cleartext: make(chan string, 8),
		socket:    filepath.Join(dir, "mysqld.sock"),
	}
	for network, addr := range map[string]string{"tcp": "127.0.0.1:0", "unix": f.socket} {
		ln, err := net.Listen(network, addr)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		if network == "tcp" {
			f.tcp = ln.Addr().String()
		}
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go f.serve(conn, network)
			}
		}()
	}
	return f
}

// fakeBackendTLS is a certificate for mysqld, and the config that trusts it.
func fakeBackendTLS(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	b, err := proxy.GenerateCA([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(b.CertPEM, b.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(b.CAPEM)
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		&tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}
}

func (f *fakeMySQL) greeting() []byte {
	caps := uint32(0xffffffff) &^ (1<<5 | 1<<11 | 1<<26) // no compression, no TLS
	if f.tls != nil {
		caps |= 1 << 11
	}
	g := append([]byte{10}, fakeVersion...)
	g = append(g, 0)
	g = binary.LittleEndian.AppendUint32(g, fakeConnID)
	g = append(g, fakeScramble[:8]...)
	g = append(g, 0)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps&0xffff))
	g = append(g, 255)
	g = binary.LittleEndian.AppendUint16(g, 2)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps>>16))
	g = append(g, 21)
	g = append(g, make([]byte, 10)...)
	g = append(g, fakeScramble[8:]...)
	g = append(g, 0)
	return append(g, "caching_sha2_password\x00"...)
}

func (f *fakeMySQL) serve(conn net.Conn, network string) {
	defer func() { _ = conn.Close() }()
	if writeMyPacket(conn, 0, f.greeting()) != nil {
		return
	}
	pkt, seq, err := readMyPacket(conn)
	if err != nil || len(pkt) < 32 {
		return
	}
	login := backendLogin{network: network}
	if binary.LittleEndian.Uint32(pkt)&(1<<11) != 0 {
		conn, login.tls = tls.Server(conn, f.tls), true
		if pkt, seq, err = readMyPacket(conn); err != nil {
			return
		}
	}
	user, _, _ := bytes.Cut(pkt[32:], []byte{0})
	login.user = string(user)

	ok := []byte{0, 0, 0, fakeStatus, 0, 0, 0}
	denied := append([]byte{0xff, 0x15, 0x04, '#'}, "28000Access denied (fake backend)"...)
	switch login.user {
	case myDBUser, myOtherIAMUser:
		if network != "unix" {
			// 1698, as auth_socket refuses.
			_ = writeMyPacket(conn, seq+1, append([]byte{0xff, 0xa2, 0x06, '#'}, "28000Access denied"...))
			return
		}
		seq++
	case myMaster:
		_ = writeMyPacket(conn, seq+1, []byte("\xfemysql_native_password\x00"+fakeScramble2+"\x00"))
		if pkt, seq, err = readMyPacket(conn); err != nil {
			return
		}
		if !bytes.Equal(pkt, nativeScramble(myPassword, []byte(fakeScramble2))) {
			_ = writeMyPacket(conn, seq+1, denied)
			return
		}
		seq++
	default:
		// caching_sha2_password: the fast path when the server has the
		// password cached, otherwise the password itself, in the clear on a
		// secure connection. An unknown user is taken through it too.
		_ = writeMyPacket(conn, seq+1, []byte("\xfecaching_sha2_password\x00"+fakeScramble2+"\x00"))
		if pkt, seq, err = readMyPacket(conn); err != nil {
			return
		}
		if login.user == myReporter && f.cached.Load() && bytes.Equal(pkt, sha2Scramble(myPassword, []byte(fakeScramble2))) {
			// Told the fast path succeeded, then the OK: two packets in a row.
			_ = writeMyPacket(conn, seq+1, []byte{0x01, 0x03})
			seq += 2
			break
		}
		_ = writeMyPacket(conn, seq+1, []byte{0x01, 0x04})
		if pkt, seq, err = readMyPacket(conn); err != nil {
			return
		}
		f.cleartext <- string(pkt)
		if login.user != myReporter || string(pkt) != myPassword+"\x00" {
			_ = writeMyPacket(conn, seq+1, denied)
			return
		}
		f.cached.Store(true)
		seq++
	}
	f.logins <- login
	if writeMyPacket(conn, seq, ok) != nil {
		return
	}
	f.session(conn)
}

// session answers a logged-in client's commands, and records them.
func (f *fakeMySQL) session(conn net.Conn) {
	for {
		cmd, seq, err := readMyPacket(conn)
		if err != nil {
			return
		}
		if seq != 0 {
			continue // the rest of a LOAD DATA LOCAL
		}
		f.commands <- cmd
		if len(cmd) == 0 || cmd[0] == 0x01 { // COM_QUIT
			return
		}
		reply := []byte{0, 0, 0, fakeStatus, 0, 0, 0}
		if cmd[0] == 0x02 && string(cmd[1:]) != myDB {
			reply = append([]byte{0xff, 0x19, 0x04, '#'}, "42000Unknown database (fake backend)"...)
		}
		if writeMyPacket(conn, 1, reply) != nil {
			return
		}
	}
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
