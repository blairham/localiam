// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"
)

// MySQL capability flags, as the protocol numbers them.
const (
	myClientLongPassword     uint32 = 1 << 0
	myClientFoundRows        uint32 = 1 << 1
	myClientLongFlag         uint32 = 1 << 2
	myClientConnectWithDB    uint32 = 1 << 3
	myClientODBC             uint32 = 1 << 6
	myClientLocalFiles       uint32 = 1 << 7
	myClientIgnoreSpace      uint32 = 1 << 8
	myClientProtocol41       uint32 = 1 << 9
	myClientInteractive      uint32 = 1 << 10
	myClientSSL              uint32 = 1 << 11
	myClientTransactions     uint32 = 1 << 13
	myClientSecureConnection uint32 = 1 << 15
	myClientMultiStatements  uint32 = 1 << 16
	myClientMultiResults     uint32 = 1 << 17
	myClientPSMultiResults   uint32 = 1 << 18
	myClientPluginAuth       uint32 = 1 << 19
	myClientConnectAttrs     uint32 = 1 << 20
	myClientPluginAuthLenenc uint32 = 1 << 21
	myClientSessionTrack     uint32 = 1 << 23
	myClientDeprecateEOF     uint32 = 1 << 24
)

// myProxyCaps is what the proxy offers a client.
//
// The proxy speaks to the client and to the backend over two separately
// negotiated sessions and then splices them, so every flag that changes the
// shape of a packet after login must mean the same thing on both. That is why
// compression is absent (the proxy would have to compress one side), and why
// query attributes and optional result-set metadata are absent: they are
// recent enough that an older backend would refuse them after the client had
// already been promised them.
const myProxyCaps = myClientLongPassword | myClientFoundRows | myClientLongFlag | myClientConnectWithDB |
	myClientODBC | myClientLocalFiles | myClientIgnoreSpace | myClientProtocol41 | myClientInteractive |
	myClientSSL | myClientTransactions | myClientSecureConnection | myClientMultiStatements |
	myClientMultiResults | myClientPSMultiResults | myClientPluginAuth | myClientConnectAttrs |
	myClientPluginAuthLenenc | myClientSessionTrack | myClientDeprecateEOF

// myHandshakeOnlyCaps only shape the login exchange, so they may differ
// between the two legs without the splice noticing.
const myHandshakeOnlyCaps = myClientSSL | myClientConnectAttrs | myClientConnectWithDB |
	myClientPluginAuthLenenc | myClientLongPassword

const (
	myPluginClear  = "mysql_clear_password"
	myPluginNative = "mysql_native_password"
	myPluginSHA2   = "caching_sha2_password"

	myErrAccessDenied = 1045
	myStateAccess     = "28000"

	// myCharsetUTF8MB4 is utf8mb4_0900_ai_ci, MySQL 8's default collation.
	myCharsetUTF8MB4   = 255
	myStatusAutocommit = 0x0002

	// myMaxAuthPacket bounds every packet read before the splice. An IAM token
	// is around 1.5 KiB; a 16 MiB login packet is an attack, not a client.
	myMaxAuthPacket = 64 << 10

	myHeaderOK     = 0x00
	myHeaderMore   = 0x01
	myHeaderSwitch = 0xfe
	myHeaderErr    = 0xff
)

// MySQLOptions configures the MySQL auth-terminating proxy.
type MySQLOptions struct {
	Verify RDSVerifier
	Logger *slog.Logger
	// TLS is the certificate presented to clients. Nil generates a self-signed
	// one, for the same reason as the Postgres proxy: IAM clients run with
	// tls=skip-verify or ssl-mode=REQUIRED, which encrypt without verifying. A
	// client that verifies the RDS CA needs one from a CA it trusts
	// (TLSFromFiles).
	TLS *tls.Config
	// Listen is the address clients connect to, e.g. ":3306".
	Listen string
	// Backend is the real MySQL.
	Backend string
	// BackendUser is who the proxy logs in to the backend as. Empty means the
	// user the client named, which keeps per-user grants meaningful.
	BackendUser string
	// BackendPassword is the backend's own password for BackendUser — the
	// store's credential, never the client's token. Empty logs in without one.
	BackendPassword string
	// PasswordLogin lets a client that names BackendUser log in with
	// BackendPassword, as an RDS master user keeps doing beside the IAM users
	// once IAM database authentication is on. The proxy checks the scramble
	// itself, so no token and no cleartext plugin are involved. Every other
	// user still needs a token.
	PasswordLogin bool
	// Host and Port are what the token must have been signed against — the
	// values the workload was configured with, not the backend's real address.
	Host string
	// ServerVersion is announced in the greeting. Clients read it before the
	// backend is dialed, so it cannot be the backend's own.
	ServerVersion string
	Port          int
	DialTimeout   time.Duration
	// HandshakeTimeout bounds the whole login, so a client that connects and
	// says nothing cannot hold a goroutine forever.
	HandshakeTimeout time.Duration
}

// MySQL is the RDS-IAM-terminating proxy for MySQL.
//
// RDS MySQL authenticates an IAM user through the mysql_clear_password plugin:
// the "password" is the presigned connect token, which is why RDS refuses it
// without TLS. This proxy does the same, verifies the token, then logs in to
// the backend with the store's own credentials and splices the two sessions.
type MySQL struct {
	log  *slog.Logger
	opts MySQLOptions
}

// NewMySQL builds the proxy, generating a self-signed certificate when none is
// supplied.
func NewMySQL(opts MySQLOptions) (*MySQL, error) {
	switch {
	case opts.Verify == nil:
		return nil, errors.New("proxy: an RDSVerifier is required")
	case opts.Backend == "":
		return nil, errors.New("proxy: a Backend is required")
	case opts.Host == "":
		return nil, errors.New("proxy: a Host is required — the token is signed against it")
	case opts.PasswordLogin && opts.BackendUser == "":
		return nil, errors.New("proxy: PasswordLogin needs a BackendUser, the one user it lets in by password")
	}
	if opts.Port == 0 {
		opts.Port = 3306
	}
	if opts.ServerVersion == "" {
		opts.ServerVersion = "8.4.0-localiam"
	}
	if opts.DialTimeout == 0 {
		opts.DialTimeout = 5 * time.Second
	}
	if opts.HandshakeTimeout == 0 {
		opts.HandshakeTimeout = 30 * time.Second
	}
	if opts.TLS == nil {
		cfg, err := selfSignedTLS(opts.Host)
		if err != nil {
			return nil, err
		}
		opts.TLS = cfg
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	return &MySQL{opts: opts, log: log}, nil
}

// ListenAndServe binds Listen and serves until ctx is canceled.
func (m *MySQL) ListenAndServe(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", m.opts.Listen)
	if err != nil {
		return fmt.Errorf("proxy: listen %s: %w", m.opts.Listen, err)
	}
	m.log.Info("localiam mysql proxy listening",
		"addr", m.opts.Listen, "backend", m.opts.Backend,
		"signedHost", fmt.Sprintf("%s:%d", m.opts.Host, m.opts.Port))
	return m.Serve(ctx, ln)
}

// Serve accepts connections until ctx is canceled.
func (m *MySQL) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		if err := ln.Close(); err != nil {
			m.log.Debug("localiam: closing listener", "error", err)
		}
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil //nolint:nilerr // a canceled context is a clean shutdown
			}
			return fmt.Errorf("proxy: accept: %w", err)
		}
		go m.handle(ctx, conn)
	}
}

// myHandshake is a parsed HandshakeResponse41.
type myHandshake struct {
	user     string
	database string
	plugin   string
	authData []byte
	flags    uint32
	maxPkt   uint32
	charset  byte
}

func (m *MySQL) handle(ctx context.Context, raw net.Conn) {
	defer func() {
		if err := raw.Close(); err != nil {
			m.log.Debug("localiam: closing client", "error", err)
		}
	}()
	if err := raw.SetDeadline(time.Now().Add(m.opts.HandshakeTimeout)); err != nil {
		return
	}

	client := &myConn{Conn: raw}
	login, ok := m.authenticateClient(ctx, client)
	if !ok {
		return
	}
	hs := login.hs

	var id Identity
	if !login.byPassword {
		var err error
		id, err = m.opts.Verify.VerifyRDS(ctx, login.token, m.opts.Host, m.opts.Port, hs.user)
		if err != nil {
			// The client only learns "access denied", which is all RDS tells it, so
			// this log line is the only place the REASON exists.
			m.log.Info("localiam: mysql auth rejected",
				"dbUser", hs.user, "remote", raw.RemoteAddr().String(), "reason", err.Error())
			m.deny(client, hs.user)
			return
		}
	}

	backend, okPayload, err := m.loginBackend(ctx, hs)
	if err != nil {
		m.log.Error("localiam: mysql backend login", "backend", m.opts.Backend, "error", err)
		m.deny(client, hs.user)
		return
	}
	defer func() {
		if err := backend.Close(); err != nil {
			m.log.Debug("localiam: closing backend", "error", err)
		}
	}()

	if login.byPassword {
		m.log.Info("localiam: mysql password login accepted",
			"dbUser", hs.user, "remote", raw.RemoteAddr().String())
	} else {
		m.log.Info("localiam: mysql auth accepted",
			"service", id.Service, "dbUser", hs.user, "principal", id.Principal,
			"tokenTTLRemaining", time.Until(id.ExpiresAt).Truncate(time.Second).String())
	}

	// caching_sha2_password's client waits for the server to say the
	// scramble matched before it reads the result.
	if login.fastAuthOK {
		if err := client.writePacket([]byte{myHeaderMore, mySHA2FastAuthOK}); err != nil {
			m.log.Debug("localiam: writing fast auth", "error", err)
			return
		}
	}
	// The backend's own OK goes to the client, so the server status and any
	// session-state tracking it carries describe the session the client really
	// has.
	if err := client.writePacket(okPayload); err != nil {
		m.log.Debug("localiam: writing OK", "error", err)
		return
	}
	// The login deadline must not outlive the login: a session idle longer
	// than it is not a slow handshake.
	if err := client.SetDeadline(time.Time{}); err != nil {
		return
	}
	m.splice(client.Conn, backend)
}

// myLogin is the outcome of the client half of a login.
type myLogin struct {
	// token is the RDS IAM token the client presented; empty for a password
	// login.
	token string
	hs    myHandshake
	// byPassword is a password login by the backend user (PasswordLogin),
	// already checked.
	byPassword bool
	// fastAuthOK says the client used caching_sha2_password and must be told
	// its scramble matched before the OK.
	fastAuthOK bool
}

// authenticateClient runs the client half of the login: greeting, TLS, the
// handshake response and, when the client did not already send one, an auth
// switch to mysql_clear_password. It returns the token the client presented,
// or a checked password login by the backend user.
func (m *MySQL) authenticateClient(ctx context.Context, client *myConn) (myLogin, bool) {
	scramble, err := myScramble()
	if err != nil {
		m.log.Error("localiam: generating scramble", "error", err)
		return myLogin{}, false
	}
	// The greeting names mysql_native_password, as RDS's does, so the switch
	// below is the path every client takes unless it already asked for the
	// cleartext plugin up front.
	if err = client.writePacket(myGreeting(m.opts.ServerVersion, scramble)); err != nil {
		m.log.Debug("localiam: writing greeting", "error", err)
		return myLogin{}, false
	}

	pkt, err := client.readPacket()
	if err != nil {
		m.log.Debug("localiam: reading handshake response", "error", err)
		return myLogin{}, false
	}
	if len(pkt) < 4 {
		m.log.Debug("localiam: short handshake response")
		return myLogin{}, false
	}
	if binary.LittleEndian.Uint32(pkt)&myClientSSL == 0 {
		return m.plaintextLogin(client, pkt, scramble)
	}

	tlsConn := tls.Server(client.Conn, m.opts.TLS)
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		m.log.Debug("localiam: mysql tls handshake", "error", err)
		return myLogin{}, false
	}
	client.Conn = tlsConn

	if pkt, err = client.readPacket(); err != nil {
		m.log.Debug("localiam: reading handshake response", "error", err)
		return myLogin{}, false
	}
	hs, err := parseHandshakeResponse(pkt)
	if err != nil || hs.user == "" {
		m.log.Debug("localiam: parsing handshake response", "error", err)
		m.deny(client, hs.user)
		return myLogin{}, false
	}
	if m.passwordUser(hs.user) {
		return m.passwordLogin(client, hs, scramble, true)
	}
	hs.flags &= myProxyCaps

	if hs.plugin == myPluginClear {
		return myLogin{hs: hs, token: string(bytes.TrimRight(hs.authData, "\x00"))}, true
	}
	if hs.flags&myClientPluginAuth == 0 {
		// Without plugin auth there is no way to ask for the cleartext token.
		m.log.Info("localiam: mysql auth rejected", "dbUser", hs.user,
			"remote", client.RemoteAddr().String(), "reason", "client does not support plugin auth")
		m.deny(client, hs.user)
		return myLogin{}, false
	}

	// AuthSwitchRequest: 0xFE, plugin name, plugin data. mysql_clear_password
	// takes no data, but clients expect the NUL that ends it.
	sw := append([]byte{myHeaderSwitch}, myPluginClear...)
	sw = append(sw, 0)
	if err = client.writePacket(sw); err != nil {
		m.log.Debug("localiam: writing auth switch", "error", err)
		return myLogin{}, false
	}
	resp, err := client.readPacket()
	if err != nil {
		m.log.Debug("localiam: reading auth switch response", "error", err)
		return myLogin{}, false
	}
	return myLogin{hs: hs, token: string(bytes.TrimRight(resp, "\x00"))}, true
}

// plaintextLogin answers a client that did not ask for TLS: only the
// password user may log in that way, as RDS's master user may.
func (m *MySQL) plaintextLogin(client *myConn, pkt, scramble []byte) (myLogin, bool) {
	// Parsed to name the user in the error too; a malformed one still gets
	// the refusal.
	hs, err := parseHandshakeResponse(pkt)
	if err == nil && m.passwordUser(hs.user) {
		return m.passwordLogin(client, hs, scramble, false)
	}
	if err != nil {
		m.log.Debug("localiam: parsing plaintext handshake response", "error", err)
	}
	// 🚨 Never send the switch to mysql_clear_password on a plaintext
	// connection: that is asking the client to put its token on the wire in
	// the clear. RDS refuses IAM auth without TLS for the same reason.
	m.log.Info("localiam: mysql auth rejected",
		"dbUser", hs.user, "remote", client.RemoteAddr().String(), "reason", "client did not request TLS")
	m.deny(client, hs.user)
	return myLogin{}, false
}

// passwordUser reports whether user logs in by password rather than token.
func (m *MySQL) passwordUser(user string) bool {
	return m.opts.PasswordLogin && user != "" && user == m.opts.BackendUser
}

// passwordLogin checks the backend user's password the way mysqld would:
// against the scramble in the greeting, for mysql_native_password or
// caching_sha2_password, switching any other plugin to caching_sha2_password
// (the default of current clients, which have dropped the native one). The
// cleartext plugin is taken only over TLS.
func (m *MySQL) passwordLogin(client *myConn, hs myHandshake, scramble []byte, overTLS bool) (myLogin, bool) {
	hs.flags &= myProxyCaps
	plugin, data := hs.plugin, hs.authData
	if plugin == "" && hs.flags&myClientPluginAuth == 0 {
		plugin = myPluginNative // a client without plugin auth answers the greeting's plugin
	}
	switch {
	case plugin == myPluginNative, plugin == myPluginSHA2, plugin == myPluginClear && overTLS:
	case hs.flags&myClientPluginAuth == 0:
		m.log.Info("localiam: mysql auth rejected", "dbUser", hs.user,
			"remote", client.RemoteAddr().String(), "reason", "client does not support plugin auth")
		m.deny(client, hs.user)
		return myLogin{}, false
	default:
		sw := append([]byte{myHeaderSwitch}, myPluginSHA2...)
		sw = append(sw, 0)
		sw = append(sw, scramble...)
		sw = append(sw, 0)
		if err := client.writePacket(sw); err != nil {
			m.log.Debug("localiam: writing auth switch", "error", err)
			return myLogin{}, false
		}
		resp, err := client.readPacket()
		if err != nil {
			m.log.Debug("localiam: reading auth switch response", "error", err)
			return myLogin{}, false
		}
		plugin, data = myPluginSHA2, resp
	}

	var want []byte
	if plugin == myPluginClear {
		data, want = bytes.TrimRight(data, "\x00"), []byte(m.opts.BackendPassword)
	} else {
		var err error
		if want, err = m.scrambleFor(plugin, scramble); err != nil {
			m.log.Debug("localiam: password scramble", "error", err)
			return myLogin{}, false
		}
	}
	if subtle.ConstantTimeCompare(data, want) != 1 {
		m.log.Info("localiam: mysql auth rejected", "dbUser", hs.user,
			"remote", client.RemoteAddr().String(), "reason", "wrong password")
		m.deny(client, hs.user)
		return myLogin{}, false
	}
	return myLogin{hs: hs, byPassword: true, fastAuthOK: plugin == myPluginSHA2}, true
}

// deny sends MySQL's access-denied error, the one RDS sends for a bad IAM
// token. A client library classifies 1045 as bad credentials rather than a
// transient network problem, which is what makes a stale token visible.
func (m *MySQL) deny(c *myConn, user string) {
	host := "unknown"
	if h, _, err := net.SplitHostPort(c.RemoteAddr().String()); err == nil {
		host = h
	}
	msg := fmt.Sprintf("Access denied for user '%s'@'%s' (using password: YES)", user, host)
	if err := c.writePacket(myErrPacket(myErrAccessDenied, myStateAccess, msg)); err != nil {
		m.log.Debug("localiam: writing error packet", "error", err)
	}
}

func (m *MySQL) splice(client, backend net.Conn) {
	done := make(chan struct{}, 2)
	pipe := func(dst io.Writer, src io.Reader, direction string) {
		if _, err := io.Copy(dst, src); err != nil {
			m.log.Debug("localiam: splice ended", "direction", direction, "error", err)
		}
		done <- struct{}{}
	}
	go pipe(backend, client, "client->backend")
	go pipe(client, backend, "backend->client")
	<-done
}

// myConn frames MySQL packets: a 3-byte little-endian length, a sequence
// number, then the payload. The sequence number runs across the whole login,
// TLS upgrade included, and the client checks it.
type myConn struct {
	net.Conn
	seq byte
}

func (c *myConn) readPacket() ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(c.Conn, head[:]); err != nil {
		return nil, err
	}
	n := int(head[0]) | int(head[1])<<8 | int(head[2])<<16
	if n > myMaxAuthPacket {
		return nil, fmt.Errorf("proxy: mysql packet of %d bytes during login", n)
	}
	c.seq = head[3] + 1
	body := make([]byte, n)
	if _, err := io.ReadFull(c.Conn, body); err != nil {
		return nil, err
	}
	return body, nil
}

func (c *myConn) writePacket(payload []byte) error {
	buf := make([]byte, 4+len(payload))
	buf[0], buf[1], buf[2] = byte(len(payload)), byte(len(payload)>>8), byte(len(payload)>>16)
	buf[3] = c.seq
	copy(buf[4:], payload)
	c.seq++
	_, err := c.Write(buf)
	return err
}

// myScramble is the 20-byte nonce a greeting carries. The second half travels
// NUL-terminated, so it must contain no zero byte.
func myScramble() ([]byte, error) {
	s := make([]byte, 20)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	for i := range s {
		s[i] = s[i]&0x7f | 0x01
	}
	return s, nil
}

// myGreeting builds a protocol-10 initial handshake.
func myGreeting(version string, scramble []byte) []byte {
	b := []byte{10}
	b = append(b, version...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint32(b, 1) // connection id
	b = append(b, scramble[:8]...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint16(b, uint16(myProxyCaps&0xffff))
	b = append(b, myCharsetUTF8MB4)
	b = binary.LittleEndian.AppendUint16(b, myStatusAutocommit)
	b = binary.LittleEndian.AppendUint16(b, uint16(myProxyCaps>>16))
	b = append(b, byte(len(scramble)+1))
	b = append(b, make([]byte, 10)...)
	b = append(b, scramble[8:]...)
	b = append(b, 0)
	b = append(b, myPluginNative...)
	return append(b, 0)
}

// myErrPacket builds an ERR packet with a SQLSTATE.
func myErrPacket(code uint16, state, msg string) []byte {
	b := []byte{myHeaderErr}
	b = binary.LittleEndian.AppendUint16(b, code)
	b = append(b, '#')
	b = append(b, state...)
	return append(b, msg...)
}

var errMyShort = errors.New("proxy: truncated mysql handshake response")

// parseHandshakeResponse reads a HandshakeResponse41. Fields the proxy does
// not need (connection attributes) are skipped rather than parsed.
func parseHandshakeResponse(p []byte) (myHandshake, error) {
	var hs myHandshake
	if len(p) < 32 {
		return hs, errMyShort
	}
	hs.flags = binary.LittleEndian.Uint32(p)
	hs.maxPkt = binary.LittleEndian.Uint32(p[4:])
	hs.charset = p[8]
	if hs.flags&myClientProtocol41 == 0 {
		return hs, errors.New("proxy: pre-4.1 mysql clients are not supported")
	}
	rest := p[32:]

	user, rest, ok := cutNUL(rest)
	if !ok {
		return hs, errMyShort
	}
	hs.user = user

	switch {
	case hs.flags&myClientPluginAuthLenenc != 0:
		n, used, valid := readLenenc(rest)
		if !valid || uint64(len(rest)-used) < n {
			return hs, errMyShort
		}
		hs.authData = rest[used : used+int(n)]
		rest = rest[used+int(n):]
	case hs.flags&myClientSecureConnection != 0:
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return hs, errMyShort
		}
		hs.authData = rest[1 : 1+int(rest[0])]
		rest = rest[1+int(rest[0]):]
	default:
		var s string
		s, rest, ok = cutNUL(rest)
		if !ok {
			return hs, errMyShort
		}
		hs.authData = []byte(s)
	}

	if hs.flags&myClientConnectWithDB != 0 && len(rest) > 0 {
		hs.database, rest, _ = cutNUL(rest)
	}
	if hs.flags&myClientPluginAuth != 0 && len(rest) > 0 {
		hs.plugin, _, _ = cutNUL(rest)
	}
	return hs, nil
}

func cutNUL(b []byte) (string, []byte, bool) {
	before, after, ok := bytes.Cut(b, []byte{0})
	if !ok {
		return string(b), nil, false
	}
	return string(before), after, true
}

// readLenenc decodes a length-encoded integer.
func readLenenc(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch b[0] {
	case 0xfc:
		if len(b) < 3 {
			return 0, 0, false
		}
		return uint64(binary.LittleEndian.Uint16(b[1:])), 3, true
	case 0xfd:
		if len(b) < 4 {
			return 0, 0, false
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4, true
	case 0xfe:
		if len(b) < 9 {
			return 0, 0, false
		}
		return binary.LittleEndian.Uint64(b[1:]), 9, true
	case 0xfb, 0xff:
		return 0, 0, false
	default:
		return uint64(b[0]), 1, true
	}
}

func appendLenenc(b []byte, n uint64) []byte {
	switch {
	case n < 0xfb:
		return append(b, byte(n))
	case n <= 0xffff:
		return binary.LittleEndian.AppendUint16(append(b, 0xfc), uint16(n))
	case n <= 0xffffff:
		return append(b, 0xfd, byte(n), byte(n>>8), byte(n>>16))
	default:
		return binary.LittleEndian.AppendUint64(append(b, 0xfe), n)
	}
}
