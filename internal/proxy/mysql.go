// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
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
// shape of a packet after login must mean the same thing on both: the greeting
// offers these flags only as far as the backend has them. Compression is
// absent because the proxy reads the client's commands (see
// forwardCommands), and query attributes because they would come before the
// statement in the packet it reads.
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

	// myPluginProbe is the plugin the backend login claims to use. No account
	// uses it, so the backend answers with what the account does use: a switch
	// to its password plugin, or, for an auth_socket account, which asks the
	// client for nothing, an OK.
	myPluginProbe = "localiam_probe"

	myErrAccessDenied = 1045
	// myErrAccessDeniedNoPassword is 1045 from a plugin that takes no
	// password, as auth_socket's refusals are.
	myErrAccessDeniedNoPassword = 1698
	myErrNotSupported           = 1235
	myStateAccess               = "28000"
	myStateSyntax               = "42000"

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
	// Backend is the real MySQL's TCP address, which a client that did not ask
	// for TLS is logged in through. MySQL never lets an auth_socket account in
	// over it.
	Backend string
	// BackendSocket is the real MySQL's Unix socket, which every other client
	// is logged in through. The proxy must run as the OS user BackendOSUser.
	BackendSocket string
	// BackendOSUser is the OS user the proxy runs as, by the name mysqld's
	// password file gives its uid. auth_socket admits that user as any account
	// created AS its name, so it is the proxy's whole credential. Empty means
	// "mysql", the user the official images run mysqld as.
	BackendOSUser string
	// BackendTLS, when set, is used over the socket, so that accounts with
	// REQUIRE SSL can log in and a session says truthfully that it is
	// encrypted. Its ServerName must be one of mysqld's certificate's names.
	BackendTLS *tls.Config
	// Host and Port are what the token must have been signed against — the
	// values the workload was configured with, not the backend's real address.
	Host        string
	Port        int
	DialTimeout time.Duration
	// HandshakeTimeout bounds the whole login, so a client that connects and
	// says nothing cannot hold a goroutine forever.
	HandshakeTimeout time.Duration
}

// MySQL is the RDS-IAM-terminating proxy for MySQL.
//
// RDS MySQL authenticates an IAM user through the mysql_clear_password plugin:
// the "password" is the presigned connect token, which is why RDS refuses it
// without TLS. This proxy does the same and splices the client to a session
// of the user the token names, which the backend's auth_socket plugin opens for
// the proxy's OS user. An account with a password logs in with it beside them,
// as on RDS: the proxy relays the backend's own exchange.
type MySQL struct {
	log  *slog.Logger
	opts MySQLOptions
}

var osUserPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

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
	case opts.BackendSocket == "":
		return nil, errors.New("proxy: a BackendSocket is required: IAM accounts log in only over it")
	}
	if opts.Port == 0 {
		opts.Port = 3306
	}
	if opts.BackendOSUser == "" {
		opts.BackendOSUser = "mysql"
	}
	if !osUserPattern.MatchString(opts.BackendOSUser) {
		// It is written into a SQL string.
		return nil, fmt.Errorf("proxy: BackendOSUser %q is not an OS user name", opts.BackendOSUser)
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
		"addr", m.opts.Listen, "backend", m.opts.Backend, "socket", m.opts.BackendSocket,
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

	// The backend is dialed first, so the greeting can say what it is: its
	// version, and the connection id that a client's KILL QUERY names.
	be, err := m.dialBackend(ctx, "unix", m.opts.BackendSocket)
	if err != nil {
		m.log.Error("localiam: mysql backend", "socket", m.opts.BackendSocket, "error", err)
		return
	}
	defer func() { be.close(m.log) }()

	client := &myConn{Conn: raw}
	hs, overTLS, ok := m.greetClient(ctx, client, be.greeting)
	if !ok {
		return
	}
	if !overTLS {
		// A client without TLS gets a backend connection without it too: what
		// MySQL asks of a password login depends on it, and an account with
		// REQUIRE SSL must be refused. It is also never a token login: over TCP
		// the backend refuses an IAM account before the client is asked for
		// anything.
		be.close(m.log)
		if be, err = m.dialBackend(ctx, "tcp", m.opts.Backend); err != nil {
			m.log.Error("localiam: mysql backend", "backend", m.opts.Backend, "error", err)
			m.deny(client, hs.user)
			return
		}
	} else if err = be.startTLS(ctx, m.opts.BackendTLS, hs); err != nil {
		m.log.Error("localiam: mysql backend tls", "socket", m.opts.BackendSocket, "error", err)
		m.deny(client, hs.user)
		return
	}

	okPayload, ok := m.login(ctx, client, be, hs, overTLS)
	if !ok {
		return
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
	if err := be.conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	m.splice(client.Conn, be.conn.Conn, overTLS)
}

// greetClient sends the greeting and reads the client's handshake response,
// over TLS if the client asks for it.
func (m *MySQL) greetClient(ctx context.Context, client *myConn, g myServerGreeting) (myHandshake, bool, bool) {
	scramble, err := myScramble()
	if err != nil {
		m.log.Error("localiam: generating scramble", "error", err)
		return myHandshake{}, false, false
	}
	// Nothing answers this scramble: every client is switched to its account's
	// plugin, which sends its own.
	if err = client.writePacket(myGreeting(g, scramble)); err != nil {
		m.log.Debug("localiam: writing greeting", "error", err)
		return myHandshake{}, false, false
	}
	pkt, err := client.readPacket()
	if err != nil {
		m.log.Debug("localiam: reading handshake response", "error", err)
		return myHandshake{}, false, false
	}
	if len(pkt) < 4 {
		m.log.Debug("localiam: short handshake response")
		return myHandshake{}, false, false
	}
	overTLS := binary.LittleEndian.Uint32(pkt)&myClientSSL != 0
	if overTLS {
		tlsConn := tls.Server(client.Conn, m.opts.TLS)
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			m.log.Debug("localiam: mysql tls handshake", "error", err)
			return myHandshake{}, false, false
		}
		client.Conn = tlsConn
		if pkt, err = client.readPacket(); err != nil {
			m.log.Debug("localiam: reading handshake response", "error", err)
			return myHandshake{}, false, false
		}
	}
	hs, err := parseHandshakeResponse(pkt)
	switch {
	case err != nil || hs.user == "":
		m.log.Debug("localiam: parsing handshake response", "error", err)
	case hs.flags&myClientPluginAuth == 0:
		// Without plugin auth there is no way to switch it to its account's
		// plugin, or to ask for a token.
		m.log.Info("localiam: mysql auth rejected", "dbUser", hs.user,
			"remote", client.RemoteAddr().String(), "reason", "client does not support plugin auth")
	default:
		hs.flags &= myProxyCaps & (g.caps | myClientSSL)
		return hs, overTLS, true
	}
	m.deny(client, hs.user)
	return myHandshake{}, false, false
}

// login logs the client's user in to the backend and reports the OK payload
// the client is to get. It answers the client itself when it fails.
func (m *MySQL) login(
	ctx context.Context, client *myConn, be *myBackend, hs myHandshake, overTLS bool,
) ([]byte, bool) {
	reply, err := be.begin(hs)
	if err != nil {
		m.log.Error("localiam: mysql backend login", "error", err)
		m.deny(client, hs.user)
		return nil, false
	}
	switch reply[0] {
	case myHeaderOK:
		// 🚨 The backend has let the PROXY in as this user. Nothing has been
		// asked of the client yet, and none of its bytes may reach the session
		// until its token is verified.
		if !overTLS || !m.verifyToken(ctx, client, hs) {
			if !overTLS {
				m.log.Error("localiam: the backend let an account in over TCP without a password", "dbUser", hs.user)
				m.deny(client, hs.user)
			}
			return nil, false
		}
	case myHeaderSwitch:
		if reply, err = relayLogin(client, be.conn, reply); err != nil {
			if errors.Is(err, errTokenAsPassword) {
				// RDS refuses a token for a user that is not an IAM user at the
				// IAM layer; mysqld must never see it as a password.
				m.log.Info("localiam: mysql auth rejected", "dbUser", hs.user, "remote", client.RemoteAddr().String(),
					"reason", "a token for a user that is not an IAM user, or does not exist")
				m.deny(client, hs.user)
				return nil, false
			}
			m.log.Debug("localiam: relaying a password login", "error", err)
			return nil, false
		}
		if reply[0] == myHeaderErr {
			m.refused(client, hs.user, reply)
			return nil, false
		}
		m.log.Info("localiam: mysql password login accepted",
			"dbUser", hs.user, "remote", client.RemoteAddr().String())
	default:
		m.refused(client, hs.user, reply)
		return nil, false
	}
	if hs.database == "" {
		return reply, true
	}
	// Only now, because the backend's answer says whether the database exists:
	// MySQL checks it after the login too.
	if reply, err = be.initDB(hs.database); err != nil {
		m.log.Error("localiam: mysql backend", "error", err)
		return nil, false
	}
	if reply[0] != myHeaderOK {
		m.refused(client, hs.user, reply)
		return nil, false
	}
	return reply, true
}

// verifyToken takes the client's token, switching it to mysql_clear_password
// unless it sent one already, and verifies it for the user the client names.
// The connection is TLS: RDS takes no token in the clear.
func (m *MySQL) verifyToken(ctx context.Context, client *myConn, hs myHandshake) bool {
	resp := hs.authData
	if hs.plugin != myPluginClear {
		// AuthSwitchRequest: 0xFE, plugin name, plugin data. mysql_clear_password
		// takes no data, but clients expect the NUL that ends it.
		sw := append([]byte{myHeaderSwitch}, myPluginClear...)
		if err := client.writePacket(append(sw, 0)); err != nil {
			m.log.Debug("localiam: writing auth switch", "error", err)
			return false
		}
		var err error
		if resp, err = client.readPacket(); err != nil {
			m.log.Debug("localiam: reading auth switch response", "error", err)
			return false
		}
	}
	token := string(bytes.TrimRight(resp, "\x00"))
	id, err := m.opts.Verify.VerifyRDS(ctx, token, m.opts.Host, m.opts.Port, hs.user)
	if err != nil {
		// The client only learns "access denied", which is all RDS tells it, so
		// this log line is the only place the REASON exists.
		m.log.Info("localiam: mysql auth rejected",
			"dbUser", hs.user, "remote", client.RemoteAddr().String(), "reason", err.Error())
		m.deny(client, hs.user)
		return false
	}
	m.log.Info("localiam: mysql auth accepted",
		"service", id.Service, "dbUser", hs.user, "principal", id.Principal,
		"tokenTTLRemaining", time.Until(id.ExpiresAt).Truncate(time.Second).String())
	return true
}

// refused passes the backend's refusal on to the client.
func (m *MySQL) refused(client *myConn, user string, reply []byte) {
	m.log.Info("localiam: mysql login refused by the backend",
		"dbUser", user, "remote", client.RemoteAddr().String(), "reason", myErrText(reply))
	if reply[0] != myHeaderErr || myErrCode(reply) == myErrAccessDeniedNoPassword {
		m.deny(client, user)
		return
	}
	if err := client.writePacket(reply); err != nil {
		m.log.Debug("localiam: writing error packet", "error", err)
	}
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

// splice joins the two sessions until either ends. overSocket says the
// backend's is the Unix socket.
func (m *MySQL) splice(client, backend net.Conn, overSocket bool) {
	done := make(chan struct{}, 2)
	go func() {
		cmds := &myCommands{client: client, backend: backend, osUser: m.opts.BackendOSUser, overSocket: overSocket}
		if err := cmds.forward(); err != nil {
			m.log.Debug("localiam: splice ended", "direction", "client->backend", "error", err)
		}
		done <- struct{}{}
	}()
	go func() {
		if _, err := io.Copy(client, backend); err != nil {
			m.log.Debug("localiam: splice ended", "direction", "backend->client", "error", err)
		}
		done <- struct{}{}
	}()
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

// myGreeting builds a protocol-10 initial handshake that describes the
// backend, as g does, with the flags the proxy can carry through.
func myGreeting(g myServerGreeting, scramble []byte) []byte {
	caps := myProxyCaps & (g.caps | myClientSSL)
	b := []byte{10}
	b = append(b, g.version...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint32(b, g.connID)
	b = append(b, scramble[:8]...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint16(b, uint16(caps&0xffff))
	b = append(b, myCharsetUTF8MB4)
	b = binary.LittleEndian.AppendUint16(b, myStatusAutocommit)
	b = binary.LittleEndian.AppendUint16(b, uint16(caps>>16))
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
