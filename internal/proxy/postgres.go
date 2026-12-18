// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"
)

// Postgres protocol v3 constants.
const (
	pgProtocolV3    = 196608   // 3.0
	pgCancelRequest = 80877102 // the magic version of a CancelRequest
	pgSSLRequest    = 80877103 // the magic "may I start TLS" version
	pgGSSENCRequest = 80877104

	pgMsgPassword       = 'p'
	pgMsgAuthentication = 'R'
	pgMsgError          = 'E'
	pgMsgNotice         = 'N'

	pgAuthOK                = 0
	pgAuthCleartextPassword = 3
	pgAuthMD5Password       = 5 // relayed for a client without TLS, never answered
	pgAuthSASL              = 10
	pgAuthSASLContinue      = 11
	pgAuthSASLFinal         = 12

	// pgMaxStartupLen bounds the startup packet. Postgres itself caps it at
	// 10000 bytes; anything larger is a client bug or an attack.
	pgMaxStartupLen = 10000
	// pgMaxAuthMessage bounds every message read before the splice. An IAM
	// token is around 1.5 KiB.
	pgMaxAuthMessage = 64 << 10
	// pgMaxAuthRounds bounds a relayed exchange: SCRAM is four messages.
	pgMaxAuthRounds = 8

	// SQLSTATEs. RDS refuses an IAM login with PAM's failure, which Postgres
	// reports as invalid_authorization_specification; a password failure is
	// invalid_password.
	pgStateInvalidAuthorization = "28000"
)

// PostgresOptions configures the Postgres auth-terminating proxy.
type PostgresOptions struct {
	Verify RDSVerifier
	Logger *slog.Logger
	// TLS is the certificate presented to clients. Nil generates a self-signed
	// one, which a client with sslmode=require accepts: it encrypts without
	// verifying. A client with sslmode=verify-full needs one from a CA it
	// trusts (TLSFromFiles).
	TLS *tls.Config
	// Listen is the address clients connect to, e.g. ":5432".
	Listen string
	// BackendSocket is the real Postgres's Unix socket (the file, e.g.
	// /var/run/postgresql/.s.PGSQL.5432). Set, it is the only backend: IAM
	// users are roles in rds_iam, which pg_hba.conf lets in over the socket
	// without a password, by peer for the proxy's OS user only; every other
	// role logs in with its password.
	BackendSocket string
	// Backend is the real Postgres's TCP address, used when BackendSocket is
	// empty. A backend that trusts every login there (POSTGRES_HOST_AUTH_METHOD
	// =trust) makes every user an IAM user.
	Backend string
	// Host and Port are what the token must have been signed against — the
	// values the workload was configured with, not the backend's real address.
	Host string
	Port int
	// ForceSSL refuses a client that did not ask for TLS, as RDS's
	// rds.force_ssl does (on by default from Postgres 15).
	ForceSSL    bool
	DialTimeout time.Duration
	// HandshakeTimeout bounds the whole login, so a client that connects and
	// says nothing cannot hold a goroutine forever.
	HandshakeTimeout time.Duration
}

// RDSVerifier checks an RDS IAM token. Postgres and MySQL tokens are the same
// presigned connect request, so both proxies verify through it.
type RDSVerifier interface {
	VerifyRDS(ctx context.Context, token, host string, port int, dbUser string) (Identity, error)
}

// Postgres is the RDS-IAM-terminating proxy.
//
// RDS asks an IAM user (a member of rds_iam) for a cleartext password, which
// is the presigned token, and every other user for its password. This proxy
// asks every TLS client for cleartext, so that a token is recognized whoever
// it names and never reaches the backend: a verified token logs the proxy in
// as its user over the socket, which Postgres allows only for a member of
// rds_iam; anything else is a password, which the proxy uses to log in as the
// user, and which Postgres never accepts for a member.
type Postgres struct {
	log  *slog.Logger
	opts PostgresOptions
}

// NewPostgres builds the proxy, generating a self-signed certificate when none
// is supplied.
func NewPostgres(opts PostgresOptions) (*Postgres, error) {
	switch {
	case opts.Verify == nil:
		return nil, errors.New("proxy: an RDSVerifier is required")
	case opts.Backend == "" && opts.BackendSocket == "":
		return nil, errors.New("proxy: a Backend or BackendSocket is required")
	case opts.Host == "":
		return nil, errors.New("proxy: a Host is required — the token is signed against it")
	}
	if opts.Port == 0 {
		opts.Port = 5432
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
	return &Postgres{opts: opts, log: log}, nil
}

// ListenAndServe binds Listen and serves until ctx is canceled.
func (p *Postgres) ListenAndServe(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", p.opts.Listen)
	if err != nil {
		return fmt.Errorf("proxy: listen %s: %w", p.opts.Listen, err)
	}
	network, addr := p.backend()
	p.log.Info("localiam postgres proxy listening",
		"addr", p.opts.Listen, "backend", network+":"+addr, "forceSSL", p.opts.ForceSSL,
		"signedHost", fmt.Sprintf("%s:%d", p.opts.Host, p.opts.Port))
	return p.Serve(ctx, ln)
}

// Serve accepts connections until ctx is canceled.
func (p *Postgres) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		if err := ln.Close(); err != nil {
			p.log.Debug("localiam: closing listener", "error", err)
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
		go p.handle(ctx, conn)
	}
}

func (p *Postgres) backend() (network, addr string) {
	if p.opts.BackendSocket != "" {
		return "unix", p.opts.BackendSocket
	}
	return "tcp", p.opts.Backend
}

func (p *Postgres) handle(ctx context.Context, raw net.Conn) {
	defer func() {
		if err := raw.Close(); err != nil {
			p.log.Debug("localiam: closing client", "error", err)
		}
	}()
	if err := raw.SetDeadline(time.Now().Add(p.opts.HandshakeTimeout)); err != nil {
		return
	}

	client, startup, negErr := p.negotiate(ctx, raw)
	if negErr != nil {
		p.log.Debug("localiam: postgres handshake", "error", negErr)
		return
	}
	if startup.version == pgCancelRequest {
		p.cancel(ctx, startup.raw)
		return
	}
	_, overTLS := client.(*tls.Conn)

	login := &pgLogin{p: p, client: client, startup: startup, user: startup.params["user"]}
	if login.user == "" {
		p.fail(client, pgStateInvalidAuthorization, "no PostgreSQL user name specified in startup packet")
		return
	}
	if !overTLS && p.opts.ForceSSL {
		// rds.force_ssl is a pg_hba.conf rule on RDS, so the refusal is
		// pg_hba's, and nothing is asked of the client.
		p.log.Info("localiam: postgres login refused", "dbUser", login.user,
			"remote", raw.RemoteAddr().String(), "reason", "no TLS, and rds.force_ssl is on")
		p.fail(client, pgStateInvalidAuthorization, fmt.Sprintf(
			"no pg_hba.conf entry for host %q, user %q, database %q, no encryption",
			remoteHost(raw), login.user, login.database(),
		))
		return
	}

	var be net.Conn
	if overTLS {
		be = login.overTLS(ctx)
	} else {
		be = login.inTheClear(ctx)
	}
	if be == nil {
		return
	}
	defer func() {
		if err := be.Close(); err != nil {
			p.log.Debug("localiam: closing backend", "error", err)
		}
	}()
	// The login deadline must not outlive the login: a session idle longer
	// than it is not a slow handshake.
	if err := client.SetDeadline(time.Time{}); err != nil {
		return
	}
	if err := be.SetDeadline(time.Time{}); err != nil {
		return
	}
	// Everything the backend sends after AuthenticationOk (ParameterStatus,
	// its own BackendKeyData, ReadyForQuery) is still unread on its socket,
	// so from here the proxy is an opaque splice. Postgres has no
	// protocol-level change of user inside a session.
	p.splicePG(client, be)
}

// cancel forwards a CancelRequest. The client holds the backend's own
// BackendKeyData, which reached it unchanged, so the backend can match it;
// Postgres answers a cancel with nothing, and so does the proxy.
func (p *Postgres) cancel(ctx context.Context, raw []byte) {
	be, err := p.dialBackend(ctx)
	if err != nil {
		p.log.Error("localiam: dialing postgres backend for a cancel", "error", err)
		return
	}
	defer func() {
		if err := be.Close(); err != nil {
			p.log.Debug("localiam: closing backend", "error", err)
		}
	}()
	if _, err := be.Write(raw); err != nil {
		p.log.Debug("localiam: forwarding a cancel request", "error", err)
	}
}

func (p *Postgres) dialBackend(ctx context.Context) (net.Conn, error) {
	network, addr := p.backend()
	dialer := net.Dialer{Timeout: p.opts.DialTimeout}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(p.opts.HandshakeTimeout)); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}

// startupPacket is a parsed StartupMessage, or a CancelRequest.
type startupPacket struct {
	params  map[string]string
	raw     []byte
	version int32
}

// negotiate handles the optional GSSENCRequest and SSLRequest and reads the
// StartupMessage or CancelRequest that follows.
//
// libpq built with GSSAPI asks for GSS encryption first, then on 'N' for TLS,
// then starts up: three packets. Each request is answered once.
func (p *Postgres) negotiate(ctx context.Context, raw net.Conn) (net.Conn, startupPacket, error) {
	conn := raw
	var askedSSL, askedGSS bool
	for range 3 {
		pkt, err := readStartup(conn)
		if err != nil {
			return nil, startupPacket{}, err
		}
		switch {
		case pkt.version == pgSSLRequest && !askedSSL:
			askedSSL = true
			if _, err := conn.Write([]byte{'S'}); err != nil {
				return nil, startupPacket{}, err
			}
			// readStartup read exactly the request from the unbuffered
			// connection, so nothing the client sent in the clear can be
			// taken for part of the TLS session.
			tlsConn := tls.Server(conn, p.opts.TLS)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				return nil, startupPacket{}, fmt.Errorf("tls handshake: %w", err)
			}
			conn = tlsConn
		case pkt.version == pgGSSENCRequest && !askedGSS && !askedSSL:
			askedGSS = true
			// Not supported; 'N' makes the client fall through to SSLRequest.
			if _, err := conn.Write([]byte{'N'}); err != nil {
				return nil, startupPacket{}, err
			}
		case pkt.version == pgProtocolV3, pkt.version == pgCancelRequest:
			return conn, startupPacket(pkt), nil
		default:
			return nil, startupPacket{}, fmt.Errorf("proxy: unexpected startup version %d", pkt.version)
		}
	}
	return nil, startupPacket{}, errors.New("proxy: no StartupMessage after negotiation")
}

type rawStartup struct {
	params  map[string]string
	raw     []byte
	version int32
}

func readStartup(conn net.Conn) (rawStartup, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return rawStartup{}, err
	}
	length := int(binary.BigEndian.Uint32(lenBuf[:]))
	if length < 8 || length > pgMaxStartupLen {
		return rawStartup{}, fmt.Errorf("proxy: startup length %d out of range", length)
	}

	body := make([]byte, length-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return rawStartup{}, err
	}
	version := int32(binary.BigEndian.Uint32(body[:4]))

	out := rawStartup{
		version: version,
		raw:     append(lenBuf[:], body...),
		params:  map[string]string{},
	}
	if version != pgProtocolV3 {
		return out, nil
	}

	// key\0value\0 ... \0
	fields := strings.Split(string(body[4:]), "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] == "" {
			break
		}
		out.params[fields[i]] = fields[i+1]
	}
	return out, nil
}

// pgMessage is one typed protocol message: a type byte, then a length that
// counts itself, then the body.
type pgMessage struct {
	body []byte
	typ  byte
}

// bytes is the message as it travels.
func (m pgMessage) bytes() []byte {
	out := make([]byte, 5+len(m.body))
	out[0] = m.typ
	binary.BigEndian.PutUint32(out[1:], uint32(len(m.body)+4)) //nolint:gosec // bounded by pgMaxAuthMessage
	copy(out[5:], m.body)
	return out
}

// authKind is an Authentication message's subtype, or -1.
func (m pgMessage) authKind() int32 {
	if m.typ != pgMsgAuthentication || len(m.body) < 4 {
		return -1
	}
	return int32(binary.BigEndian.Uint32(m.body)) //nolint:gosec // a protocol field
}

// readMessage reads one message, during login only: it is bounded.
func readMessage(conn io.Reader) (pgMessage, error) {
	var head [5]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return pgMessage{}, err
	}
	length := int(binary.BigEndian.Uint32(head[1:]))
	if length < 4 || length > pgMaxAuthMessage {
		return pgMessage{}, fmt.Errorf("proxy: postgres message of %d bytes during login", length)
	}
	body := make([]byte, length-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return pgMessage{}, err
	}
	return pgMessage{typ: head[0], body: body}, nil
}

func writeMessage(conn io.Writer, m pgMessage) error {
	_, err := conn.Write(m.bytes())
	return err
}

// readCleartextReply reads the 'p' message answering a cleartext request.
func readCleartextReply(conn net.Conn) (string, error) {
	m, err := readMessage(conn)
	if err != nil {
		return "", err
	}
	if m.typ != pgMsgPassword {
		return "", fmt.Errorf("proxy: expected a PasswordMessage, got %q", m.typ)
	}
	return strings.TrimRight(string(m.body), "\x00"), nil
}

// pgAuthRequest builds an Authentication* message with no data.
func pgAuthRequest(kind int32) []byte {
	return pgMessage{
		typ:  pgMsgAuthentication,
		body: binary.BigEndian.AppendUint32(nil, uint32(kind)),
	}.bytes() //nolint:gosec // a constant
}

// fail sends a FATAL ErrorResponse with Postgres's fields.
func (p *Postgres) fail(conn net.Conn, state, message string) {
	var body []byte
	for _, f := range []struct {
		text string
		code byte
	}{
		{code: 'S', text: "FATAL"},
		{code: 'V', text: "FATAL"},
		{code: 'C', text: state},
		{code: 'M', text: message},
	} {
		body = append(body, f.code)
		body = append(body, f.text...)
		body = append(body, 0)
	}
	body = append(body, 0)
	if err := writeMessage(conn, pgMessage{typ: pgMsgError, body: body}); err != nil {
		p.log.Debug("localiam: writing error response", "error", err)
	}
}

// failPAM is RDS's refusal of an IAM login, whatever the reason: the client
// learns only this, so the log line beside it is the only place the reason
// exists.
func (p *Postgres) failPAM(conn net.Conn, user string) {
	p.fail(conn, pgStateInvalidAuthorization, fmt.Sprintf("PAM authentication failed for user %q", user))
}

// pgErrorText is an ErrorResponse's message, for the log.
func pgErrorText(m pgMessage) string {
	for f := range strings.SplitSeq(string(m.body), "\x00") {
		if strings.HasPrefix(f, "M") {
			return f[1:]
		}
	}
	return ""
}

func remoteHost(c net.Conn) string {
	if h, _, err := net.SplitHostPort(c.RemoteAddr().String()); err == nil {
		return h
	}
	return "unknown"
}

func (p *Postgres) splicePG(client, backend net.Conn) {
	done := make(chan struct{}, 2)
	pipe := func(dst io.Writer, src io.Reader, direction string) {
		if _, err := io.Copy(dst, src); err != nil {
			p.log.Debug("localiam: splice ended", "direction", direction, "error", err)
		}
		done <- struct{}{}
	}
	go pipe(backend, client, "client->backend")
	go pipe(client, backend, "backend->client")
	<-done
}
