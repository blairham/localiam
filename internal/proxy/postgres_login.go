// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // Postgres's md5 password method is MD5 by definition
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// pgLogin is one client's login, from its StartupMessage to the backend
// session it is spliced to.
type pgLogin struct {
	p       *Postgres
	client  net.Conn
	user    string
	startup startupPacket
}

func (l *pgLogin) database() string {
	if db := l.startup.params["database"]; db != "" {
		return db
	}
	return l.user
}

func (l *pgLogin) remote() string { return l.client.RemoteAddr().String() }

// overTLS asks the client for cleartext, which is what RDS asks of an IAM
// user, and tells a token from a password by its shape. It returns the
// backend session to splice to, or nil once it has answered the client.
func (l *pgLogin) overTLS(ctx context.Context) net.Conn {
	if _, err := l.client.Write(pgAuthRequest(pgAuthCleartextPassword)); err != nil {
		l.p.log.Debug("localiam: writing auth request", "error", err)
		return nil
	}
	password, err := readPasswordMessage(l.client)
	if err != nil {
		l.p.log.Debug("localiam: reading password message", "error", err)
		return nil
	}
	if isRDSToken(password) {
		return l.withToken(ctx, password)
	}
	return l.withPassword(ctx, password)
}

// withToken verifies the token, then logs in as its user over the socket,
// which Postgres allows without a password only for a member of rds_iam.
func (l *pgLogin) withToken(ctx context.Context, token string) net.Conn {
	id, err := l.p.opts.Verify.VerifyRDS(ctx, token, l.p.opts.Host, l.p.opts.Port, l.user)
	if err != nil {
		l.rejected(err.Error())
		return nil
	}
	be, first, ok := l.begin(ctx)
	if !ok {
		return nil
	}
	if first.authKind() != pgAuthOK {
		// 🚨 Postgres wants a password: the user is not in rds_iam, or does not
		// exist. RDS asks such a user for its password, so the token would be
		// tried as one; here it is refused at the IAM layer and never leaves
		// the proxy, not even as a SCRAM proof.
		l.closeBackend(be)
		reason := "the user is not a member of rds_iam, or does not exist"
		if first.typ == pgMsgError {
			reason = "the backend refused the login: " + pgErrorText(first)
		}
		l.rejected(reason)
		return nil
	}
	if err := writeMessage(l.client, first); err != nil {
		l.closeBackend(be)
		return nil
	}
	l.p.log.Info("localiam: postgres auth accepted",
		"service", id.Service, "dbUser", l.user, "principal", id.Principal,
		"tokenTTLRemaining", time.Until(id.ExpiresAt).Truncate(time.Second).String())
	return be
}

// withPassword logs in as the user with the client's password, answering the
// backend's challenge itself.
func (l *pgLogin) withPassword(ctx context.Context, password string) net.Conn {
	be, msg, ok := l.begin(ctx)
	if !ok {
		return nil
	}
	if msg.authKind() == pgAuthOK {
		// 🚨 Postgres let the proxy in without a password: the user is in
		// rds_iam, and RDS takes only a token for it.
		l.closeBackend(be)
		l.rejected("a password login for a member of rds_iam")
		return nil
	}
	for range pgMaxAuthRounds {
		var err error
		switch msg.authKind() {
		case pgAuthOK:
			if err = writeMessage(l.client, msg); err != nil {
				l.closeBackend(be)
				return nil
			}
			l.p.log.Info("localiam: postgres password login accepted", "dbUser", l.user, "remote", l.remote())
			return be
		case pgAuthCleartextPassword:
			err = writeMessage(be, passwordMessage([]byte(password+"\x00")))
		case pgAuthMD5Password:
			err = writeMessage(be, passwordMessage(md5Response(l.user, password, msg.body[4:])))
		case pgAuthSASL:
			msg, err = scramLogin(be, msg, password)
			if err == nil {
				continue
			}
		default:
			if msg.typ == pgMsgError {
				l.refused(msg)
				l.closeBackend(be)
				return nil
			}
			err = fmt.Errorf("proxy: unexpected message %q during a password login", msg.typ)
		}
		if err == nil {
			msg, err = readMessage(be)
		}
		if err != nil {
			l.p.log.Error("localiam: postgres password login", "dbUser", l.user, "error", err)
			l.closeBackend(be)
			l.p.failPAM(l.client, l.user)
			return nil
		}
	}
	l.closeBackend(be)
	return nil
}

// inTheClear logs in a client that did not ask for TLS. It is never asked for
// a token (RDS takes none in the clear), so a member of rds_iam is refused;
// anyone else's exchange is relayed, end to end, between it and Postgres.
func (l *pgLogin) inTheClear(ctx context.Context) net.Conn {
	be, msg, ok := l.begin(ctx)
	if !ok {
		return nil
	}
	if msg.authKind() == pgAuthOK {
		l.closeBackend(be)
		l.rejected("no TLS: a member of rds_iam logs in only with a token, over TLS")
		return nil
	}
	for range pgMaxAuthRounds {
		if msg.typ == pgMsgError {
			l.refused(msg)
			l.closeBackend(be)
			return nil
		}
		if err := writeMessage(l.client, msg); err != nil {
			l.closeBackend(be)
			return nil
		}
		switch msg.authKind() {
		case pgAuthOK:
			l.p.log.Info("localiam: postgres password login accepted", "dbUser", l.user, "remote", l.remote())
			return be
		case pgAuthCleartextPassword, pgAuthMD5Password, pgAuthSASL, pgAuthSASLContinue:
			if !l.relayAnswer(be, msg.authKind() == pgAuthCleartextPassword) {
				l.closeBackend(be)
				return nil
			}
		}
		var err error
		if msg, err = readMessage(be); err != nil {
			l.p.log.Debug("localiam: relaying a password login", "error", err)
			l.closeBackend(be)
			return nil
		}
	}
	l.closeBackend(be)
	return nil
}

// relayAnswer passes the client's answer to a challenge to the backend,
// unless it is a token, which goes nowhere: the user is not in rds_iam, or
// Postgres would not have asked.
func (l *pgLogin) relayAnswer(be net.Conn, askedCleartext bool) bool {
	answer, err := readMessage(l.client)
	if err != nil {
		return false
	}
	if askedCleartext && answer.typ == pgMsgPassword && isRDSToken(string(bytes.TrimRight(answer.body, "\x00"))) {
		l.rejected("a token sent without TLS, for a user that is not a member of rds_iam")
		return false
	}
	return writeMessage(be, answer) == nil
}

// begin opens a backend session as the client's user, replaying its startup
// packet unchanged, and reads Postgres's first answer: AuthenticationOk for a
// member of rds_iam (peer, by the proxy's OS user), a password challenge for
// anyone else.
func (l *pgLogin) begin(ctx context.Context) (net.Conn, pgMessage, bool) {
	be, err := l.p.dialBackend(ctx)
	if err != nil {
		l.p.log.Error("localiam: dialing postgres backend", "error", err)
		l.p.fail(l.client, "08006", "localiam: backend unavailable")
		return nil, pgMessage{}, false
	}
	if _, err = be.Write(l.startup.raw); err == nil {
		var msg pgMessage
		for {
			// A NoticeResponse may come before the answer; it is the backend's
			// and not the client's business before the login.
			if msg, err = readMessage(be); err != nil || msg.typ != pgMsgNotice {
				break
			}
		}
		if err == nil {
			return be, msg, true
		}
	}
	l.p.log.Error("localiam: postgres backend login", "error", err)
	l.closeBackend(be)
	l.p.failPAM(l.client, l.user)
	return nil, pgMessage{}, false
}

func (l *pgLogin) closeBackend(be net.Conn) {
	if err := be.Close(); err != nil {
		l.p.log.Debug("localiam: closing backend", "error", err)
	}
}

// rejected refuses a login at the IAM layer.
func (l *pgLogin) rejected(reason string) {
	l.p.log.Info("localiam: postgres auth rejected", "dbUser", l.user, "remote", l.remote(), "reason", reason)
	l.p.failPAM(l.client, l.user)
}

// refused passes the backend's own refusal on, as RDS's Postgres sends it.
func (l *pgLogin) refused(msg pgMessage) {
	l.p.log.Info("localiam: postgres login refused by the backend",
		"dbUser", l.user, "remote", l.remote(), "reason", pgErrorText(msg))
	if err := writeMessage(l.client, msg); err != nil {
		l.p.log.Debug("localiam: writing error response", "error", err)
	}
}

// isRDSToken reports whether a password is an RDS IAM auth token: a
// presigned rds-db connect request. Only the shape is checked here; whether
// it is valid is the verifier's question.
func isRDSToken(s string) bool {
	_, query, ok := strings.Cut(s, "?")
	if !ok || !strings.Contains(s, "X-Amz-Signature=") {
		return false
	}
	return strings.Contains("&"+query, "&Action=connect") && strings.Contains("&"+query, "&DBUser=")
}

func passwordMessage(body []byte) pgMessage { return pgMessage{typ: pgMsgPassword, body: body} }

// md5Response is Postgres's md5 method: "md5" + md5(md5(password + user) + salt).
func md5Response(user, password string, salt []byte) []byte {
	inner := md5.Sum([]byte(password + user))                               //nolint:gosec // the protocol's
	outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), salt...)) //nolint:gosec // the protocol's
	return append([]byte("md5"+hex.EncodeToString(outer[:])), 0)
}

const scramMechanism = "SCRAM-SHA-256"

// scramLogin runs SCRAM-SHA-256 (RFC 5802, RFC 7677) as Postgres's client,
// from its AuthenticationSASL to the message after AuthenticationSASLFinal.
// The backend is the Unix socket, which carries no TLS, so Postgres offers no
// channel binding there; the client's TLS session ends at the proxy.
func scramLogin(be net.Conn, sasl pgMessage, password string) (pgMessage, error) {
	if !bytes.Contains(append(sasl.body[4:], 0), []byte(scramMechanism+"\x00")) {
		return pgMessage{}, fmt.Errorf("proxy: the backend offers no %s (%q)", scramMechanism, sasl.body[4:])
	}
	nonce := make([]byte, 18)
	if _, err := rand.Read(nonce); err != nil {
		return pgMessage{}, err
	}
	// Postgres takes the user from the startup packet, and libpq sends an
	// empty one here.
	s := newScramClient("", password, base64.StdEncoding.EncodeToString(nonce))

	first := []byte(s.clientFirst())
	initial := append([]byte(scramMechanism), 0)
	initial = binary.BigEndian.AppendUint32(initial, uint32(len(first))) //nolint:gosec // a short message
	if err := writeMessage(be, passwordMessage(append(initial, first...))); err != nil {
		return pgMessage{}, err
	}
	msg, err := readMessage(be)
	if err != nil || msg.authKind() != pgAuthSASLContinue {
		return msg, err
	}
	final, err := s.clientFinal(string(msg.body[4:]))
	if err != nil {
		return pgMessage{}, err
	}
	if werr := writeMessage(be, passwordMessage([]byte(final))); werr != nil {
		return pgMessage{}, werr
	}
	if msg, err = readMessage(be); err != nil || msg.authKind() != pgAuthSASLFinal {
		return msg, err
	}
	if verr := s.verifyServer(string(msg.body[4:])); verr != nil {
		return pgMessage{}, verr
	}
	return readMessage(be)
}

// scramClient is one SCRAM-SHA-256 exchange. The password is used as given:
// libpq and Postgres both SASLprep it first, which changes nothing for an
// ASCII password.
type scramClient struct {
	user, password, nonce string
	authMessage           string
	saltedPassword        []byte
}

func newScramClient(user, password, nonce string) *scramClient {
	return &scramClient{user: user, password: password, nonce: nonce}
}

func (s *scramClient) clientFirstBare() string { return "n=" + s.user + ",r=" + s.nonce }

func (s *scramClient) clientFirst() string { return "n,," + s.clientFirstBare() }

// clientFinal answers the server-first message with the proof.
func (s *scramClient) clientFinal(serverFirst string) (string, error) {
	attrs := scramAttrs(serverFirst)
	combined, salt64, iter64 := attrs["r"], attrs["s"], attrs["i"]
	if !strings.HasPrefix(combined, s.nonce) || len(combined) == len(s.nonce) {
		return "", errors.New("proxy: scram: the server's nonce does not extend ours")
	}
	salt, err := base64.StdEncoding.DecodeString(salt64)
	if err != nil {
		return "", fmt.Errorf("proxy: scram salt: %w", err)
	}
	iter, err := strconv.Atoi(iter64)
	if err != nil || iter < 1 {
		return "", fmt.Errorf("proxy: scram iteration count %q", iter64)
	}
	if s.saltedPassword, err = pbkdf2.Key(sha256.New, s.password, salt, iter, sha256.Size); err != nil {
		return "", err
	}
	withoutProof := "c=biws,r=" + combined
	s.authMessage = s.clientFirstBare() + "," + serverFirst + "," + withoutProof
	clientKey := hmacSHA256(s.saltedPassword, "Client Key")
	stored := sha256.Sum256(clientKey)
	proof := hmacSHA256(stored[:], s.authMessage)
	for i := range proof {
		proof[i] ^= clientKey[i]
	}
	return withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}

// verifyServer checks the server's signature, so a backend that does not know
// the password cannot pretend it does.
func (s *scramClient) verifyServer(serverFinal string) error {
	attrs := scramAttrs(serverFinal)
	if e, ok := attrs["e"]; ok {
		return fmt.Errorf("proxy: scram: %s", e)
	}
	got, err := base64.StdEncoding.DecodeString(attrs["v"])
	if err != nil {
		return fmt.Errorf("proxy: scram server signature: %w", err)
	}
	want := hmacSHA256(hmacSHA256(s.saltedPassword, "Server Key"), s.authMessage)
	if !hmac.Equal(got, want) {
		return errors.New("proxy: scram: the server's signature does not match")
	}
	return nil
}

func scramAttrs(msg string) map[string]string {
	out := map[string]string{}
	for kv := range strings.SplitSeq(msg, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok && len(k) == 1 {
			out[k] = v
		}
	}
	return out
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}
