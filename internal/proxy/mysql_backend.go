// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"
)

const (
	// mySHA2FastAuthOK is caching_sha2_password's "the scramble matched": the
	// one packet of a login after which the server, not the client, speaks next.
	mySHA2FastAuthOK = 0x03

	// myMaxAuthRounds bounds a relayed login. A real server needs at most four
	// round trips (switch, more-data, key, result).
	myMaxAuthRounds = 8

	myComInitDB = 0x02
)

// myBackend is a connection to the real MySQL.
//
// The proxy logs in to it as the client's own user, and needs no secret to do
// it: an IAM account is an auth_socket account, which MySQL lets in because of
// the OS user at the other end of the Unix socket, and a password account is
// logged in by its client, whose exchange with the backend is relayed.
type myBackend struct {
	conn     *myConn
	greeting myServerGreeting
}

// dialBackend connects and reads the backend's greeting.
func (m *MySQL) dialBackend(ctx context.Context, network, addr string) (*myBackend, error) {
	dialer := net.Dialer{Timeout: m.opts.DialTimeout}
	raw, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	be := &myBackend{conn: &myConn{Conn: raw}}
	if err = raw.SetDeadline(time.Now().Add(m.opts.HandshakeTimeout)); err == nil {
		var pkt []byte
		if pkt, err = be.conn.readPacket(); err == nil {
			be.greeting, err = parseGreeting(pkt)
		}
	}
	if err != nil {
		be.close(m.log)
		return nil, fmt.Errorf("greeting: %w", err)
	}
	return be, nil
}

// close closes the connection, unless an earlier close did.
func (b *myBackend) close(log *slog.Logger) {
	if b == nil || b.conn == nil {
		return
	}
	if err := b.conn.Close(); err != nil {
		log.Debug("localiam: closing backend", "error", err)
	}
	b.conn = nil
}

// myServerGreeting is the part of a backend greeting the proxy passes on.
type myServerGreeting struct {
	version string
	connID  uint32
	caps    uint32
}

func parseGreeting(p []byte) (myServerGreeting, error) {
	var g myServerGreeting
	if len(p) == 0 {
		return g, errors.New("empty greeting")
	}
	if p[0] == myHeaderErr {
		return g, fmt.Errorf("backend refused the connection: %s", myErrText(p))
	}
	if p[0] != 10 {
		return g, fmt.Errorf("unsupported protocol version %d", p[0])
	}
	version, rest, ok := cutNUL(p[1:])
	// conn id (4), scramble part 1 (8), filler (1), caps low (2), charset (1),
	// status (2), caps high (2).
	if !ok || len(rest) < 20 {
		return g, errors.New("truncated greeting")
	}
	g.version = version
	g.connID = binary.LittleEndian.Uint32(rest)
	g.caps = uint32(binary.LittleEndian.Uint16(rest[13:])) | uint32(binary.LittleEndian.Uint16(rest[18:]))<<16
	return g, nil
}

// startTLS moves the connection to TLS, if cfg is set.
func (b *myBackend) startTLS(ctx context.Context, cfg *tls.Config, hs myHandshake) error {
	if cfg == nil {
		return nil
	}
	if b.greeting.caps&myClientSSL == 0 {
		return errors.New("the backend does not offer TLS")
	}
	if err := b.conn.writePacket(b.responseHead(hs, myClientSSL)); err != nil {
		return err
	}
	conn := tls.Client(b.conn.Conn, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}
	b.conn.Conn = conn
	return nil
}

// responseHead is the fixed part of a handshake response, which is also the
// whole of an SSLRequest.
//
// Every flag that shapes a packet after login must be the same on both legs,
// or the splice joins two sessions that disagree about the wire format
// (DEPRECATE_EOF is the one that bites: result sets end differently).
func (b *myBackend) responseHead(hs myHandshake, extra uint32) []byte {
	flags := hs.flags&^myHandshakeOnlyCaps | myClientProtocol41 | myClientSecureConnection | myClientPluginAuth |
		(myClientLongPassword & b.greeting.caps) | extra
	p := binary.LittleEndian.AppendUint32(nil, flags)
	p = binary.LittleEndian.AppendUint32(p, hs.maxPkt)
	p = append(p, hs.charset)
	return append(p, make([]byte, 23)...)
}

// begin names the client's user to the backend and returns its reply: OK for
// an account it has already let the proxy in as, a switch to the account's
// password plugin, or an error. See myPluginProbe.
func (b *myBackend) begin(hs myHandshake) ([]byte, error) {
	var extra uint32
	if _, ok := b.conn.Conn.(*tls.Conn); ok {
		extra = myClientSSL
	}
	p := b.responseHead(hs, extra)
	p = append(p, hs.user...)
	p = append(p, 0, 0) // the user's NUL, and an empty auth response
	p = append(p, myPluginProbe...)
	if err := b.conn.writePacket(append(p, 0)); err != nil {
		return nil, fmt.Errorf("writing handshake response: %w", err)
	}
	return b.reply()
}

// initDB selects the session's database and returns the backend's reply.
func (b *myBackend) initDB(name string) ([]byte, error) {
	b.conn.seq = 0
	if err := b.conn.writePacket(append([]byte{myComInitDB}, name...)); err != nil {
		return nil, fmt.Errorf("selecting the database: %w", err)
	}
	return b.reply()
}

func (b *myBackend) reply() ([]byte, error) {
	pkt, err := b.conn.readPacket()
	if err != nil {
		return nil, fmt.Errorf("reading reply: %w", err)
	}
	if len(pkt) == 0 {
		return nil, errors.New("empty reply")
	}
	return pkt, nil
}

// errTokenAsPassword is a client answering a password exchange with an RDS
// IAM token.
var errTokenAsPassword = errors.New("proxy: an RDS IAM token as a password")

// relayLogin carries a password login between the client and the backend,
// starting with the backend's auth switch, and returns the backend's verdict.
// It works for every plugin because it knows none: the exchange is the
// account's plugin's, and the two ends agree on whether they are on TLS, which
// is what decides how a password may travel.
func relayLogin(client, backend *myConn, pkt []byte) ([]byte, error) {
	for range myMaxAuthRounds {
		if pkt[0] == myHeaderOK || pkt[0] == myHeaderErr {
			return pkt, nil
		}
		if err := client.writePacket(pkt); err != nil {
			return nil, err
		}
		if !bytes.Equal(pkt, []byte{myHeaderMore, mySHA2FastAuthOK}) {
			answer, err := client.readPacket()
			if err != nil {
				return nil, err
			}
			// caching_sha2_password's full authentication, and any cleartext
			// plugin, send the password itself: a token there names a user
			// that is not an IAM user (localiam#81), and goes no further.
			if isRDSToken(string(bytes.TrimRight(answer, "\x00"))) {
				return nil, errTokenAsPassword
			}
			if err := backend.writePacket(answer); err != nil {
				return nil, err
			}
		}
		var err error
		if pkt, err = backend.readPacket(); err != nil {
			return nil, err
		}
		if len(pkt) == 0 {
			return nil, errors.New("empty auth packet")
		}
	}
	return nil, errors.New("backend login did not finish")
}

func myErrCode(p []byte) uint16 {
	if len(p) < 3 {
		return 0
	}
	return binary.LittleEndian.Uint16(p[1:])
}

// myErrText renders an ERR packet for a log line.
func myErrText(p []byte) string {
	if len(p) < 3 || p[0] != myHeaderErr {
		return "malformed error packet"
	}
	msg := p[3:]
	if len(msg) > 6 && msg[0] == '#' {
		msg = msg[6:]
	}
	return fmt.Sprintf("%d %s", myErrCode(p), msg)
}
