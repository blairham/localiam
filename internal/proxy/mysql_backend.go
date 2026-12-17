// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // mysql_native_password and the RSA-OAEP padding are defined over SHA-1
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"time"
)

// caching_sha2_password's single-byte replies inside an AuthMoreData packet.
const (
	mySHA2RequestPublicKey = 0x02
	mySHA2FastAuthOK       = 0x03
	mySHA2FullAuth         = 0x04

	// myMaxAuthRounds bounds the backend login exchange. A real server needs at
	// most four round trips (switch, more-data, key, result).
	myMaxAuthRounds = 8
)

// loginBackend dials the backend and logs in with the store's own credentials,
// under the capability flags the client negotiated, so the two sessions can be
// spliced. It returns the backend's final OK payload for the client.
//
// Postgres replays the client's startup packet to a trust-auth backend
// instead. MySQL cannot: the client's handshake response answers the PROXY's
// scramble, so it is meaningless to the backend, and the password in it is the
// token rather than anything the backend knows.
func (m *MySQL) loginBackend(ctx context.Context, hs myHandshake) (net.Conn, []byte, error) {
	dialer := net.Dialer{Timeout: m.opts.DialTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", m.opts.Backend)
	if err != nil {
		return nil, nil, fmt.Errorf("dial: %w", err)
	}
	fail := func(cause error) (net.Conn, []byte, error) {
		if cerr := raw.Close(); cerr != nil {
			m.log.Debug("localiam: closing backend", "error", cerr)
		}
		return nil, nil, cause
	}
	if err = raw.SetDeadline(time.Now().Add(m.opts.HandshakeTimeout)); err != nil {
		return fail(err)
	}
	ok, err := m.backendHandshake(&myConn{Conn: raw}, hs)
	if err != nil {
		return fail(err)
	}
	if err = raw.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	return raw, ok, nil
}

// myServerGreeting is the part of a backend greeting the login needs.
type myServerGreeting struct {
	plugin   string
	scramble []byte
	caps     uint32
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
	_, rest, ok := cutNUL(p[1:])
	// conn id (4), scramble part 1 (8), filler (1), caps low (2), charset (1),
	// status (2), caps high (2), auth data length (1), reserved (10).
	if !ok || len(rest) < 31 {
		return g, errors.New("truncated greeting")
	}
	g.scramble = append(g.scramble, rest[4:12]...)
	g.caps = uint32(binary.LittleEndian.Uint16(rest[13:])) | uint32(binary.LittleEndian.Uint16(rest[18:]))<<16
	authLen := int(rest[20])
	rest = rest[31:]
	part2 := max(13, authLen-8)
	if len(rest) < part2 {
		return g, errors.New("truncated greeting scramble")
	}
	// The second part is NUL-terminated; the scramble is the 20 bytes before.
	g.scramble = append(g.scramble, bytes.TrimRight(rest[:part2], "\x00")...)
	g.plugin, _, _ = cutNUL(rest[part2:])
	return g, nil
}

func (m *MySQL) backendHandshake(be *myConn, hs myHandshake) ([]byte, error) {
	pkt, err := be.readPacket()
	if err != nil {
		return nil, fmt.Errorf("reading greeting: %w", err)
	}
	g, err := parseGreeting(pkt)
	if err != nil {
		return nil, err
	}

	// Every flag that shapes a packet after login must be the same on both
	// legs, or the splice joins two sessions that disagree about the wire
	// format (DEPRECATE_EOF is the one that bites: result sets end differently).
	session := hs.flags &^ myHandshakeOnlyCaps
	if missing := session &^ g.caps; missing != 0 {
		return nil, fmt.Errorf("backend lacks capabilities the client negotiated: %#x", missing)
	}
	flags := session | myClientProtocol41 | myClientSecureConnection | myClientPluginAuth |
		(myClientLongPassword & g.caps) | (myClientPluginAuthLenenc & g.caps)
	if hs.database != "" {
		flags |= myClientConnectWithDB
	}

	user := m.opts.BackendUser
	if user == "" {
		user = hs.user
	}
	plugin := g.plugin
	if plugin != myPluginNative && plugin != myPluginSHA2 {
		// The server will switch us to whatever the account uses; start with
		// the default the account most likely has.
		plugin = myPluginSHA2
	}
	auth, err := m.scrambleFor(plugin, g.scramble)
	if err != nil {
		return nil, err
	}

	resp := binary.LittleEndian.AppendUint32(nil, flags)
	resp = binary.LittleEndian.AppendUint32(resp, hs.maxPkt)
	resp = append(resp, hs.charset)
	resp = append(resp, make([]byte, 23)...)
	resp = append(resp, user...)
	resp = append(resp, 0)
	if flags&myClientPluginAuthLenenc != 0 {
		resp = appendLenenc(resp, uint64(len(auth)))
	} else {
		resp = append(resp, byte(len(auth)))
	}
	resp = append(resp, auth...)
	if hs.database != "" {
		resp = append(resp, hs.database...)
		resp = append(resp, 0)
	}
	resp = append(resp, plugin...)
	resp = append(resp, 0)
	if err := be.writePacket(resp); err != nil {
		return nil, fmt.Errorf("writing handshake response: %w", err)
	}

	return m.backendAuthResult(be, plugin, g.scramble)
}

// backendAuthResult drives the exchange after the handshake response until
// the backend answers OK or ERR.
func (m *MySQL) backendAuthResult(be *myConn, plugin string, scramble []byte) ([]byte, error) {
	for range myMaxAuthRounds {
		pkt, err := be.readPacket()
		if err != nil {
			return nil, fmt.Errorf("reading auth result: %w", err)
		}
		if len(pkt) == 0 {
			return nil, errors.New("empty auth result")
		}
		switch pkt[0] {
		case myHeaderOK:
			return pkt, nil
		case myHeaderErr:
			return nil, fmt.Errorf("backend refused the login: %s", myErrText(pkt))
		case myHeaderSwitch:
			name, data, _ := cutNUL(pkt[1:])
			plugin, scramble = name, bytes.TrimRight(data, "\x00")
			auth, err := m.scrambleFor(plugin, scramble)
			if err != nil {
				return nil, err
			}
			if err := be.writePacket(auth); err != nil {
				return nil, err
			}
		case myHeaderMore:
			if err := m.sha2MoreData(be, plugin, scramble, pkt[1:]); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unexpected auth packet %#x", pkt[0])
		}
	}
	return nil, errors.New("backend login did not finish")
}

// sha2MoreData answers caching_sha2_password's AuthMoreData. Fast auth needs
// nothing; full auth, on the plaintext loopback hop, encrypts the password
// with the server's RSA key rather than sending it in the clear.
func (m *MySQL) sha2MoreData(be *myConn, plugin string, scramble, data []byte) error {
	if plugin != myPluginSHA2 || len(data) == 0 {
		return fmt.Errorf("unexpected auth-more-data for %s", plugin)
	}
	switch data[0] {
	case mySHA2FastAuthOK:
		return nil // the OK packet follows
	case mySHA2FullAuth:
		return be.writePacket([]byte{mySHA2RequestPublicKey})
	}
	// Anything else is the PEM public key we asked for.
	block, _ := pem.Decode(data)
	if block == nil {
		return errors.New("caching_sha2_password: backend sent no public key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("caching_sha2_password: parsing public key: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return errors.New("caching_sha2_password: public key is not RSA")
	}
	plain := append([]byte(m.opts.BackendPassword), 0)
	for i := range plain {
		plain[i] ^= scramble[i%len(scramble)]
	}
	enc, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, rsaPub, plain, nil) //nolint:gosec // the protocol fixes SHA-1
	if err != nil {
		return fmt.Errorf("caching_sha2_password: encrypting: %w", err)
	}
	return be.writePacket(enc)
}

// scrambleFor answers a backend's scramble for the store's own password.
func (m *MySQL) scrambleFor(plugin string, scramble []byte) ([]byte, error) {
	pw := []byte(m.opts.BackendPassword)
	if len(pw) == 0 {
		return nil, nil
	}
	switch plugin {
	case myPluginNative:
		// SHA1(pw) XOR SHA1(scramble + SHA1(SHA1(pw)))
		h1 := sha1.Sum(pw)    //nolint:gosec // the protocol fixes SHA-1
		h2 := sha1.Sum(h1[:]) //nolint:gosec // the protocol fixes SHA-1
		h := sha1.New()       //nolint:gosec // the protocol fixes SHA-1
		h.Write(scramble)
		h.Write(h2[:])
		out := h.Sum(nil)
		for i := range out {
			out[i] ^= h1[i]
		}
		return out, nil
	case myPluginSHA2:
		// SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) + scramble)
		h1 := sha256.Sum256(pw)
		h2 := sha256.Sum256(h1[:])
		h := sha256.New()
		h.Write(h2[:])
		h.Write(scramble)
		out := h.Sum(nil)
		for i := range out {
			out[i] ^= h1[i]
		}
		return out, nil
	default:
		return nil, fmt.Errorf("backend asked for unsupported auth plugin %q", plugin)
	}
}

// myErrText renders an ERR packet for a log line.
func myErrText(p []byte) string {
	if len(p) < 3 {
		return "malformed error packet"
	}
	code := binary.LittleEndian.Uint16(p[1:])
	msg := p[3:]
	if len(msg) > 6 && msg[0] == '#' {
		msg = msg[6:]
	}
	return fmt.Sprintf("%d %s", code, msg)
}
