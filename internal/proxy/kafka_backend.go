// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// mechPlain is the SASL mechanism the proxy logs in to the broker with.
const mechPlain = "PLAIN"

// backendCorrelation is the correlation id of the proxy's own requests to the
// broker. The client never sees their responses, so any value serves.
const backendCorrelation = 0x6c6f6361 // "loca"

// BackendLogin is the broker user the proxy authenticates as once a client
// has authenticated to it, over SASL/PLAIN, when the broker's listener behind
// the proxy is SASL_PLAINTEXT. A PLAINTEXT listener makes every connection
// User:ANONYMOUS, the same principal as a broker's unauthenticated clients,
// so a broker running an authorizer could not tell the proxy's clients, which
// IAM has already authorized, from those; a broker user of its own can be
// made a super user.
type BackendLogin struct {
	Username string
	Password string
}

// loginBackend runs SaslHandshake and SaslAuthenticate (both v1, the last
// non-flexible versions) against the broker on the client's connection,
// before any of the client's own requests after authentication reach it.
func (p *Kafka) loginBackend(backend net.Conn) error {
	l := p.opts.BackendLogin
	if err := writeFrame(backend, backendRequest(apiKeySaslHandshake, appendString(nil, mechPlain))); err != nil {
		return err
	}
	if err := backendResponse(backend, "SaslHandshake"); err != nil {
		return err
	}
	token := []byte("\x00" + l.Username + "\x00" + l.Password)
	if err := writeFrame(backend, backendRequest(apiKeySaslAuthenticate, appendBytes(nil, token))); err != nil {
		return err
	}
	return backendResponse(backend, "SaslAuthenticate")
}

// backendRequest is a v1 request with header v1 and no client id.
func backendRequest(api int16, body []byte) []byte {
	out := make([]byte, 0, 10+len(body))
	out = appendInt16(out, api)
	out = appendInt16(out, 1)
	out = appendInt32(out, backendCorrelation)
	out = appendInt16(out, -1) // null client_id
	return append(out, body...)
}

// backendResponse reads a response and fails on its error code, which both
// responses carry right after the correlation id.
func backendResponse(backend net.Conn, what string) error {
	resp, err := readFrame(backend)
	if err != nil {
		return fmt.Errorf("proxy: broker %s: %w", what, err)
	}
	if len(resp) < 6 {
		return fmt.Errorf("proxy: broker %s: short response", what)
	}
	if code := int16(binary.BigEndian.Uint16(resp[4:6])); code != 0 {
		return fmt.Errorf("proxy: broker %s: error code %d", what, code)
	}
	if int32(binary.BigEndian.Uint32(resp[0:4])) != backendCorrelation {
		return errors.New("proxy: broker " + what + ": a response to another request")
	}
	return nil
}
