// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/kindstack-io/localiam/internal/proxy"
	"github.com/kindstack-io/localiam/verify"
)

// saslBroker answers the proxy's SaslHandshake and SaslAuthenticate the way
// a SASL_PLAINTEXT listener does, accepting only want, then reports every
// request it received on got (the two SASL ones, then what the client sent).
func saslBroker(t *testing.T, want string) (addr string, got <-chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan []byte, 8)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var size [4]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return
			}
			req := make([]byte, binary.BigEndian.Uint32(size[:]))
			if _, err := io.ReadFull(conn, req); err != nil {
				return
			}
			ch <- req
			api := int16(binary.BigEndian.Uint16(req[0:2]))
			resp := append([]byte(nil), req[4:8]...) // correlation id
			switch api {
			case 17: // SaslHandshake: error code, mechanisms [PLAIN]
				resp = append(resp, 0, 0, 0, 0, 0, 1, 0, 5)
				resp = append(resp, "PLAIN"...)
			case 36: // SaslAuthenticate v1
				code := uint16(58)
				if bytes.HasSuffix(req, []byte(want)) {
					code = 0
				}
				resp = binary.BigEndian.AppendUint16(resp, code)
				resp = append(resp, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
			default:
				continue
			}
			out := binary.BigEndian.AppendUint32(nil, uint32(len(resp)))
			if _, err := conn.Write(append(out, resp...)); err != nil {
				return
			}
		}
	}()
	return ln.Addr().String(), ch
}

func backendHarness(t *testing.T, backend string, login *proxy.BackendLogin) string {
	t.Helper()
	store := verify.NewStore()
	store.Add(verify.Principal{
		AccessKeyID: accessKey, SecretKey: secretKey, Service: "reports",
		ARN: "arn:aws:iam::000000000000:role/reports", Expiration: time.Now().UTC().Add(time.Hour),
	})
	p, err := proxy.NewKafka(proxy.KafkaOptions{
		Verify: kafkaVerifier{store: store}, Backend: backend, BackendLogin: login,
		Host: "kafka." + region + ".amazonaws.com",
	})
	if err != nil {
		t.Fatalf("NewKafka: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	tlsCfg, err := proxy.SelfSignedTLSForTest("kafka")
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	go func() { _ = p.Serve(ctx, tls.NewListener(ln, tlsCfg)) }()
	return ln.Addr().String()
}

func authenticate(t *testing.T, conn net.Conn) {
	t.Helper()
	payload := mskIAMPayload(t, accessKey, secretKey)
	body := binary.BigEndian.AppendUint32(nil, uint32(len(payload)))
	kwrite(t, conn, kafkaRequest(36, 1, 9, append(body, payload...)))
	if resp := kread(t, conn); binary.BigEndian.Uint16(resp[4:6]) != 0 {
		t.Fatal("the client was not authenticated")
	}
}

func next(t *testing.T, got <-chan []byte) []byte {
	t.Helper()
	select {
	case r := <-got:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("the broker received nothing")
		return nil
	}
}

// Once a client authenticates, the proxy logs in to the broker as its own
// user before anything of the client's reaches it.
func TestTheProxyLogsInToTheBroker(t *testing.T) {
	t.Parallel()
	addr, got := saslBroker(t, "\x00proxy\x00s3cret")
	conn := kdial(t, backendHarness(t, addr, &proxy.BackendLogin{Username: "proxy", Password: "s3cret"}))
	authenticate(t, conn)
	if r := next(t, got); binary.BigEndian.Uint16(r[0:2]) != 17 || !bytes.HasSuffix(r, []byte("\x00\x05PLAIN")) {
		t.Fatalf("first request %q, want a SaslHandshake for PLAIN", r)
	}
	if r := next(t, got); binary.BigEndian.Uint16(r[0:2]) != 36 || !bytes.HasSuffix(r, []byte("\x00proxy\x00s3cret")) {
		t.Fatalf("second request %q, want a SaslAuthenticate as proxy", r)
	}
	kwrite(t, conn, kafkaRequest(3, 1, 10, nil)) // Metadata
	if r := next(t, got); binary.BigEndian.Uint16(r[0:2]) != 3 {
		t.Fatalf("the client's request did not follow: %q", r)
	}
}

// A broker that refuses the proxy's user gets none of the client's requests.
func TestARefusedBrokerLoginEndsTheConnection(t *testing.T) {
	t.Parallel()
	addr, got := saslBroker(t, "\x00proxy\x00right")
	conn := kdial(t, backendHarness(t, addr, &proxy.BackendLogin{Username: "proxy", Password: "wrong"}))
	authenticate(t, conn)
	next(t, got)
	next(t, got)
	kwrite(t, conn, kafkaRequest(3, 1, 10, nil))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("the connection stayed open")
	}
	select {
	case r := <-got:
		t.Errorf("the broker received %q after refusing the login", r)
	default:
	}
}

// Without a login the proxy connects as before: the client's request is the
// broker's first.
func TestNoBrokerLoginByDefault(t *testing.T) {
	t.Parallel()
	addr, got := saslBroker(t, "")
	conn := kdial(t, backendHarness(t, addr, nil))
	authenticate(t, conn)
	kwrite(t, conn, kafkaRequest(3, 1, 10, nil))
	if r := next(t, got); binary.BigEndian.Uint16(r[0:2]) != 3 {
		t.Fatalf("first request %q, want the client's Metadata", r)
	}
}
