// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
	"time"

	fraws "github.com/twmb/franz-go/pkg/sasl/aws"

	"github.com/kindstack-io/localiam/internal/proxy"
	"github.com/kindstack-io/localiam/verify"
)

const (
	broker1 = "b-1.demo.abc123.c2.kafka.us-east-1.amazonaws.com"
	broker2 = "b-2.demo.abc123.c2.kafka.us-east-1.amazonaws.com"
)

// brokersHarness is one proxy spec serving both brokers of a cluster, as a
// StatefulSet's sidecar does, with broker1 the default.
func brokersHarness(t *testing.T) string {
	t.Helper()
	store := verify.NewStore()
	store.Add(verify.Principal{
		AccessKeyID: accessKey, SecretKey: secretKey, Service: "reports",
		ARN: "arn:aws:iam::000000000000:role/reports", Expiration: time.Now().UTC().Add(time.Hour),
	})
	p, err := proxy.NewKafka(proxy.KafkaOptions{
		Verify: kafkaVerifier{store: store}, Backend: deadBroker(t),
		Host: broker1, Hosts: []string{broker1, broker2},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	tlsCfg, err := proxy.SelfSignedTLSForTest(broker1)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Serve(ctx, tls.NewListener(ln, tlsCfg)) }() //nolint:errcheck // ends with the test
	return ln.Addr().String()
}

// authenticateAs dials the proxy as a client reaching sni and presents an
// AWS_MSK_IAM token franz-go signed for signed, returning the error code.
func authenticateAs(t *testing.T, addr, sni, signed string) int16 {
	t.Helper()
	d := tls.Dialer{Config: &tls.Config{
		ServerName: sni, InsecureSkipVerify: true, //nolint:gosec // the test's own self-signed cert
		MinVersion: tls.VersionTLS12,
	}}
	c, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn := c.(*tls.Conn)                  //nolint:forcetypeassert // tls.Dialer's
	t.Cleanup(func() { _ = conn.Close() }) //nolint:errcheck // test cleanup
	if err = conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	mech := fraws.ManagedStreamingIAM(func(context.Context) (fraws.Auth, error) {
		return fraws.Auth{AccessKey: accessKey, SecretKey: secretKey}, nil
	})
	_, payload, err := mech.Authenticate(t.Context(), signed+":9098")
	if err != nil {
		t.Fatal(err)
	}
	body := binary.BigEndian.AppendUint32(make([]byte, 0, len(payload)+4), uint32(len(payload))) //nolint:gosec // small
	body = append(body, payload...)
	kwrite(t, conn, kafkaRequest(36, 1, 9, body))
	return int16(binary.BigEndian.Uint16(kread(t, conn)[4:6])) //nolint:gosec // a Kafka error code
}

// A client signs each connection for the broker it dials, and the proxy
// checks it against that broker: by the TLS SNI when it is one of Hosts,
// else against Host.
func TestOneProxyServesEveryBrokerByTheNameDialed(t *testing.T) {
	t.Parallel()
	addr := brokersHarness(t)
	for _, tc := range []struct {
		name, sni, signed string
		ok                bool
	}{
		{"broker 2, signed for broker 2", broker2, broker2, true},
		{"broker 1, signed for broker 1", broker1, broker1, true},
		{"broker 1, signed for broker 2", broker1, broker2, false},
		{
			"an unlisted name, signed for it", "b-9.demo.abc123.c2.kafka.us-east-1.amazonaws.com",
			"b-9.demo.abc123.c2.kafka.us-east-1.amazonaws.com", false,
		},
		{"an unlisted name, signed for the default", "elsewhere.example", broker1, true},
	} {
		code := authenticateAs(t, addr, tc.sni, tc.signed)
		if (code == 0) != tc.ok {
			t.Errorf("%s: error_code %d, want accepted=%v", tc.name, code, tc.ok)
		}
	}
}
