// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/kindstack-io/localiam/internal/proxy"
	"github.com/kindstack-io/localiam/verify"
)

const (
	defaultToken = "default-auth-token-1234"
	proxySecret  = "only-the-proxy-knows-this"
)

// mixedHarness is ElastiCache's mixed user group: the default user with an
// AUTH token and cacheUser by IAM, a backend that knows both (cacheUser by a
// password only the proxy has), and the proxy in front, over TLS when tlsOn.
func mixedHarness(t *testing.T, tlsOn bool) (addr string, clientTLS *tls.Config) {
	t.Helper()
	backend := miniredis.RunT(t)
	backend.RequireAuth(defaultToken)
	backend.RequireUserAuth(cacheUser, proxySecret)

	store := verify.NewStore()
	store.Add(verify.Principal{
		AccessKeyID: accessKey, SecretKey: secretKey, Service: "api", ARN: workloadARN,
		Expiration: time.Now().UTC().Add(time.Hour),
	})
	opts := proxy.RedisOptions{
		Verify: storeVerifier{store: store}, Backend: backend.Addr(), ReplicationGroupID: cacheGroup,
		IAMUsers: []string{cacheUser}, BackendPassword: proxySecret,
	}
	if tlsOn {
		opts.TLS, clientTLS = testTLS(t)
	}
	p, err := proxy.NewRedis(opts)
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
	go func() { _ = p.Serve(ctx, ln) }() //nolint:errcheck // ends with the test
	return ln.Addr().String(), clientTLS
}

func dialRedis(t *testing.T, addr string, tc *tls.Config, user, pass string) *redis.Client {
	t.Helper()
	c := redis.NewClient(&redis.Options{Addr: addr, Username: user, Password: pass, TLSConfig: tc, MaxRetries: -1})
	t.Cleanup(func() { _ = c.Close() }) //nolint:errcheck // test cleanup
	return c
}

// With IAM users named, an IAM user logs in with a token and is that user on
// the backend; the default user's AUTH token goes to the backend as it is,
// and a wrong one is the backend's refusal; the backend password the proxy
// uses is no IAM user's way in; and a passed-on connection cannot become an
// IAM user later by naming one.
func TestMixedUsersBehindTheProxy(t *testing.T) {
	t.Parallel()
	addr, _ := mixedHarness(t, false)
	ctx := t.Context()

	iam := dialRedis(t, addr, nil, cacheUser, token(t, cacheUser, time.Now().UTC()))
	if err := iam.Set(ctx, "k", "v", 0).Err(); err != nil {
		t.Fatalf("IAM user's write (the backend requires its login): %v", err)
	}

	if err := dialRedis(t, addr, nil, "", defaultToken).Ping(ctx).Err(); err != nil {
		t.Errorf("default user with its AUTH token: %v", err)
	}
	if err := dialRedis(
		t,
		addr,
		nil,
		"",
		"wrong",
	).Ping(ctx).
		Err(); err == nil ||
		!strings.Contains(err.Error(), "WRONGPASS") {
		t.Errorf("default user with a wrong token: %v, want WRONGPASS", err)
	}
	if err := dialRedis(t, addr, nil, cacheUser, proxySecret).Ping(ctx).Err(); err == nil ||
		!strings.Contains(err.Error(), "WRONGPASS") {
		t.Errorf("IAM user with the proxy's backend password: %v, want WRONGPASS", err)
	}

	passed := dialRedis(t, addr, nil, "", defaultToken)
	conn := passed.Conn()
	t.Cleanup(func() { _ = conn.Close() }) //nolint:errcheck // test cleanup
	if err := conn.Do(ctx, "AUTH", cacheUser, "a-guess").Err(); err == nil {
		t.Error("a passed-on connection became the IAM user with a guessed password")
	}
}

// Over TLS, the IAM user and the default user both log in; a plaintext client
// does not.
func TestTheProxyServesTLS(t *testing.T) {
	t.Parallel()
	addr, tc := mixedHarness(t, true)
	ctx := t.Context()
	if err := dialRedis(t, addr, tc, cacheUser, token(t, cacheUser, time.Now().UTC())).Ping(ctx).Err(); err != nil {
		t.Errorf("IAM user over TLS: %v", err)
	}
	if err := dialRedis(t, addr, tc, "", defaultToken).Ping(ctx).Err(); err != nil {
		t.Errorf("default user over TLS: %v", err)
	}
	if err := dialRedis(t, addr, nil, "", defaultToken).Ping(ctx).Err(); err == nil {
		t.Error("a plaintext client got through")
	}
}

// testTLS is a self-signed server certificate for 127.0.0.1 and the client
// config that trusts it.
func testTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localiam-redis"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		},
		&tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		}
}
