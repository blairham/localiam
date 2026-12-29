// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/minio/minio-go/v7"
	miniocreds "github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/signer"

	"github.com/blairham/localiam/policy"
	"github.com/blairham/localiam/verify"
)

// Every request here is signed by a real S3 client, never by this package:
// aws-sdk-go-v2's S3 client and presigner, and minio-go, whose streaming
// signer is the client implementation of the signed aws-chunked modes (the AWS
// SDK for Go signs none of them). They run against an httptest server that
// verifies with S3Request and S3Presigned and reads the body through, as a
// gateway would.

var s3Exp = verify.RequestExpectation{Service: "s3", Region: testRegion}

// s3Seen is what the server saw of one request.
type s3Seen struct {
	err     error
	bodyErr error
	header  http.Header
	res     verify.S3Result
	body    []byte
}

// s3Server is an httptest server verifying every request as S3's, header
// signed or presigned, and answering 200 only when the body read through too.
type s3Server struct {
	*httptest.Server
	store    *verify.Store
	sessions *verify.SessionKey
	now      func() time.Time
	seen     []s3Seen
	mu       sync.Mutex
}

func newS3Server(t *testing.T, useTLS bool, store *verify.Store, sessions *verify.SessionKey) *s3Server {
	t.Helper()
	s := &s3Server{store: store, sessions: sessions, now: time.Now}
	h := http.HandlerFunc(s.serve)
	if useTLS {
		s.Server = httptest.NewTLSServer(h)
	} else {
		s.Server = httptest.NewServer(h)
	}
	t.Cleanup(s.Close)
	return s
}

func (s *s3Server) serve(w http.ResponseWriter, r *http.Request) {
	res, err := verify.S3Request(r, s3Exp, s.store, s.sessions, s.now())
	if errors.Is(err, verify.ErrMissingAuth) {
		res, err = verify.S3Presigned(r, s3Exp, s.store, s.sessions, s.now())
	}
	seen := s3Seen{res: res, err: err, header: r.Header.Clone()}
	if err == nil {
		seen.body, seen.bodyErr = io.ReadAll(res.Body)
	} else {
		_, _ = io.Copy(io.Discard, r.Body) //nolint:errcheck // draining a refused body
	}
	s.mu.Lock()
	s.seen = append(s.seen, seen)
	s.mu.Unlock()
	if err != nil || seen.bodyErr != nil {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>`+ //nolint:errcheck // test server
			`<Error><Code>AccessDenied</Code><Message>refused</Message></Error>`)
		return
	}
	w.Header().Set("ETag", `"d41d8cd98f00b204e9800998ecf8427e"`)
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, "object") //nolint:errcheck // test server
	}
}

// last is the last request the server saw.
func (s *s3Server) last(t *testing.T) s3Seen {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.seen) == 0 {
		t.Fatal("the server saw no request")
	}
	return s.seen[len(s.seen)-1]
}

func s3Store() *verify.Store {
	st := verify.NewStore()
	st.Add(verify.Principal{
		AccessKeyID: testAccessKey, SecretKey: testSecretKey,
		ARN: "arn:aws:iam::111122223333:role/app", Service: "app",
	})
	return st
}

// s3Client is the AWS SDK's S3 client for srv, path-style, never retrying, so
// each call is one request.
func s3Client(srv *s3Server, ak, secret, token string, calc aws.RequestChecksumCalculation) *s3.Client {
	cfg := aws.Config{
		Region:           testRegion,
		Credentials:      credentials.NewStaticCredentialsProvider(ak, secret, token),
		HTTPClient:       srv.Client(),
		RetryMaxAttempts: 1,
	}
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(srv.URL)
		o.UsePathStyle = true
		o.RequestChecksumCalculation = calc
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
}

// onlyReader hides every method but Read, so the SDK cannot seek the body and
// has to stream it.
type onlyReader struct{ io.Reader }

// s3Payload is a body over two 64 KiB chunks, so the chunked modes carry more
// than one data chunk.
func s3Payload() []byte {
	return bytes.Repeat([]byte("localiam-s3-payload\n"), 7000)
}

// s3Key is a key S3 canonicalizes differently from every other service: a
// space, a plus, characters SigV4 leaves alone and ones it encodes, and an
// empty path segment, all encoded once.
const s3Key = "photos/2026//a b+c(1)~!*'.txt"

// TestS3PutObjectEachPayloadMode: PutObject from the real S3 client in each
// payload mode it signs, chosen by transport, body and checksum settings,
// verifies and its body reads back whole. Each case asserts the mode the
// server saw, so a case cannot pass by exercising a different one.
func TestS3PutObjectEachPayloadMode(t *testing.T) {
	t.Parallel()
	payload := s3Payload()
	cases := []struct {
		body     func() io.Reader
		name     string
		wantMode string
		wantSum  string // a checksum header the body is also checked against
		opts     []func(*s3.Options)
		calc     aws.RequestChecksumCalculation
		tls      bool
	}{
		{
			name: "hex sha256", wantMode: "hex",
			body: func() io.Reader { return bytes.NewReader(payload) },
			calc: aws.RequestChecksumCalculationWhenRequired,
		},
		{
			name: "unsigned payload", wantMode: verify.PayloadUnsigned,
			body: func() io.Reader { return bytes.NewReader(payload) },
			calc: aws.RequestChecksumCalculationWhenRequired,
			opts: []func(*s3.Options){func(o *s3.Options) {
				o.APIOptions = append(o.APIOptions, v4.SwapComputePayloadSHA256ForUnsignedPayloadMiddleware)
			}},
		},
		{
			name: "hex sha256 with a checksum header", wantMode: "hex", wantSum: "x-amz-checksum-crc32",
			body: func() io.Reader { return bytes.NewReader(payload) },
			calc: aws.RequestChecksumCalculationWhenSupported,
		},
		{
			name: "streaming unsigned payload trailer", wantMode: verify.PayloadStreamingUnsignedTrailer,
			body: func() io.Reader { return onlyReader{bytes.NewReader(payload)} },
			calc: aws.RequestChecksumCalculationWhenSupported, tls: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newS3Server(t, tc.tls, s3Store(), nil)
			c := s3Client(srv, testAccessKey, testSecretKey, "", tc.calc)
			_, err := c.PutObject(context.Background(), &s3.PutObjectInput{
				Bucket: aws.String("bucket"), Key: aws.String(s3Key), Body: tc.body(),
				ContentLength: aws.Int64(int64(len(payload))),
			}, tc.opts...)
			seen := srv.last(t)
			mode := seen.header.Get("X-Amz-Content-Sha256")
			if tc.wantMode == "hex" {
				sum := sha256.Sum256(payload)
				if mode != hex.EncodeToString(sum[:]) {
					t.Fatalf("x-amz-content-sha256 = %q, want the body's hex sha256", mode)
				}
			} else if mode != tc.wantMode {
				t.Fatalf("x-amz-content-sha256 = %q, want %q: the case does not exercise its mode", mode, tc.wantMode)
			}
			if tc.wantSum != "" && seen.header.Get(tc.wantSum) == "" {
				t.Fatalf("no %s header: the case does not exercise a checksum header", tc.wantSum)
			}
			if seen.err != nil || seen.bodyErr != nil {
				t.Fatalf("verify: %v; body: %v", seen.err, seen.bodyErr)
			}
			if err != nil {
				t.Fatalf("PutObject: %v", err)
			}
			if !bytes.Equal(seen.body, payload) {
				t.Fatalf("body: %d bytes, want the %d sent", len(seen.body), len(payload))
			}
			if seen.res.Principal != "arn:aws:iam::111122223333:role/app" || seen.res.Session != nil {
				t.Errorf("principal %q session %+v", seen.res.Principal, seen.res.Session)
			}
			if tc.wantMode == verify.PayloadStreamingUnsignedTrailer && seen.res.Trailer.Get("x-amz-checksum-crc32") == "" {
				t.Errorf("trailer %v: want the CRC32 the SDK sent", seen.res.Trailer)
			}
		})
	}
}

// sha256Hasher is minio-go's signer's hasher interface over crypto/sha256.
type sha256Hasher struct{ hash.Hash }

func (*sha256Hasher) Close() {}

// minioStreamingRequest is a PUT of payload to srv, signed by minio-go's
// streaming signer at signedAt: STREAMING-AWS4-HMAC-SHA256-PAYLOAD, or with a
// trailer, -TRAILER carrying the payload's CRC32C. Its body is the encoded
// stream, read out so a test can tamper with it.
func minioStreamingRequest(
	t *testing.T, url string, payload []byte, trailer bool, signedAt time.Time,
) (*http.Request, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, url+"/bucket/"+escapeKey(s3Key),
		io.NopCloser(bytes.NewReader(payload)))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(len(payload))
	if trailer {
		crc := crc32.New(crc32.MakeTable(crc32.Castagnoli))
		crc.Write(payload)
		req.Trailer = http.Header{"X-Amz-Checksum-Crc32c": {base64.StdEncoding.EncodeToString(crc.Sum(nil))}}
	}
	req = signer.StreamingSignV4(req, testAccessKey, testSecretKey, "", testRegion, int64(len(payload)), signedAt,
		&sha256Hasher{sha256.New()})
	encoded, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	return req, encoded
}

// escapeKey is a key as an S3 client puts it in a path: every character
// outside SigV4's unreserved set encoded, "/" kept.
func escapeKey(k string) string {
	var b strings.Builder
	for i := range len(k) {
		c := k[i]
		if c == '/' || c == '-' || c == '_' || c == '.' || c == '~' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			continue
		}
		b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	return b.String()
}

// send sends req with body to srv and returns what the server saw.
func send(t *testing.T, srv *s3Server, req *http.Request, body []byte) s3Seen {
	t.Helper()
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close() //nolint:errcheck // test
	return srv.last(t)
}

// TestS3SignedStreaming: minio-go's streaming signer, in both signed modes,
// with each chunk's signature chained from the request's and, with a trailer,
// a trailer signature after them. The body comes back without its framing.
func TestS3SignedStreaming(t *testing.T) {
	t.Parallel()
	payload := s3Payload()
	for _, trailer := range []bool{false, true} {
		want := verify.PayloadStreaming
		if trailer {
			want = verify.PayloadStreamingTrailer
		}
		t.Run(want, func(t *testing.T) {
			t.Parallel()
			srv := newS3Server(t, false, s3Store(), nil)
			req, encoded := minioStreamingRequest(t, srv.URL, payload, trailer, time.Now().UTC())
			seen := send(t, srv, req, encoded)
			if got := seen.header.Get("X-Amz-Content-Sha256"); got != want {
				t.Fatalf("mode %q, want %q", got, want)
			}
			if seen.err != nil || seen.bodyErr != nil {
				t.Fatalf("verify: %v; body: %v", seen.err, seen.bodyErr)
			}
			if !bytes.Equal(seen.body, payload) || seen.res.DecodedContentLength != int64(len(payload)) {
				t.Fatalf("body %d bytes (declared %d), want %d", len(seen.body), seen.res.DecodedContentLength,
					len(payload))
			}
			if trailer && seen.res.Trailer.Get("x-amz-checksum-crc32c") == "" {
				t.Errorf("trailer %v: want the CRC32C", seen.res.Trailer)
			}
		})
	}
}

// TestS3MinioClientPutObject: minio-go's own client, which streams a signed
// body over plain HTTP, ending it with a signed checksum trailer.
func TestS3MinioClientPutObject(t *testing.T) {
	t.Parallel()
	srv := newS3Server(t, false, s3Store(), nil)
	c, err := minio.New(strings.TrimPrefix(srv.URL, "http://"), &minio.Options{
		Creds:        miniocreds.NewStaticV4(testAccessKey, testSecretKey, ""),
		Region:       testRegion,
		BucketLookup: minio.BucketLookupPath,
		Transport:    srv.Client().Transport,
		MaxRetries:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := s3Payload()
	_, err = c.PutObject(context.Background(), "bucket", s3Key, bytes.NewReader(payload), int64(len(payload)),
		minio.PutObjectOptions{})
	seen := srv.last(t)
	if mode := seen.header.Get("X-Amz-Content-Sha256"); !strings.HasPrefix(mode, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD") {
		t.Fatalf("minio-go sent %q: the case does not exercise a signed streaming mode", mode)
	}
	if seen.err != nil || seen.bodyErr != nil || err != nil {
		t.Fatalf("verify: %v; body: %v; PutObject: %v", seen.err, seen.bodyErr, err)
	}
	if !bytes.Equal(seen.body, payload) {
		t.Fatalf("body: %d bytes, want %d", len(seen.body), len(payload))
	}
}

// TestS3PresignClient: URLs from the SDK's S3 presigner, GET and PUT, verify
// as they are replayed with the headers they were signed with.
func TestS3PresignClient(t *testing.T) {
	t.Parallel()
	srv := newS3Server(t, false, s3Store(), nil)
	pc := s3.NewPresignClient(s3Client(srv, testAccessKey, testSecretKey, "", aws.RequestChecksumCalculationWhenRequired))
	ctx := context.Background()
	get, err := pc.PresignGetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("bucket"), Key: aws.String(s3Key)},
		s3.WithPresignExpires(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	put, err := pc.PresignPutObject(ctx, &s3.PutObjectInput{Bucket: aws.String("bucket"), Key: aws.String(s3Key)},
		s3.WithPresignExpires(7*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct {
		header http.Header
		method string
		url    string
		body   []byte
	}{
		{method: get.Method, url: get.URL, header: get.SignedHeader},
		{method: put.Method, url: put.URL, header: put.SignedHeader, body: s3Payload()},
	} {
		// One after the other: the server's last request is the one checked.
		seen := replay(ctx, t, srv, p.method, p.url, p.header, p.body)
		if seen.err != nil || seen.bodyErr != nil {
			t.Fatalf("%s: verify: %v; body: %v", p.method, seen.err, seen.bodyErr)
		}
		if seen.res.PayloadHash != verify.PayloadUnsigned || !bytes.Equal(seen.body, p.body) {
			t.Errorf("%s: payload %q, body %d bytes", p.method, seen.res.PayloadHash, len(seen.body))
		}
	}
}

// replay sends a presigned request as its holder would.
func replay(
	ctx context.Context, t *testing.T, srv *s3Server, method, url string, header http.Header, body []byte,
) s3Seen {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range header {
		if !strings.EqualFold(k, "Host") {
			req.Header[k] = vs
		}
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close() //nolint:errcheck // test
	return srv.last(t)
}

// The session policy kind-aws's agent writes for an association granted read
// on the bucket logs, and the base policy every session names (pol).
const (
	readLogsPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` +
		`"Action":["s3:GetObject*","s3:ListBucket*"],"Resource":["arn:aws:s3:::logs","arn:aws:s3:::logs/*"]}]}`
	basePolicyName = "kind-aws-pod-identity"
	basePolicy     = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],` +
		`"Resource":["arn:aws:s3:::*","arn:aws:s3:::*/*"]}]}`
)

// s3SessionClaims are a pod's session claims as kind-aws mints them, with the
// session policy spol.
func s3SessionClaims(exp time.Time, spol string) map[string]any {
	c := sessionClaims(exp)
	c["principal"] = "arn:aws:sts::111122223333:assumed-role/api/eks-dev-api-s1"
	c["assumed"] = c["principal"]
	c["pol"] = []string{basePolicyName}
	c["spol"] = spol
	c["iat"] = exp.Add(-time.Hour).Unix()
	c["typ"] = "session"
	return c
}

// TestS3SessionClaims: a session credential, verified through the session
// key with no store at all, as an S3 gateway holds none, carries its claims on
// the result, and they authorize as SeaweedFS did: the base policy allows
// every S3 action, the session policy narrows it to reading logs.
func TestS3SessionClaims(t *testing.T) {
	t.Parallel()
	key, k := sessionKey(t)
	now := time.Now().UTC().Truncate(time.Second)
	tok := sessionToken(t, key, s3SessionClaims(now.Add(time.Hour), readLogsPolicy))
	ak, secret := k.SessionCredentials("s1")
	srv := newS3Server(t, false, nil, k)
	c := s3Client(srv, ak, secret, tok, aws.RequestChecksumCalculationWhenRequired)
	if _, err := c.PutObject(context.Background(), &s3.PutObjectInput{
		Bucket: aws.String("logs"), Key: aws.String("a"), Body: strings.NewReader("x"),
	}); err != nil {
		t.Fatalf("PutObject: %v (%v)", err, srv.last(t).err)
	}
	s := srv.last(t).res.Session
	switch {
	case s == nil:
		t.Fatal("no session claims on the result")
	case s.Role != "arn:aws:iam::111122223333:role/api",
		s.Principal != "arn:aws:sts::111122223333:assumed-role/api/eks-dev-api-s1",
		s.Service != "app.api", s.SessionPolicy != readLogsPolicy,
		len(s.Policies) != 1 || s.Policies[0] != basePolicyName,
		!s.Expires.Equal(now.Add(time.Hour)), !s.IssuedAt.Equal(now):
		t.Fatalf("claims %+v", s)
	}

	base, err := policy.ParseDocument([]byte(basePolicy))
	if err != nil {
		t.Fatal(err)
	}
	spol, err := policy.ParseDocument([]byte(s.SessionPolicy))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		action, resource string
		want             policy.Decision
	}{
		{"s3:GetObject", policy.S3Resource("logs", "a"), policy.Allow},
		{"s3:ListBucket", policy.S3Resource("logs", ""), policy.Allow},
		{"s3:PutObject", policy.S3Resource("logs", "a"), policy.ImplicitDeny},
		{"s3:GetObject", policy.S3Resource("data", "a"), policy.ImplicitDeny},
	} {
		got := policy.Authorize(tc.action, tc.resource, []*policy.Document{base}, []*policy.Document{spol})
		if got != tc.want {
			t.Errorf("%s on %s = %s, want %s", tc.action, tc.resource, got, tc.want)
		}
	}
}

// TestS3SessionWithTheWrongKeyIsRefused: a session token signed with another
// key resolves to no credential, though its access key and secret are the
// ones the token's session id derives under that key.
func TestS3SessionWithTheWrongKeyIsRefused(t *testing.T) {
	t.Parallel()
	_, k := sessionKey(t)
	other := []byte(strings.Repeat("o", 32))
	ok, err := verify.NewSessionKey(other, "kind-aws")
	if err != nil {
		t.Fatal(err)
	}
	tok := sessionToken(t, other, s3SessionClaims(time.Now().Add(time.Hour), readLogsPolicy))
	ak, secret := ok.SessionCredentials("s1")
	srv := newS3Server(t, false, nil, k)
	c := s3Client(srv, ak, secret, tok, aws.RequestChecksumCalculationWhenRequired)
	_, _ = c.PutObject(context.Background(), &s3.PutObjectInput{ //nolint:errcheck // the server's view is checked
		Bucket: aws.String("logs"), Key: aws.String("a"), Body: strings.NewReader("x"),
	})
	if err := srv.last(t).err; !errors.Is(err, verify.ErrUnknownKey) {
		t.Fatalf("err = %v, want ErrUnknownKey", err)
	}
}

// signedPut is a PUT signed by the SDK's v4 signer as the S3 client signs
// one (the path encoded once), with x-amz-content-sha256 payloadHash.
func signedPut(t *testing.T, url string, body []byte, payloadHash string, now time.Time) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, url+"/bucket/"+escapeKey(s3Key),
		bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	s := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if err := s.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: testAccessKey, SecretAccessKey: testSecretKey},
		req, payloadHash, "s3", testRegion, now); err != nil {
		t.Fatal(err)
	}
	return req
}

func hexSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// flipByte is b with one byte changed at i.
func flipByte(b []byte, i int) []byte {
	out := bytes.Clone(b)
	out[i] ^= 0x01
	return out
}

// TestS3Refusals: each way an S3 request can be wrong is refused, by the
// signature check or, for what only the body shows, at the end of the body,
// with the error a gateway maps to S3's code. Each case is a request that
// verifies untampered (the "untampered" rows), so a refusal is the tamper's.
func TestS3Refusals(t *testing.T) {
	t.Parallel()
	payload := s3Payload()
	cases := []struct {
		build func(t *testing.T, srv *s3Server) s3Seen
		want  error
		name  string
		body  bool // the refusal comes from reading the body
	}{
		{name: "untampered hex", build: func(t *testing.T, srv *s3Server) s3Seen {
			t.Helper()
			return send(t, srv, signedPut(t, srv.URL, payload, hexSHA(payload), time.Now()), payload)
		}},
		{name: "tampered signature", want: verify.ErrBadSignature, build: func(t *testing.T, srv *s3Server) s3Seen {
			t.Helper()
			req := signedPut(t, srv.URL, payload, hexSHA(payload), time.Now())
			auth := req.Header.Get("Authorization")
			last := "0"
			if strings.HasSuffix(auth, "0") {
				last = "1"
			}
			req.Header.Set("Authorization", auth[:len(auth)-1]+last)
			return send(t, srv, req, payload)
		}},
		{
			name: "tampered body", want: verify.ErrContentSHA256Mismatch, body: true,
			build: func(t *testing.T, srv *s3Server) s3Seen {
				t.Helper()
				return send(t, srv, signedPut(t, srv.URL, payload, hexSHA(payload), time.Now()), flipByte(payload, 100))
			},
		},
		{
			name: "an unsigned x-amz header", want: verify.ErrIncompleteSignature,
			build: func(t *testing.T, srv *s3Server) s3Seen {
				t.Helper()
				req := signedPut(t, srv.URL, payload, hexSHA(payload), time.Now())
				req.Header.Set("X-Amz-Copy-Source", "/other/secret")
				return send(t, srv, req, payload)
			},
		},
		{name: "signed an hour ago", want: verify.ErrExpired, build: func(t *testing.T, srv *s3Server) s3Seen {
			t.Helper()
			return send(t, srv, signedPut(t, srv.URL, payload, hexSHA(payload), time.Now().Add(-time.Hour)), payload)
		}},
		{name: "untampered streaming", build: func(t *testing.T, srv *s3Server) s3Seen {
			t.Helper()
			req, enc := minioStreamingRequest(t, srv.URL, payload, false, time.Now().UTC())
			return send(t, srv, req, enc)
		}},
		{
			name: "tampered chunk data", want: verify.ErrBadSignature, body: true,
			build: func(t *testing.T, srv *s3Server) s3Seen {
				t.Helper()
				req, enc := minioStreamingRequest(t, srv.URL, payload, false, time.Now().UTC())
				return send(t, srv, req, flipByte(enc, 70000)) // inside the second chunk
			},
		},
		{
			name: "tampered chunk signature", want: verify.ErrBadSignature, body: true,
			build: func(t *testing.T, srv *s3Server) s3Seen {
				t.Helper()
				req, enc := minioStreamingRequest(t, srv.URL, payload, false, time.Now().UTC())
				i := bytes.Index(enc, []byte("chunk-signature=")) + len("chunk-signature=")
				enc[i] = map[bool]byte{true: 'a', false: 'b'}[enc[i] != 'a']
				return send(t, srv, req, enc)
			},
		},
		{
			name: "reordered chunks", want: verify.ErrBadSignature, body: true,
			build: func(t *testing.T, srv *s3Server) s3Seen {
				t.Helper()
				req, enc := minioStreamingRequest(t, srv.URL, payload, false, time.Now().UTC())
				// The first chunk, header, data and CRLF, ends where the second's
				// header begins; both are full 64 KiB chunks of different data.
				size := bytes.Index(enc, []byte("\r\n10000;")) + 2
				if size < 2 || !bytes.HasPrefix(enc[size:], []byte("10000;")) {
					t.Fatal("want two full chunks to swap")
				}
				swapped := slices.Concat(enc[size:2*size], enc[:size], enc[2*size:])
				return send(t, srv, req, swapped)
			},
		},
		{
			name: "truncated stream", want: verify.ErrMalformed, body: true,
			build: func(t *testing.T, srv *s3Server) s3Seen {
				t.Helper()
				req, enc := minioStreamingRequest(t, srv.URL, payload, false, time.Now().UTC())
				return send(t, srv, req, enc[:len(enc)-90])
			},
		},
		{
			name: "tampered signed trailer", want: verify.ErrBadSignature, body: true,
			build: func(t *testing.T, srv *s3Server) s3Seen {
				t.Helper()
				req, enc := minioStreamingRequest(t, srv.URL, payload, true, time.Now().UTC())
				i := bytes.Index(enc, []byte("x-amz-checksum-crc32c:")) + len("x-amz-checksum-crc32c:")
				return send(t, srv, req, flipByte(enc, i))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newS3Server(t, false, s3Store(), nil)
			seen := tc.build(t, srv)
			got := seen.err
			if tc.body {
				if seen.err != nil {
					t.Fatalf("refused before the body (%v); the tamper is only in the body", seen.err)
				}
				got = seen.bodyErr
			}
			switch {
			case tc.want == nil && (seen.err != nil || seen.bodyErr != nil):
				t.Fatalf("verify: %v; body: %v", seen.err, seen.bodyErr)
			case tc.want == nil && !bytes.Equal(seen.body, payload):
				t.Fatalf("body %d bytes, want %d", len(seen.body), len(payload))
			case !errors.Is(got, tc.want):
				t.Fatalf("err = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestS3PresignedRefusals: a presigned URL past its X-Amz-Expires, one
// claiming a lifetime past seven days, one replayed for another key, one
// scoped to another region, are each refused.
func TestS3PresignedRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		edit   func(srv *s3Server, url string) string
		want   error
		name   string
		region string
	}{
		{name: "untampered"},
		{name: "expired", want: verify.ErrExpired, edit: func(srv *s3Server, url string) string {
			srv.now = func() time.Time { return time.Now().Add(16 * time.Minute) }
			return url
		}},
		{name: "longer than seven days", want: verify.ErrMalformed, edit: func(_ *s3Server, url string) string {
			return strings.Replace(url, "X-Amz-Expires=900", "X-Amz-Expires=604801", 1)
		}},
		// Converted to a Duration before the cap, these wrapped: the first
		// negative (ErrExpired), the second small enough to pass (#133).
		{name: "expires wraps negative", want: verify.ErrMalformed, edit: func(_ *s3Server, url string) string {
			return strings.Replace(url, "X-Amz-Expires=900", "X-Amz-Expires=9223372037", 1)
		}},
		{name: "expires wraps small", want: verify.ErrMalformed, edit: func(_ *s3Server, url string) string {
			return strings.Replace(url, "X-Amz-Expires=900", "X-Amz-Expires=18446744074", 1)
		}},
		{name: "no expires", want: verify.ErrMalformed, edit: func(_ *s3Server, url string) string {
			return strings.Replace(url, "X-Amz-Expires=900&", "", 1)
		}},
		{name: "another key", want: verify.ErrBadSignature, edit: func(_ *s3Server, url string) string {
			return strings.Replace(url, "/bucket/a?", "/bucket/b?", 1)
		}},
		{name: "another region", want: verify.ErrWrongScope, region: "eu-west-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newS3Server(t, false, s3Store(), nil)
			region := testRegion
			if tc.region != "" {
				region = tc.region
			}
			pc := s3.NewPresignClient(s3.New(s3.Options{
				Region:       region,
				Credentials:  credentials.NewStaticCredentialsProvider(testAccessKey, testSecretKey, ""),
				BaseEndpoint: aws.String(srv.URL), UsePathStyle: true,
			}))
			p, err := pc.PresignGetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("bucket"), Key: aws.String("a")},
				s3.WithPresignExpires(15*time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			url := p.URL
			if tc.edit != nil {
				url = tc.edit(srv, url)
			}
			if !strings.Contains(p.URL, "X-Amz-Expires=900") {
				t.Fatalf("presigned URL %s has no X-Amz-Expires=900 to edit", p.URL)
			}
			seen := replay(ctx, t, srv, p.Method, url, p.SignedHeader, nil)
			if !errors.Is(seen.err, tc.want) && (tc.want != nil || seen.err != nil) {
				t.Fatalf("err = %v, want %v", seen.err, tc.want)
			}
		})
	}
}

// TestS3StreamingAWSExample is AWS's own worked example of a
// STREAMING-AWS4-HMAC-SHA256-PAYLOAD upload ("Signature Calculations for the
// Authorization Header: Transferring Payload in Multiple Chunks", in the S3
// API reference): 66560 bytes of "a" in a 64 KiB chunk and a 1 KiB chunk,
// with the seed and chunk signatures AWS publishes. A changed signature here
// is a finding, not a fix.
func TestS3StreamingAWSExample(t *testing.T) {
	t.Parallel()
	const (
		ak     = "AKIAIOSFODNN7EXAMPLE"                     // gitleaks:allow (AWS's published example)
		secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" // gitleaks:allow (AWS's published example)
		seed   = "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9"
		sig1   = "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648"
		sig2   = "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497"
		sig3   = "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9"
	)
	var body bytes.Buffer
	body.WriteString("10000;chunk-signature=" + sig1 + "\r\n")
	body.Write(bytes.Repeat([]byte("a"), 65536))
	body.WriteString("\r\n400;chunk-signature=" + sig2 + "\r\n")
	body.Write(bytes.Repeat([]byte("a"), 1024))
	body.WriteString("\r\n0;chunk-signature=" + sig3 + "\r\n\r\n")
	if body.Len() != 66824 {
		t.Fatalf("encoded body is %d bytes, AWS's example is 66824", body.Len())
	}

	r := httptest.NewRequest(http.MethodPut, "http://s3.amazonaws.com/examplebucket/chunkObject.txt",
		bytes.NewReader(body.Bytes()))
	for k, v := range map[string]string{
		"Content-Encoding":             "aws-chunked",
		"Content-Length":               "66824",
		"X-Amz-Content-Sha256":         verify.PayloadStreaming,
		"X-Amz-Date":                   "20130524T000000Z",
		"X-Amz-Decoded-Content-Length": "66560",
		"X-Amz-Storage-Class":          "REDUCED_REDUNDANCY",
		"Authorization": "AWS4-HMAC-SHA256 Credential=" + ak + "/20130524/us-east-1/s3/aws4_request," +
			"SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;" +
			"x-amz-decoded-content-length;x-amz-storage-class,Signature=" + seed,
	} {
		r.Header.Set(k, v)
	}
	store := verify.NewStore()
	store.Add(verify.Principal{AccessKeyID: ak, SecretKey: secret, ARN: "arn:aws:iam::111122223333:user/example"})
	res, err := verify.S3Request(r, s3Exp, store, nil, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("the seed signature: %v", err)
	}
	got, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("the chunk signatures: %v", err)
	}
	if !bytes.Equal(got, bytes.Repeat([]byte("a"), 66560)) {
		t.Fatalf("decoded %d bytes", len(got))
	}
}
