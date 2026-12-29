// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/blairham/localiam/verify"
)

// TestS3ChunkedFramingLimits: each limit on aws-chunked framing stops the
// input only it stops, with its own message. Each input is otherwise one the
// decoder accepts (or, for the chunk size, refuses only later and for another
// reason), so with the limit gone the test fails: none of the three had a
// test, and all three disabled at once left every test passing (#121).
func TestS3ChunkedFramingLimits(t *testing.T) {
	t.Parallel()
	check := []byte("123456789")
	trailer := "x-amz-checksum-crc32:" + crc32B64(check)
	signed := minioBase(t, check, false)
	for _, tc := range []struct {
		header http.Header
		name   string
		want   string
		body   []byte
	}{
		{
			// Past the limit by one byte: without it, the decoder allocates
			// 16 MiB and then finds the body short, a different refusal.
			name: "a signed chunk over 16 MiB", header: signed.header,
			body: []byte(fmt.Sprintf("1000001;chunk-signature=%s\r\n", strings.Repeat("0", 64))),
			want: "is 16777217 bytes, more than 16777216",
		},
		{
			// Blank lines are skipped, so this trailer is well formed.
			name:   "a trailer over 16 KiB",
			header: unsignedTrailerHeader(t, "x-amz-checksum-crc32", len(check)),
			body:   unsignedChunked(check, trailer+strings.Repeat("\r\n", 8<<10)),
			want:   "trailer longer than 16384 bytes",
		},
		{
			// An unsigned chunk's extension is not read, so only the length
			// of the line is wrong.
			name:   "a chunk header over 4 KiB",
			header: unsignedTrailerHeader(t, "x-amz-checksum-crc32", len(check)),
			body: []byte("9;" + strings.Repeat("x", 4<<10) + "\r\n123456789\r\n0\r\n" +
				trailer + "\r\n\r\n"),
			want: "chunk header longer than 4096 bytes",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := verifyBody(t, tc.header, tc.body)
			if !errors.Is(err, verify.ErrMalformed) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want ErrMalformed: ...%s", err, tc.want)
			}
		})
	}
}

// TestS3ExactLengthReadGetsTheVerdict: a gateway that reads exactly the
// declared length (io.ReadFull) gets the body's verdict with its last byte.
// It came only in place of io.EOF, which such a read never asks for, so a
// tampered hex-SHA body from a source that returns its last bytes without
// io.EOF (a bytes.Reader; HTTP/2's body) was accepted, and in the aws-chunked
// modes the final chunk and trailer were never read (#122).
func TestS3ExactLengthReadGetsTheVerdict(t *testing.T) {
	t.Parallel()
	payload := s3Payload()
	check := []byte("123456789")
	withTrailer := minioBase(t, payload, true)
	hexTarget := "http://s3.test/bucket/" + escapeKey(s3Key)
	i := bytes.Index(withTrailer.body, []byte("x-amz-checksum-crc32:")) + len("x-amz-checksum-crc32:")
	for _, tc := range []struct {
		want   error
		header http.Header
		name   string
		target string // fuzzURL when empty
		body   []byte
		length int
	}{
		{
			name:   "hex sha256",
			header: signedPut(t, "http://s3.test", payload, hexSHA(payload), fuzzTime).Header,
			body:   payload, length: len(payload), target: hexTarget,
		},
		{
			name: "tampered hex sha256", want: verify.ErrContentSHA256Mismatch,
			header: signedPut(t, "http://s3.test", payload, hexSHA(payload), fuzzTime).Header,
			body:   flipByte(payload, 100), length: len(payload), target: hexTarget,
		},
		{
			name: "tampered unsigned trailer", want: verify.ErrBadDigest,
			header: unsignedTrailerHeader(t, "x-amz-checksum-crc32", len(check)),
			body:   unsignedChunked(check, "x-amz-checksum-crc32:"+crc32B64([]byte("x"))), length: len(check),
		},
		{
			name: "tampered signed trailer", want: verify.ErrBadSignature,
			header: withTrailer.header, body: flipByte(withTrailer.body, i), length: len(payload),
		},
		{
			name:   "signed trailer",
			header: withTrailer.header, body: withTrailer.body, length: len(payload),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target := tc.target
			if target == "" {
				target = fuzzURL
			}
			r := httptest.NewRequest(http.MethodPut, target, bytes.NewReader(tc.body))
			r.Header = tc.header.Clone()
			// Where a server puts it; the SDK signs it.
			r.Header.Set("Content-Length", strconv.Itoa(len(tc.body)))
			res, err := verify.S3Request(r, s3Exp, s3Store(), nil, fuzzTime)
			if err != nil {
				t.Fatalf("the request does not verify: %v", err)
			}
			_, err = io.ReadFull(res.Body, make([]byte, tc.length))
			if !errors.Is(err, tc.want) {
				t.Fatalf("io.ReadFull: err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestS3ExactLengthReadOverEachTransport is the same over a real server, on
// HTTP/1.1 and on HTTP/2, where the body returns its last bytes without
// io.EOF: a one-byte tamper read with io.ReadFull is refused on both.
func TestS3ExactLengthReadOverEachTransport(t *testing.T) {
	t.Parallel()
	payload := s3Payload()
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%v", h2), func(t *testing.T) {
			t.Parallel()
			var (
				mu    sync.Mutex
				proto int
				got   error
			)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				res, err := verify.S3Request(r, s3Exp, s3Store(), nil, time.Now())
				if err == nil {
					_, err = io.ReadFull(res.Body, make([]byte, r.ContentLength))
				}
				mu.Lock()
				proto, got = r.ProtoMajor, err
				mu.Unlock()
			}))
			srv.EnableHTTP2 = h2
			srv.StartTLS()
			t.Cleanup(srv.Close)
			req := signedPut(t, srv.URL, payload, hexSHA(payload), time.Now())
			req.Body = io.NopCloser(bytes.NewReader(flipByte(payload, 100)))
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close() //nolint:errcheck // test
			mu.Lock()
			defer mu.Unlock()
			if want := map[bool]int{false: 1, true: 2}[h2]; proto != want {
				t.Fatalf("served over HTTP/%d, want HTTP/%d", proto, want)
			}
			if !errors.Is(got, verify.ErrContentSHA256Mismatch) {
				t.Fatalf("io.ReadFull: err = %v, want ErrContentSHA256Mismatch", got)
			}
		})
	}
}

// TestS3ChecksumHeadersOnEveryBody: an x-amz-checksum-* header is checked
// against the body on every request that carries one, not only on PUT, so a
// DeleteObjects whose body does not match it is refused (#136). On
// CompleteMultipartUpload it is the whole object's, and is not checked
// against the body.
func TestS3ChecksumHeadersOnEveryBody(t *testing.T) {
	t.Parallel()
	body := []byte(`<Delete><Object><Key>a</Key></Object></Delete>`)
	right, wrong := crc32B64(body), crc32B64([]byte("x"))
	for _, tc := range []struct {
		want   error
		name   string
		method string
		target string
		sum    string
	}{
		{name: "DeleteObjects", method: http.MethodPost, target: "/bucket?delete", sum: right},
		{
			name: "DeleteObjects tampered", method: http.MethodPost, target: "/bucket?delete", sum: wrong,
			want: verify.ErrBadDigest,
		},
		{
			name: "PutObjectTagging tampered", method: http.MethodPut, target: "/bucket/a?tagging", sum: wrong,
			want: verify.ErrBadDigest,
		},
		{name: "CompleteMultipartUpload", method: http.MethodPost, target: "/bucket/a?uploadId=u1", sum: wrong},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, err := http.NewRequestWithContext(context.Background(), tc.method, "http://s3.test"+tc.target,
				http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Amz-Content-Sha256", verify.PayloadUnsigned)
			req.Header.Set("X-Amz-Checksum-Crc32", tc.sum)
			s := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
			if err = s.SignHTTP(context.Background(),
				aws.Credentials{AccessKeyID: testAccessKey, SecretAccessKey: testSecretKey},
				req, verify.PayloadUnsigned, "s3", testRegion, fuzzTime); err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(tc.method, "http://s3.test"+tc.target, bytes.NewReader(body))
			r.Header = req.Header.Clone()
			res, err := verify.S3Request(r, s3Exp, s3Store(), nil, fuzzTime)
			if err != nil {
				t.Fatalf("the request does not verify: %v", err)
			}
			if _, err := io.ReadAll(res.Body); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
