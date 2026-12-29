// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify_test

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // Content-MD5 is MD5 by definition
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/minio/minio-go/v7/pkg/signer"

	"github.com/blairham/localiam/verify"
)

// fuzzTime is when every fuzz base request was signed, and the time it is
// verified at.
var fuzzTime = time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)

const fuzzURL = "http://s3.test/bucket/key"

// chunkedBase is a signed aws-chunked request whose body a fuzzer rewrites:
// its headers stay, so the header signature always verifies and every input
// reaches the chunk decoder.
type chunkedBase struct {
	header  http.Header
	payload []byte
	body    []byte
	signed  bool
}

// minioBase is a request minio-go's streaming signer signed at fuzzTime.
func minioBase(tb testing.TB, payload []byte, trailer bool) chunkedBase {
	tb.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, fuzzURL,
		io.NopCloser(bytes.NewReader(payload)))
	if err != nil {
		tb.Fatal(err)
	}
	req.ContentLength = int64(len(payload))
	if trailer {
		req.Trailer = http.Header{"X-Amz-Checksum-Crc32": {crc32B64(payload)}}
	}
	req = signer.StreamingSignV4(req, testAccessKey, testSecretKey, "", testRegion, int64(len(payload)), fuzzTime,
		&sha256Hasher{sha256.New()})
	body, err := io.ReadAll(req.Body)
	if err != nil {
		tb.Fatal(err)
	}
	return chunkedBase{header: req.Header, payload: payload, body: body, signed: true}
}

// unsignedTrailerHeader is the header of a STREAMING-UNSIGNED-PAYLOAD-TRAILER
// PUT declaring trailer and decodedLen, signed by the SDK's v4 signer at
// fuzzTime as its S3 client signs one.
func unsignedTrailerHeader(tb testing.TB, trailer string, decodedLen int) http.Header {
	tb.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, fuzzURL, http.NoBody)
	if err != nil {
		tb.Fatal(err)
	}
	req.Header.Set("Content-Encoding", "aws-chunked")
	req.Header.Set("X-Amz-Content-Sha256", verify.PayloadStreamingUnsignedTrailer)
	req.Header.Set("X-Amz-Trailer", trailer)
	req.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(decodedLen))
	s := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if err := s.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: testAccessKey, SecretAccessKey: testSecretKey},
		req, verify.PayloadStreamingUnsignedTrailer, "s3", testRegion, fuzzTime); err != nil {
		tb.Fatal(err)
	}
	return req.Header
}

// unsignedChunked frames payload as the SDK's aws-chunked encoder does: one
// unsigned chunk, the final chunk, and the trailer.
func unsignedChunked(payload []byte, trailer string) []byte {
	var b bytes.Buffer
	if len(payload) > 0 {
		fmt.Fprintf(&b, "%x\r\n%s\r\n", len(payload), payload)
	}
	b.WriteString("0\r\n" + trailer + "\r\n\r\n")
	return b.Bytes()
}

func crc32B64(b []byte) string {
	var sum [4]byte
	binary.BigEndian.PutUint32(sum[:], crc32.ChecksumIEEE(b))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// verifyBody verifies a request with header and body as S3's at fuzzTime and
// reads its body through.
func verifyBody(tb testing.TB, header http.Header, body []byte) (verify.S3Result, []byte, error) {
	tb.Helper()
	r := httptest.NewRequest(http.MethodPut, fuzzURL, bytes.NewReader(body))
	r.Header = header.Clone()
	res, err := verify.S3Request(r, s3Exp, s3Store(), nil, fuzzTime)
	if err != nil {
		tb.Fatalf("the base request's header no longer verifies: %v", err)
	}
	got, err := io.ReadAll(res.Body)
	return res, got, err
}

// FuzzS3ChunkedBody: no aws-chunked body panics the decoder, and a body it
// accepts is one the signatures vouch for. In a signed mode that is exactly
// the payload signed, since each chunk's data is under its signature; in the
// unsigned trailer mode it is a payload whose CRC32 is the trailer's.
func FuzzS3ChunkedBody(f *testing.F) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 4200) // two chunks
	bases := []chunkedBase{
		minioBase(f, payload, false),
		minioBase(f, payload, true),
		{
			header:  unsignedTrailerHeader(f, "x-amz-checksum-crc32", len(payload)),
			payload: payload,
			body:    unsignedChunked(payload, "x-amz-checksum-crc32:"+crc32B64(payload)),
		},
	}
	for i, b := range bases {
		f.Add(uint8(i), b.body)
		f.Add(uint8(i), b.body[:len(b.body)/2])
		f.Add(uint8(i), []byte("0\r\n\r\n"))
		// One byte past maxSignedChunk: ffffffffffffffff overflowed ParseInt
		// and never reached the limit.
		f.Add(uint8(i), []byte("1000001;chunk-signature=00\r\n"))
	}
	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		base := bases[int(which)%len(bases)]
		res, got, err := verifyBody(t, base.header, body)
		if err != nil {
			return
		}
		switch {
		case base.signed && !bytes.Equal(got, base.payload):
			t.Fatalf("accepted %d bytes that are not the %d signed", len(got), len(base.payload))
		case !base.signed && res.Trailer.Get("x-amz-checksum-crc32") != crc32B64(got):
			t.Fatalf("accepted a body whose CRC32 is not its trailer's %v", res.Trailer)
		}
	})
}

// TestS3BodyRefusals: what only a body can get wrong, each caught at its end
// with the error S3 answers it with, beside the same request untampered.
func TestS3BodyRefusals(t *testing.T) {
	t.Parallel()
	check := []byte("123456789")
	// The published check values of each CRC for "123456789", big-endian.
	crc32c := base64.StdEncoding.EncodeToString([]byte{0xe3, 0x06, 0x92, 0x83})
	crc64nvme := base64.StdEncoding.EncodeToString([]byte{0xae, 0x8b, 0x14, 0x86, 0x0a, 0x79, 0x98, 0x88})
	md5sum := md5.Sum(check) //nolint:gosec // see import

	for _, tc := range []struct {
		want    error
		header  http.Header
		name    string
		body    []byte
		payload []byte
	}{
		{
			name:   "crc32c check value",
			header: unsignedTrailerHeader(t, "x-amz-checksum-crc32c", len(check)),
			body:   unsignedChunked(check, "x-amz-checksum-crc32c:"+crc32c), payload: check,
		},
		{
			name:   "crc64nvme check value",
			header: unsignedTrailerHeader(t, "x-amz-checksum-crc64nvme", len(check)),
			body:   unsignedChunked(check, "x-amz-checksum-crc64nvme:"+crc64nvme), payload: check,
		},
		{
			name: "tampered unsigned trailer", want: verify.ErrBadDigest,
			header: unsignedTrailerHeader(t, "x-amz-checksum-crc64nvme", len(check)),
			body:   unsignedChunked([]byte("123456780"), "x-amz-checksum-crc64nvme:"+crc64nvme),
		},
		{
			name: "an undeclared trailer", want: verify.ErrMalformed,
			header: unsignedTrailerHeader(t, "x-amz-checksum-crc32c", len(check)),
			body:   unsignedChunked(check, "x-amz-checksum-crc32c:"+crc32c+"\r\nx-amz-checksum-sha1:AAAA"),
		},
		{
			name: "a declared trailer missing", want: verify.ErrMalformed,
			header: unsignedTrailerHeader(t, "x-amz-checksum-crc32c", len(check)),
			body:   []byte("9\r\n123456789\r\n0\r\n\r\n"),
		},
		{
			name: "longer than declared", want: verify.ErrIncompleteBody,
			header: unsignedTrailerHeader(t, "x-amz-checksum-crc32c", len(check)-1),
			body:   unsignedChunked(check, "x-amz-checksum-crc32c:"+crc32c),
		},
		{
			name:   "content-md5 and a checksum header",
			header: signedHeader(t, check, "Content-Md5", base64.StdEncoding.EncodeToString(md5sum[:])),
			body:   check, payload: check,
		},
		{
			name: "tampered content-md5", want: verify.ErrBadDigest,
			header: signedHeader(t, check, "Content-Md5", base64.StdEncoding.EncodeToString(md5sum[1:])),
			body:   check,
		},
		{
			name: "tampered checksum header", want: verify.ErrBadDigest,
			header: signedHeader(t, check, "X-Amz-Checksum-Crc32c", crc64nvme),
			body:   check,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, got, err := verifyBody(t, tc.header, tc.body)
			switch {
			case !errors.Is(err, tc.want):
				t.Fatalf("err = %v, want %v", err, tc.want)
			case tc.want == nil && !bytes.Equal(got, tc.payload):
				t.Fatalf("body %q, want %q", got, tc.payload)
			}
		})
	}
}

// signedHeader is the header of an UNSIGNED-PAYLOAD PUT of body carrying name:
// value and the body's correct CRC32C, signed at fuzzTime.
func signedHeader(t *testing.T, body []byte, name, value string) http.Header {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, fuzzURL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Content-Sha256", verify.PayloadUnsigned)
	req.Header.Set("X-Amz-Checksum-Crc32c", base64.StdEncoding.EncodeToString(
		binary.BigEndian.AppendUint32(nil, crc32.Checksum(body, crc32.MakeTable(crc32.Castagnoli))),
	))
	req.Header.Set(name, value)
	s := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if err := s.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: testAccessKey, SecretAccessKey: testSecretKey},
		req, verify.PayloadUnsigned, "s3", testRegion, fuzzTime); err != nil {
		t.Fatal(err)
	}
	return req.Header
}
