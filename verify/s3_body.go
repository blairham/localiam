// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/md5"  //nolint:gosec // Content-MD5 is MD5 by definition; it is checked, never trusted
	"crypto/sha1" //nolint:gosec // x-amz-checksum-sha1 is SHA-1 by definition
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// The body of an S3 request is checked as it is read: S3Result.Body hashes
// what passes through and decides at the end. Nothing here buffers a whole
// body; a signed chunk is held until its signature verifies, and no longer.

// Limits on aws-chunked framing. They bound what one request can make the
// decoder hold, and sit far above anything a client sends: the SDKs and
// minio-go write 64 KiB chunks and a trailer of one checksum.
const (
	maxChunkLine   = 4 << 10
	maxSignedChunk = 16 << 20
	maxTrailer     = 16 << 10
)

// The string-to-sign headers of the chained signatures.
const (
	chunkAlgorithm   = "AWS4-HMAC-SHA256-PAYLOAD"
	trailerAlgorithm = "AWS4-HMAC-SHA256-TRAILER"
	trailerSigName   = "x-amz-trailer-signature"
)

// checksumHeaders are the x-amz-checksum-* names S3 checks a body against,
// each with the hash it names. The value is base64 of the digest, big-endian
// for the CRCs, as hash.Hash.Sum writes it.
var checksumHeaders = map[string]func() hash.Hash{
	"x-amz-checksum-crc32":     func() hash.Hash { return crc32.NewIEEE() },
	"x-amz-checksum-crc32c":    func() hash.Hash { return crc32.New(crc32.MakeTable(crc32.Castagnoli)) },
	"x-amz-checksum-crc64nvme": func() hash.Hash { return crc64.New(crc64NVME) },
	"x-amz-checksum-sha1":      sha1.New,
	"x-amz-checksum-sha256":    sha256.New,
}

// crc64NVME is CRC-64/NVME's table: the reflected polynomial
// 0x9a6c9329ac4bc9b5, which with hash/crc64's inverted start and end is the
// whole algorithm (check value 0xae8b14860a799888 for "123456789").
var crc64NVME = crc64.MakeTable(0x9a6c9329ac4bc9b5)

// chunkChain is what the chained chunk signatures of a header-signed
// request are made with: the request's derived key, date and scope, and the
// previous signature, the request's own (the seed) for the first chunk.
type chunkChain struct {
	date  string
	scope string
	prev  string
	key   []byte
}

// next is the signature a chunk whose payload hashes to sum must carry, after
// prev, under algorithm; for a data chunk sum follows the empty string's hash.
func (c *chunkChain) next(algorithm, sum string, chunk bool) string {
	parts := []string{algorithm, c.date, c.scope, c.prev}
	if chunk {
		parts = append(parts, emptyPayloadHash)
	}
	return hexHMAC(c.key, strings.Join(append(parts, sum), "\n"))
}

// attachBody sets res's Body to the request body, decoded and checked as its
// payload hash says. chain is nil for a presigned request, which has no
// streaming modes.
func (res *S3Result) attachBody(r *http.Request, chain *chunkChain) error {
	var src io.Reader = http.NoBody
	var closer io.Closer = http.NoBody
	if r.Body != nil {
		src, closer = r.Body, r.Body
	}
	res.Trailer = http.Header{}
	res.DecodedContentLength = -1
	b := &s3Body{src: src, closer: closer, want: -1, trailer: res.Trailer}

	switch {
	case strings.HasPrefix(res.PayloadHash, "STREAMING-"):
		if err := res.chunked(r, b, chain); err != nil {
			return err
		}
	default:
		if res.PayloadHash != PayloadUnsigned {
			b.sha = sha256.New()
			b.wantSHA = strings.ToLower(res.PayloadHash)
		}
		// The declared length, so the body knows its last byte when it
		// reads it and can give its verdict with it (see Read).
		if r.ContentLength >= 0 {
			b.want = r.ContentLength
		}
	}

	if v := r.Header.Get("Content-Md5"); v != "" {
		b.sums = append(b.sums, &checksum{name: "content-md5", h: md5.New(), want: v}) //nolint:gosec // see import
	}
	if !b.trailerSums && checksumsDescribeBody(r) {
		for name, h := range checksumHeaders {
			if v := r.Header.Get(name); v != "" {
				b.sums = append(b.sums, &checksum{name: name, h: h(), want: v})
			}
		}
	}
	res.Body = b
	return nil
}

// checksumsDescribeBody reports whether r's x-amz-checksum-* headers are the
// checksums of its body, as S3 checks them: on every request that carries a
// body (PutObject and UploadPart, but also DeleteObjects, PutObjectTagging
// and the other POSTs and PUTs of a document), except CompleteMultipartUpload,
// where they are the whole object's, and a copy, whose body is not the
// object's. In the trailer modes the checksum is the trailer's (attachBody).
// They were checked only on PUT, so a DeleteObjects whose body did not match
// its checksum header was accepted (#136).
func checksumsDescribeBody(r *http.Request) bool {
	switch {
	case r.Method == http.MethodGet, r.Method == http.MethodHead:
		return false
	case r.Header.Get("X-Amz-Copy-Source") != "":
		return false
	case r.Method == http.MethodPost && r.URL.Query().Has("uploadId"):
		return false
	}
	return true
}

// chunked makes b decode an aws-chunked body, checked against its declared
// length and, in the trailer modes, the checksums its trailer names.
func (res *S3Result) chunked(r *http.Request, b *s3Body, chain *chunkChain) error {
	if v := r.Header.Get("X-Amz-Decoded-Content-Length"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("%w: x-amz-decoded-content-length %q", ErrMalformed, v)
		}
		res.DecodedContentLength, b.want = n, n
	}
	cr := &chunkReader{
		br: bufio.NewReader(b.src), trailer: res.Trailer, withTrailer: res.PayloadHash != PayloadStreaming,
	}
	if res.PayloadHash != PayloadStreamingUnsignedTrailer {
		cr.chain = chain
	}
	if cr.withTrailer {
		names, err := declaredTrailers(r)
		if err != nil {
			return err
		}
		cr.declared = names
		for _, n := range names {
			b.sums = append(b.sums, &checksum{name: n, h: checksumHeaders[n](), trailer: true})
		}
		b.trailerSums = true
	}
	b.src = cr
	return nil
}

// declaredTrailers are the trailers x-amz-trailer names, each an
// x-amz-checksum-* header: S3 accepts no other trailer.
func declaredTrailers(r *http.Request) ([]string, error) {
	var names []string
	for _, v := range r.Header.Values("X-Amz-Trailer") {
		for n := range strings.SplitSeq(v, ",") {
			n = strings.ToLower(strings.TrimSpace(n))
			if n == "" {
				continue
			}
			if checksumHeaders[n] == nil {
				return nil, fmt.Errorf("%w: x-amz-trailer %q is not a checksum S3 accepts", ErrMalformed, n)
			}
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: a trailer payload with no x-amz-trailer", ErrMalformed)
	}
	return names, nil
}

// checksum is one digest a body must match: from a header (want), or from the
// trailer, read once the body has ended.
type checksum struct {
	h       hash.Hash
	name    string
	want    string
	trailer bool
}

// s3Body is S3Result.Body: the payload, hashed as it passes, judged at its
// end. err is sticky, so a body that failed keeps failing.
type s3Body struct {
	src     io.Reader
	closer  io.Closer
	sha     hash.Hash
	err     error
	trailer http.Header
	wantSHA string
	sums    []*checksum
	n       int64
	want    int64
	// trailerSums: the checksums come in the trailer, not the headers.
	trailerSums bool
}

func (b *s3Body) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	n, err := b.src.Read(p)
	if n > 0 {
		b.n += int64(n)
		if b.sha != nil {
			b.sha.Write(p[:n])
		}
		for _, s := range b.sums {
			s.h.Write(p[:n])
		}
		if b.want >= 0 && b.n > b.want {
			b.err = fmt.Errorf("%w: more than the %d bytes declared", ErrIncompleteBody, b.want)
			return 0, b.err
		}
		if err == nil && b.n == b.want {
			if err = b.drain(); !errors.Is(err, io.EOF) {
				b.err = err
				return 0, err
			}
		}
	}
	switch {
	case errors.Is(err, io.EOF):
		if ferr := b.finish(); ferr != nil {
			b.err = ferr
			return 0, ferr
		}
		b.err = io.EOF
	case err != nil:
		b.err = err
	}
	return n, err
}

// drain reads the source past the last declared byte, to its end, so the
// read that returns that byte returns the verdict with it: io.EOF, or the
// error finish gives. A reader that stops at exactly the declared length
// (io.ReadFull, io.CopyN, a LimitReader) never asks for the end, and the
// verdict was only ever returned in place of io.EOF, so over HTTP/2, whose
// body returns its last bytes without io.EOF, a tampered hex-SHA body read
// that way was accepted, and in the aws-chunked modes the final chunk, the
// trailer and its signature and checksums were never read (#122).
//
// Anything more than the declared length is ErrIncompleteBody. A source that
// keeps returning nothing and no error is io.ErrNoProgress, as bufio has it.
func (b *s3Body) drain() error {
	var one [1]byte
	for range 100 {
		n, err := b.src.Read(one[:])
		switch {
		case n > 0:
			return fmt.Errorf("%w: more than the %d bytes declared", ErrIncompleteBody, b.want)
		case err != nil:
			return err
		}
	}
	return io.ErrNoProgress
}

// finish judges the whole body once it has ended.
func (b *s3Body) finish() error {
	if b.want >= 0 && b.n != b.want {
		return fmt.Errorf("%w: %d bytes, %d declared", ErrIncompleteBody, b.n, b.want)
	}
	if b.sha != nil && hex.EncodeToString(b.sha.Sum(nil)) != b.wantSHA {
		return ErrContentSHA256Mismatch
	}
	for _, s := range b.sums {
		want := s.want
		if s.trailer {
			want = b.trailer.Get(s.name)
			if want == "" {
				return fmt.Errorf("%w: trailer %s was declared and not sent", ErrMalformed, s.name)
			}
		}
		if base64.StdEncoding.EncodeToString(s.h.Sum(nil)) != strings.TrimSpace(want) {
			return fmt.Errorf("%w: %s", ErrBadDigest, s.name)
		}
	}
	return nil
}

func (b *s3Body) Close() error { return b.closer.Close() }

// chunkReader decodes an aws-chunked body:
//
//	<hex size>;chunk-signature=<sig>\r\n<data>\r\n   signed chunks
//	<hex size>\r\n<data>\r\n                         unsigned chunks
//	... ending in a chunk of size 0, then, in the trailer modes,
//	x-amz-checksum-<alg>:<base64>\r\n...              trailers
//	x-amz-trailer-signature:<sig>\r\n\r\n              the signed modes only
//
// Each chunk signature chains from the previous one, the first from the
// request's; a signed chunk is returned only once its signature verifies.
// Unsigned chunks stream through.
//
// The trailer is read whole, line by line, blank lines skipped: minio-go ends
// each trailer line with a bare "\n" and then writes "\r\n" before the
// signature, where AWS's own examples and the AWS SDKs end each with "\r\n",
// and S3 accepts both. Its canonical form, which the trailer signature signs,
// is each "name:value\n" in the order sent.
type chunkReader struct {
	br          *bufio.Reader
	chain       *chunkChain // nil: the chunks are unsigned
	trailer     http.Header
	err         error
	chunk       []byte
	declared    []string
	off         int
	left        int64
	n           int
	withTrailer bool
	done        bool
}

func (c *chunkReader) Read(p []byte) (int, error) {
	for {
		switch {
		case c.err != nil:
			return 0, c.err
		case c.done:
			return 0, io.EOF
		case c.off < len(c.chunk):
			n := copy(p, c.chunk[c.off:])
			c.off += n
			return n, nil
		case c.left > 0:
			n, err := c.readUnsigned(p)
			c.err = err
			return n, err
		}
		if c.err = c.nextChunk(); c.err != nil {
			c.chunk = nil
		}
	}
}

// readUnsigned passes through what is left of an unsigned chunk.
func (c *chunkReader) readUnsigned(p []byte) (int, error) {
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.br.Read(p)
	c.left -= int64(n)
	if n == 0 && err != nil {
		return 0, framing("chunk %d ends early", c.n)
	}
	if c.left == 0 {
		if err := c.crlf(); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// nextChunk reads the next chunk header and, for a signed chunk, the chunk.
func (c *chunkReader) nextChunk() error {
	line, err := c.line()
	if err != nil {
		return err
	}
	c.n++
	sizeHex, ext, _ := strings.Cut(line, ";")
	size, err := strconv.ParseInt(strings.TrimSpace(sizeHex), 16, 64)
	if err != nil || size < 0 {
		return framing("chunk %d size %q", c.n, sizeHex)
	}
	if c.chain == nil {
		if size == 0 {
			return c.end()
		}
		c.left = size
		return nil
	}
	sig, ok := strings.CutPrefix(ext, "chunk-signature=")
	if !ok {
		return framing("chunk %d has no chunk-signature", c.n)
	}
	if size > maxSignedChunk {
		return framing("chunk %d is %d bytes, more than %d", c.n, size, maxSignedChunk)
	}
	if int64(cap(c.chunk)) < size {
		c.chunk = make([]byte, size)
	}
	c.chunk, c.off = c.chunk[:size], 0
	if _, err := io.ReadFull(c.br, c.chunk); err != nil {
		return framing("chunk %d ends early", c.n)
	}
	sum := sha256.Sum256(c.chunk)
	want := c.chain.next(chunkAlgorithm, hex.EncodeToString(sum[:]), true)
	if !hmac.Equal([]byte(want), []byte(strings.ToLower(strings.TrimSpace(sig)))) {
		c.chunk = nil
		return fmt.Errorf("%w: chunk %d", ErrBadSignature, c.n)
	}
	c.chain.prev = want
	if size == 0 {
		return c.end()
	}
	return c.crlf()
}

// end reads what follows the final chunk: the trailer, or nothing.
func (c *chunkReader) end() error {
	rest, err := io.ReadAll(io.LimitReader(c.br, maxTrailer+1))
	if err != nil {
		return framing("reading the trailer: %v", err)
	}
	if len(rest) > maxTrailer {
		return framing("trailer longer than %d bytes", maxTrailer)
	}
	if !c.withTrailer {
		if len(bytes.Trim(rest, "\r\n")) != 0 {
			return framing("%d bytes after the final chunk", len(rest))
		}
		c.done = true
		return nil
	}
	if err := c.parseTrailer(rest); err != nil {
		return err
	}
	c.done = true
	return nil
}

// parseTrailer reads the trailing headers and, for a signed body, checks the
// trailer signature, which must come last.
func (c *chunkReader) parseTrailer(rest []byte) error {
	var canonical strings.Builder
	var sig string
	for raw := range strings.SplitSeq(string(rest), "\n") {
		line := strings.TrimRight(raw, "\r")
		if line == "" {
			continue
		}
		if sig != "" {
			return framing("trailer continues after its signature")
		}
		name, value, ok := strings.Cut(line, ":")
		name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
		if !ok || name == "" {
			return framing("trailer line %q", line)
		}
		if name == trailerSigName {
			if c.chain == nil {
				return framing("an unsigned trailer carries a signature")
			}
			sig = value
			continue
		}
		if !contains(c.declared, name) {
			return framing("trailer %s was not declared in x-amz-trailer", name)
		}
		if c.trailer.Get(name) != "" {
			return framing("trailer %s sent twice", name)
		}
		c.trailer.Set(name, value)
		canonical.WriteString(name + ":" + value + "\n")
	}
	if c.chain == nil {
		return nil
	}
	if sig == "" {
		return fmt.Errorf("%w: the trailer is not signed", ErrBadSignature)
	}
	want := c.chain.next(trailerAlgorithm, hexSHA256(canonical.String()), false)
	if !hmac.Equal([]byte(want), []byte(strings.ToLower(sig))) {
		return fmt.Errorf("%w: trailer", ErrBadSignature)
	}
	return nil
}

// line reads one CRLF-terminated chunk header line, without its CRLF.
func (c *chunkReader) line() (string, error) {
	var b []byte
	for {
		frag, err := c.br.ReadSlice('\n')
		b = append(b, frag...)
		if len(b) > maxChunkLine {
			return "", framing("chunk header longer than %d bytes", maxChunkLine)
		}
		switch {
		case err == nil:
			s, ok := strings.CutSuffix(string(b), "\r\n")
			if !ok {
				return "", framing("chunk header %q does not end in CRLF", b)
			}
			return s, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return "", framing("the body ends before its final chunk")
		}
	}
}

// crlf reads the CRLF that ends a chunk's data.
func (c *chunkReader) crlf() error {
	var b [2]byte
	if _, err := io.ReadFull(c.br, b[:]); err != nil || b != [2]byte{'\r', '\n'} {
		return framing("chunk %d data does not end in CRLF", c.n)
	}
	return nil
}

// framing is a malformed aws-chunked body.
func framing(format string, args ...any) error {
	return fmt.Errorf("%w: aws-chunked: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

// hexHMAC is hex(HMAC-SHA256(key, data)).
func hexHMAC(key []byte, data string) string {
	return hex.EncodeToString(hmacRaw(key, data))
}
