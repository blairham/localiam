// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// S3 signs its requests as every other service does, with three differences
// that each break a verifier written for the rest:
//
//   - The payload hash is not computed by the verifier but taken from the
//     x-amz-content-sha256 header the client signed, which names one of
//     several payload modes (the Payload* constants). A hex SHA-256 still
//     binds the body, but only once the body has been read, so the check
//     moves from the signature to the end of the body (S3Result.Body).
//   - In the aws-chunked modes the body is framed into chunks, each with its
//     own signature chained from the request's, and may end in trailing
//     checksums, signed or not.
//   - The path is URI-encoded once, not twice: S3 is the one service whose
//     canonical URI is not the already-encoded path encoded again. Empty
//     segments are kept (a key may begin with "/" or hold "//").
//
// As for every other entry point, the canonical forms are derived here from
// the request as received and never shared with a client library; see the
// independence rule in the package comment.

// Payload modes: the values x-amz-content-sha256 may take besides a hex
// SHA-256 of the body.
const (
	// PayloadUnsigned is a body the signature does not cover. A presigned
	// URL always signs this.
	PayloadUnsigned = "UNSIGNED-PAYLOAD"
	// PayloadStreaming is an aws-chunked body, each chunk signed.
	PayloadStreaming = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	// PayloadStreamingTrailer is PayloadStreaming ending in signed trailing
	// checksums.
	PayloadStreamingTrailer = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	// PayloadStreamingUnsignedTrailer is an aws-chunked body with no chunk
	// signatures, ending in unsigned trailing checksums. The AWS SDKs send it
	// for a body they cannot read twice.
	PayloadStreamingUnsignedTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
)

// MaxPresignedExpires is the longest X-Amz-Expires S3 accepts on a presigned
// URL: seven days.
const MaxPresignedExpires = 7 * 24 * time.Hour

// Errors only an S3 request's body produces, each matching the S3 error code
// a gateway answers with. The body's own errors surface from S3Result.Body,
// never from S3Request: the body has not been read when the signature is.
var (
	// ErrContentSHA256Mismatch is a body whose SHA-256 is not the
	// x-amz-content-sha256 it was signed with (XAmzContentSHA256Mismatch).
	ErrContentSHA256Mismatch = errors.New("localiam: body does not match x-amz-content-sha256")
	// ErrBadDigest is a body whose checksum (Content-MD5, or an
	// x-amz-checksum-* header or trailer) is not the one sent (BadDigest).
	ErrBadDigest = errors.New("localiam: body does not match its checksum")
	// ErrIncompleteBody is a body shorter or longer than its declared
	// x-amz-decoded-content-length (IncompleteBody).
	ErrIncompleteBody = errors.New("localiam: body length does not match its declared length")
)

// S3Result is a verified S3 request: who signed it, and its body to read.
//
// 🚨 The signature check is complete when S3Request returns; the BODY check
// is complete only when Body has returned io.EOF. Body returns the payload
// with any aws-chunked framing removed, and in place of io.EOF returns the
// error that makes the request invalid: a chunk or trailer signature that
// does not verify (ErrBadSignature), a body that does not match the hash or
// checksum it was sent with (ErrContentSHA256Mismatch, ErrBadDigest), a
// length that does not match (ErrIncompleteBody), or broken framing
// (ErrMalformed). A gateway must therefore read Body to io.EOF before it
// commits anything it read, and treat any other error as the request
// failing. In the signed chunked modes no byte of a chunk is returned before
// that chunk's signature verifies. When the request declares its length
// (Content-Length, or x-amz-decoded-content-length in the aws-chunked modes),
// the read that returns the last declared byte reads the body to its end
// first and returns the verdict with that byte, so a gateway that reads
// exactly the declared length (io.ReadFull, io.CopyN) still gets it.
//
// Trailer holds the trailing headers of an aws-chunked body (the
// x-amz-checksum-* values), filled once Body has returned io.EOF.
// DecodedContentLength is x-amz-decoded-content-length, -1 when the request
// has none. PayloadHash is the payload hash the request was signed with.
//
// Field order is fieldalignment's.
type S3Result struct {
	Body    io.ReadCloser
	Trailer http.Header
	Result
	PayloadHash          string
	DecodedContentLength int64
}

// S3Request checks an S3 request signed with SigV4 in its Authorization
// header, as every S3 client signs a request: the canonical request is S3's
// (the path encoded once, the payload hash the signed x-amz-content-sha256),
// every x-amz-* header present must be signed, as S3 requires, and the body
// is returned in S3Result.Body to be read through, which completes the check.
// A request with no Authorization header is ErrMissingAuth, so a caller can
// try S3Presigned next.
//
// The signer is resolved from store, then sessions (see S3Presigned for how
// the two combine). Either may be nil.
func S3Request(
	r *http.Request, exp RequestExpectation, store *Store, sessions *SessionKey, now time.Time,
) (S3Result, error) {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return S3Result{}, ErrMissingAuth
	}
	a, err := parseAuthorization(auth)
	if err != nil {
		return S3Result{}, err
	}
	payload, err := s3Headers(r, a, exp)
	if err != nil {
		return S3Result{}, err
	}
	signedAt, err := requestWindow(r, a.cred, now)
	if err != nil {
		return S3Result{}, err
	}
	token := r.Header.Get("X-Amz-Security-Token")
	principal, claims, err := s3Principal(a.cred, token, store, sessions, now)
	if err != nil {
		return S3Result{}, err
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return S3Result{}, fmt.Errorf("%w: query: %w", ErrMalformed, err)
	}
	canonical, err := s3Canonical(r, query, a.signedHeaders, payload)
	if err != nil {
		return S3Result{}, err
	}
	key := signingKey(principal.SecretKey, a.cred)
	seed := s3Sign(canonical, a.cred, key, signedAt)
	if !hmac.Equal([]byte(seed), []byte(strings.ToLower(a.signature))) {
		return S3Result{}, ErrBadSignature
	}
	res := S3Result{
		Result: Result{
			AccessKeyID: a.cred.AccessKeyID,
			Principal:   principal.ARN,
			Service:     principal.Service,
			Session:     claims,
			IssuedAt:    signedAt,
			ExpiresAt:   signedAt.Add(RequestSkew),
		},
		PayloadHash: payload,
	}
	chain := &chunkChain{key: key, date: signedAt.Format(timeFormat), scope: a.cred.scope(), prev: seed}
	if err := res.attachBody(r, chain); err != nil {
		return S3Result{}, err
	}
	return res, nil
}

// S3Presigned checks an S3 request presigned in its query string, as
// s3.PresignClient, `aws s3 presign` and every other S3 presigner make one:
// X-Amz-Algorithm, X-Amz-Credential, X-Amz-Date, X-Amz-Expires (required, at
// most MaxPresignedExpires), X-Amz-SignedHeaders (host among them) and
// X-Amz-Signature, with X-Amz-Security-Token for a session. The payload is
// UNSIGNED-PAYLOAD, or the X-Amz-Content-Sha256 the query signs. A request
// with no X-Amz-Algorithm in its query is ErrMissingAuth.
//
// PresignedCall is the same check for every other service: it signs the
// empty body's hash, encodes the path twice and defaults the lifetime, none
// of which S3 does, so the two share their parsing and nothing that differs.
//
// The signer is a principal store holds, else, given a session token and
// sessions, the session it stands for. A session resolved through sessions is
// good until its own expiry, as SeaweedFS treats one; one resolved through
// store's own session key is also bound to a service the store holds (see
// Store.Resolve). Pass sessions nil to resolve sessions only through store.
func S3Presigned(
	r *http.Request, exp RequestExpectation, store *Store, sessions *SessionKey, now time.Time,
) (S3Result, error) {
	p, err := parsePresignedAuth(r, exp)
	if err != nil {
		return S3Result{}, err
	}
	raw := p.query.Get(paramExpires)
	// Compared in whole seconds: converted to a Duration first, a large value
	// wrapped, negative (ErrExpired, not ErrMalformed) or small enough to
	// pass the cap (#133).
	ttl, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || ttl <= 0 || ttl > int64(MaxPresignedExpires/time.Second) {
		return S3Result{}, fmt.Errorf("%w: %s %q, want 1 to %d seconds", ErrMalformed, paramExpires, raw,
			int(MaxPresignedExpires.Seconds()))
	}
	signedAt, expiresAt, err := validateWindow(p.query, p.cred, now)
	if err != nil {
		return S3Result{}, err
	}
	payload := PayloadUnsigned
	if v := p.query.Get("X-Amz-Content-Sha256"); v != "" {
		payload = v
	}
	if !validPayload(payload, false) {
		return S3Result{}, fmt.Errorf("%w: X-Amz-Content-Sha256 %q", ErrMalformed, payload)
	}
	if unsigned := allAmzSigned(r, p.signed); unsigned != nil {
		return S3Result{}, unsigned
	}
	principal, claims, err := s3Principal(p.cred, p.query.Get(paramSecurityToken), store, sessions, now)
	if err != nil {
		return S3Result{}, err
	}
	canonical, err := s3Canonical(r, p.unsigned, p.signed, payload)
	if err != nil {
		return S3Result{}, err
	}
	key := signingKey(principal.SecretKey, p.cred)
	if !hmac.Equal([]byte(s3Sign(canonical, p.cred, key, signedAt)), []byte(p.signature)) {
		return S3Result{}, ErrBadSignature
	}
	res := S3Result{
		Result: Result{
			AccessKeyID: p.cred.AccessKeyID,
			Principal:   principal.ARN,
			Service:     principal.Service,
			Session:     claims,
			IssuedAt:    signedAt,
			ExpiresAt:   expiresAt,
		},
		PayloadHash: payload,
	}
	if err := res.attachBody(r, nil); err != nil {
		return S3Result{}, err
	}
	return res, nil
}

// s3Headers checks what a header-signed S3 request's headers must hold before
// any credential is looked up: the scope, a payload hash S3 accepts, signed,
// and every x-amz-* header signed. It returns the payload hash.
func s3Headers(r *http.Request, a authorization, exp RequestExpectation) (string, error) {
	if err := checkScope(a.cred, exp); err != nil {
		return "", err
	}
	payload := r.Header.Get("X-Amz-Content-Sha256")
	if !validPayload(payload, true) {
		return "", fmt.Errorf("%w: x-amz-content-sha256 %q", ErrMalformed, payload)
	}
	if !signedHas(a.signedHeaders, "x-amz-content-sha256") {
		return "", fmt.Errorf("%w: x-amz-content-sha256 must be signed", ErrIncompleteSignature)
	}
	return payload, allAmzSigned(r, a.signedHeaders)
}

// checkScope checks a credential's service and region against exp, any
// region when exp names none.
func checkScope(cred credential, exp RequestExpectation) error {
	if cred.Service != exp.Service || (exp.Region != "" && cred.Region != exp.Region) {
		return fmt.Errorf("%w: %s/%s, want %s/%s", ErrWrongScope, cred.Region, cred.Service, exp.Region, exp.Service)
	}
	return nil
}

// validPayload reports whether v is a payload hash S3 accepts: a hex SHA-256
// or a payload mode, the streaming modes only in a header-signed request.
func validPayload(v string, streaming bool) bool {
	switch v {
	case PayloadUnsigned:
		return true
	case PayloadStreaming, PayloadStreamingTrailer, PayloadStreamingUnsignedTrailer:
		return streaming
	}
	if len(v) != 64 {
		return false
	}
	for i := range len(v) {
		c := v[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// allAmzSigned refuses a request with an x-amz-* header it did not sign, as S3
// does ("There were headers present in the request which were not signed"):
// otherwise anyone relaying a signed request could add x-amz-copy-source,
// x-amz-acl or x-amz-tagging to it, and the signature would still verify.
//
// It runs before the credential is looked up, so its cost is anyone's to
// choose: a linear scan of the signed list per header cost 1.36 s of CPU for
// one request with an unknown key (#125). The list is ascending and bounded
// (parseSignedHeaders), so each header is a binary search.
func allAmzSigned(r *http.Request, signed []string) error {
	for name := range r.Header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-amz-") && !signedHas(signed, lower) {
			return fmt.Errorf("%w: header %s is not signed", ErrIncompleteSignature, lower)
		}
	}
	return nil
}

// s3Principal is who signed: a principal store holds, else the session a
// session token stands for, current, with the token it was issued with. The
// claims are the session's, nil for a credential that is not a session.
func s3Principal(
	cred credential, token string, store *Store, sessions *SessionKey, now time.Time,
) (Principal, *SessionClaims, error) {
	var (
		principal Principal
		claims    *SessionClaims
		found     bool
	)
	if store != nil {
		principal, found = store.Lookup(cred.AccessKeyID)
	}
	switch {
	case found:
	case sessions != nil && token != "":
		c, err := sessions.Claims(cred.AccessKeyID, token)
		if err != nil {
			return Principal{}, nil, fmt.Errorf("%w: %s: %w", ErrUnknownKey, cred.AccessKeyID, err)
		}
		principal, claims = c.principal(sessions, token), c
	case store != nil:
		p, c, err := store.resolve(cred.AccessKeyID, token)
		if err != nil {
			return Principal{}, nil, err
		}
		principal, claims = p, c
	default:
		return Principal{}, nil, fmt.Errorf("%w: %s", ErrUnknownKey, cred.AccessKeyID)
	}
	if principal.Expired(now) {
		return Principal{}, nil, fmt.Errorf("%w: %s lapsed %s ago", ErrCredExpired,
			cred.AccessKeyID, now.Sub(principal.Expiration).Truncate(time.Second))
	}
	if principal.SessionToken != "" && !hmac.Equal([]byte(token), []byte(principal.SessionToken)) {
		return Principal{}, nil, ErrSessionMismatch
	}
	return principal, claims, nil
}

// s3Canonical is SigV4's canonical request for an S3 request: its method, the
// path encoded once, the query (without the signature, for a presigned one),
// the signed headers in order, and payload, the payload hash as signed.
func s3Canonical(r *http.Request, query url.Values, signed []string, payload string) (string, error) {
	uri, err := s3URI(r.URL.EscapedPath())
	if err != nil {
		return "", err
	}
	sorted := append([]string(nil), signed...)
	sort.Strings(sorted)
	headers := make([]string, 0, len(sorted))
	for _, name := range sorted {
		v, err := headerValue(r, name)
		if err != nil {
			return "", err
		}
		headers = append(headers, name+":"+v+"\n")
	}
	return strings.Join([]string{
		r.Method,
		uri,
		canonicalQuery(query),
		strings.Join(headers, ""),
		strings.Join(sorted, ";"),
		payload,
	}, "\n"), nil
}

// s3URI is the path as S3 signs it: each segment decoded from the form it
// arrived in and URI-encoded once, empty segments kept.
//
// Decoding per segment, not the whole path, keeps an encoded "/" (%2F) inside
// a key from becoming a separator. Re-encoding, rather than signing the path
// as received, is what S3 itself does: a client that encoded a character the
// SigV4 rules leave alone (or the reverse) has signed something S3 would
// refuse, and so is refused here.
func s3URI(escaped string) (string, error) {
	if escaped == "" {
		return "/", nil
	}
	segs := strings.Split(escaped, "/")
	for i, s := range segs {
		dec, err := url.PathUnescape(s)
		if err != nil {
			return "", fmt.Errorf("%w: path segment %q: %w", ErrMalformed, s, err)
		}
		segs[i] = rfc3986Escape(dec)
	}
	return strings.Join(segs, "/"), nil
}

// s3Sign signs a canonical request with an already derived key.
func s3Sign(canonical string, cred credential, key []byte, signedAt time.Time) string {
	return hexHMAC(key, strings.Join([]string{
		Algorithm, signedAt.Format(timeFormat), cred.scope(), hexSHA256(canonical),
	}, "\n"))
}
