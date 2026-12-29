// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

// RequestSkew is how far a header-signed request's X-Amz-Date may sit from
// now, either way. AWS allows 15 minutes for a signed API call (its "Signature
// expired" and "Signature not yet current" errors name that bound); the 5
// minutes of DefaultSkew is for presigned tokens, which carry their own TTL.
const RequestSkew = 15 * time.Minute

// Errors only header-signed requests produce.
var (
	// ErrMissingAuth is a request with no Authorization header at all, which
	// AWS answers differently from one whose signature is wrong.
	ErrMissingAuth = errors.New("localiam: request is not signed")
	// ErrIncompleteSignature is an Authorization header that is not a
	// complete AWS4-HMAC-SHA256 one.
	ErrIncompleteSignature = errors.New("localiam: incomplete signature")
)

// RequestExpectation is what a header-signed API call must be scoped to.
// Region empty means any region: a stand-in for a global endpoint (STS signs
// as us-east-1 there, and as the client's region at a regional one) must
// accept every region a client may sign for.
type RequestExpectation struct {
	Service string
	Region  string
}

// APICall checks an AWS API call signed with SigV4 in its Authorization
// header, the way the SDKs sign every call to a service: the STS Query API is
// the one localiam answers. body is the request body as received; the payload
// hash is computed from it, never taken from the client, so a signature binds
// the body actually sent.
//
// It shares sign's key derivation and canonicalQuery with the presigned
// path, and nothing with any SDK: the canonical request is built here from the
// request as received (see the independence rule in the package comment).
func APICall(r *http.Request, body []byte, exp RequestExpectation, store *Store, now time.Time) (Result, error) {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return Result{}, ErrMissingAuth
	}
	a, err := parseAuthorization(auth)
	if err != nil {
		return Result{}, err
	}
	if a.cred.Service != exp.Service || (exp.Region != "" && a.cred.Region != exp.Region) {
		return Result{}, fmt.Errorf("%w: %s/%s, want %s/%s",
			ErrWrongScope, a.cred.Region, a.cred.Service, exp.Region, exp.Service)
	}

	signedAt, err := requestWindow(r, a.cred, now)
	if err != nil {
		return Result{}, err
	}

	principal, err := store.Resolve(a.cred.AccessKeyID, r.Header.Get("X-Amz-Security-Token"))
	if err != nil {
		return Result{}, err
	}
	if principal.Expired(now) {
		return Result{}, fmt.Errorf("%w: %s lapsed %s ago", ErrCredExpired,
			a.cred.AccessKeyID, now.Sub(principal.Expiration).Truncate(time.Second))
	}
	if principal.SessionToken != "" &&
		!hmac.Equal([]byte(r.Header.Get("X-Amz-Security-Token")), []byte(principal.SessionToken)) {
		return Result{}, ErrSessionMismatch
	}

	canonical, err := canonicalRequest(r, body, a.signedHeaders)
	if err != nil {
		return Result{}, err
	}
	want := signString(canonical, a.cred, principal.SecretKey, signedAt)
	if !hmac.Equal([]byte(want), []byte(strings.ToLower(a.signature))) {
		return Result{}, ErrBadSignature
	}
	return Result{
		AccessKeyID: a.cred.AccessKeyID,
		Principal:   principal.ARN,
		Service:     principal.Service,
		IssuedAt:    signedAt,
		ExpiresAt:   signedAt.Add(RequestSkew),
	}, nil
}

// requestWindow reads a request's X-Amz-Date and checks it against its scope
// and now, within RequestSkew either way.
func requestWindow(r *http.Request, cred credential, now time.Time) (time.Time, error) {
	signedAt, err := time.Parse(timeFormat, r.Header.Get("X-Amz-Date"))
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: X-Amz-Date %q", ErrMalformed, r.Header.Get("X-Amz-Date"))
	}
	signedAt = signedAt.UTC()
	if signedAt.Format(dateFormat) != cred.Date {
		return time.Time{}, fmt.Errorf("%w: scope date %s vs signing date %s",
			ErrWrongScope, cred.Date, signedAt.Format(dateFormat))
	}
	switch {
	case signedAt.Before(now.Add(-RequestSkew)):
		return time.Time{}, fmt.Errorf("%w: signed %s ago", ErrExpired, now.Sub(signedAt).Truncate(time.Second))
	case signedAt.After(now.Add(RequestSkew)):
		return time.Time{}, fmt.Errorf("%w: signed %s in the future", ErrNotYetValid,
			signedAt.Sub(now).Truncate(time.Second))
	}
	return signedAt, nil
}

// authorization is a parsed AWS4-HMAC-SHA256 Authorization header.
type authorization struct {
	cred          credential
	signature     string
	signedHeaders []string
}

// parseAuthorization reads
//
//	AWS4-HMAC-SHA256 Credential=AKID/20261217/us-east-1/sts/aws4_request, SignedHeaders=a;b, Signature=hex
//
// Its three components may come in any order and with or without the space
// after each comma; botocore and the Go SDK both write the form above.
func parseAuthorization(h string) (authorization, error) {
	alg, rest, ok := strings.Cut(strings.TrimSpace(h), " ")
	if !ok || alg != Algorithm {
		return authorization{}, fmt.Errorf("%w: algorithm %q", ErrIncompleteSignature, alg)
	}
	var a authorization
	var credRaw, signed string
	for part := range strings.SplitSeq(rest, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "Credential":
			credRaw = v
		case "SignedHeaders":
			signed = v
		case "Signature":
			a.signature = v
		}
	}
	if credRaw == "" || signed == "" || a.signature == "" {
		return authorization{}, fmt.Errorf("%w: needs Credential, SignedHeaders and Signature", ErrIncompleteSignature)
	}
	cred, err := parseCredential(credRaw)
	if err != nil {
		return authorization{}, fmt.Errorf("%w: %w", ErrIncompleteSignature, err)
	}
	a.cred = cred
	if a.signedHeaders, err = parseSignedHeaders(signed); err != nil {
		return authorization{}, fmt.Errorf("%w: %w", ErrIncompleteSignature, err)
	}
	// SigV4 requires the host and the date to be signed: without them a
	// signature could be replayed against another endpoint or at another time.
	if !signedHas(a.signedHeaders, "host") || !signedHas(a.signedHeaders, "x-amz-date") {
		return authorization{}, fmt.Errorf("%w: host and x-amz-date must be signed, got %q",
			ErrIncompleteSignature, signed)
	}
	return a, nil
}

// maxSignedHeaders bounds a SignedHeaders list. S3 requires every x-amz-*
// header signed, user metadata included, but its 2 KiB metadata limit keeps a
// real request far below this.
const maxSignedHeaders = 128

// parseSignedHeaders reads a SignedHeaders list, which SigV4 writes in
// ascending order, lowercase. It refuses one that is not strictly ascending,
// which refuses a repeated name: nothing else stopped a request naming one
// header thousands of times, each copying its value into the canonical
// request before the signature was compared, so a request of 110 KB holding
// only a key id allocated 1.5 GiB (#119). The order also lets signedHas use a
// binary search.
func parseSignedHeaders(raw string) ([]string, error) {
	names := strings.Split(raw, ";")
	if len(names) > maxSignedHeaders {
		return nil, fmt.Errorf("SignedHeaders names %d headers, more than %d", len(names), maxSignedHeaders)
	}
	for i, n := range names {
		switch {
		case n == "":
			return nil, fmt.Errorf("SignedHeaders %q has an empty name", raw)
		case i > 0 && names[i-1] >= n:
			return nil, fmt.Errorf("SignedHeaders %q is not in ascending order, each name once", raw)
		}
	}
	return names, nil
}

// signedHas reports whether a SignedHeaders list, as parseSignedHeaders
// returns it, names name.
func signedHas(signed []string, name string) bool {
	_, found := slices.BinarySearch(signed, name)
	return found
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// canonicalRequest is SigV4's canonical request for a header-signed call.
func canonicalRequest(r *http.Request, body []byte, signed []string) (string, error) {
	headers := make([]string, 0, len(signed))
	sorted := append([]string(nil), signed...)
	sort.Strings(sorted)
	for _, name := range sorted {
		v, err := headerValue(r, name)
		if err != nil {
			return "", err
		}
		headers = append(headers, name+":"+v+"\n")
	}
	sum := sha256.Sum256(body)
	return strings.Join([]string{
		r.Method,
		canonicalURI(r.URL.EscapedPath()),
		canonicalQuery(r.URL.Query()),
		strings.Join(headers, ""),
		strings.Join(sorted, ";"),
		hex.EncodeToString(sum[:]),
	}, "\n"), nil
}

// headerValue is a signed header's canonical value: every value of it, each
// trimmed and with runs of spaces collapsed, joined by commas.
//
// Go's server takes Host out of the header map into Request.Host, and the Go
// SDK signs content-length, which this server keeps in Request.ContentLength
// as well as the header map; both are read from where net/http puts them.
func headerValue(r *http.Request, name string) (string, error) {
	var vs []string
	switch name {
	case "host":
		vs = []string{r.Host}
	default:
		vs = r.Header.Values(name)
	}
	if len(vs) == 0 {
		return "", fmt.Errorf("%w: signed header %q is missing", ErrBadSignature, name)
	}
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = strings.Join(strings.Fields(v), " ")
	}
	return strings.Join(out, ","), nil
}

// canonicalURI is the path as SigV4 signs it for every service but S3: each
// segment URI-encoded again on top of the encoding it arrived with. STS is
// always "/", which this leaves as it is.
func canonicalURI(escaped string) string {
	if escaped == "" {
		return "/"
	}
	segs := strings.Split(escaped, "/")
	for i, s := range segs {
		segs[i] = rfc3986Escape(s)
	}
	return strings.Join(segs, "/")
}

// signString signs a canonical request under a credential scope.
func signString(canonical string, cred credential, secretKey string, signedAt time.Time) string {
	stringToSign := strings.Join([]string{
		Algorithm,
		signedAt.Format(timeFormat),
		cred.scope(),
		hexSHA256(canonical),
	}, "\n")
	return hex.EncodeToString(hmacRaw(signingKey(secretKey, cred), stringToSign))
}

// signingKey is SigV4's derived key for a credential scope. The S3 chunk and
// trailer signatures are made with the same key as the request's.
func signingKey(secretKey string, cred credential) []byte {
	key := hmacBytes([]byte("AWS4"+secretKey), cred.Date)
	key = hmacBytes(key, cred.Region)
	key = hmacBytes(key, cred.Service)
	return hmacBytes(key, "aws4_request")
}

// scope is a credential's scope, as a string to sign names it.
func (c credential) scope() string {
	return strings.Join([]string{c.Date, c.Region, c.Service, "aws4_request"}, "/")
}
