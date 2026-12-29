// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"crypto/hmac"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// defaultPresignedExpires is a presigned call's lifetime, in seconds, when it
// names none.
const defaultPresignedExpires = "900"

// PresignedCall checks an AWS API call presigned in its query string, as it
// arrives: the URL a presigner made, replayed with the headers it signed.
// `aws eks get-token` and aws-iam-authenticator presign
// GET /?Action=GetCallerIdentity with x-k8s-aws-id signed beside host, and the
// verifying side replays it with that header; every header the token names is
// read from the request, so a replay without it, or for another cluster, fails.
//
// Unlike Verify, whose tokens are strings with only host signed, this takes
// the request, and unlike APICall it reads the signature, credential and
// window from the query. A request with no X-Amz-Algorithm in its query is
// ErrMissingAuth, so a caller can try it after APICall. The payload hash is
// the empty body's, which is what both real minters sign (the cross-check
// vectors). S3's presigned URLs are S3Presigned's: their payload, path
// encoding and lifetime rules all differ.
func PresignedCall(r *http.Request, exp RequestExpectation, store *Store, now time.Time) (Result, error) {
	p, err := parsePresignedAuth(r, exp)
	if err != nil {
		return Result{}, err
	}
	signedAt, expiresAt, err := validateWindow(presignedWindow(p.query), p.cred, now)
	if err != nil {
		return Result{}, err
	}
	principal, err := presignedPrincipal(p.cred, p.query.Get(paramSecurityToken), store, now)
	if err != nil {
		return Result{}, err
	}
	canonical, err := presignedCanonical(r, p.unsigned, p.signed)
	if err != nil {
		return Result{}, err
	}
	if !hmac.Equal([]byte(signString(canonical, p.cred, principal.SecretKey, signedAt)), []byte(p.signature)) {
		return Result{}, ErrBadSignature
	}
	return Result{
		AccessKeyID: p.cred.AccessKeyID,
		Principal:   principal.ARN,
		Service:     principal.Service,
		IssuedAt:    signedAt,
		ExpiresAt:   expiresAt,
	}, nil
}

// presignedAuth is what every presigned request carries in its query: the
// credential, the signed headers, the signature, and the query without it,
// which is what was signed.
type presignedAuth struct {
	query     url.Values
	unsigned  url.Values
	cred      credential
	signature string
	signed    []string
}

// parsePresignedAuth reads a presigned request's query and checks what every
// service checks alike: the algorithm, the credential's scope against exp,
// and that host is signed. ErrMissingAuth when the query is not presigned.
func parsePresignedAuth(r *http.Request, exp RequestExpectation) (presignedAuth, error) {
	// ParseQuery keeps the pairs it could parse, so a request that is not
	// presigned is told so even when its query is malformed too.
	q, qerr := url.ParseQuery(r.URL.RawQuery)
	if q.Get(paramAlgorithm) == "" {
		return presignedAuth{}, ErrMissingAuth
	}
	if qerr != nil {
		return presignedAuth{}, fmt.Errorf("%w: query: %w", ErrMalformed, qerr)
	}
	if got := q.Get(paramAlgorithm); got != Algorithm {
		return presignedAuth{}, fmt.Errorf("%w: algorithm %q", ErrMalformed, got)
	}
	cred, err := parseCredential(q.Get(paramCredential))
	if err != nil {
		return presignedAuth{}, err
	}
	if err := checkScope(cred, exp); err != nil {
		return presignedAuth{}, err
	}
	signed, err := parseSignedHeaders(q.Get(paramSignedHeaders))
	if err != nil {
		return presignedAuth{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !signedHas(signed, "host") {
		return presignedAuth{}, fmt.Errorf("%w: %s %q does not sign host", ErrMalformed, paramSignedHeaders,
			q.Get(paramSignedHeaders))
	}
	unsigned := url.Values{}
	for k, vs := range q {
		if k != paramSignature {
			unsigned[k] = vs
		}
	}
	return presignedAuth{
		query: q, unsigned: unsigned, cred: cred, signed: signed,
		signature: strings.ToLower(q.Get(paramSignature)),
	}, nil
}

// presignedWindow is the query validateWindow reads. aws-sdk-go-v2's presigner
// writes no X-Amz-Expires, and STS takes its URLs (aws-iam-authenticator's
// tokens are them); the window is then the 15 minutes aws-iam-authenticator
// itself allows a token. Only the window reads this copy: the signature covers
// the query as sent.
func presignedWindow(q url.Values) url.Values {
	if q.Has(paramExpires) {
		return q
	}
	window := url.Values{}
	for k, vs := range q {
		window[k] = vs
	}
	window.Set(paramExpires, defaultPresignedExpires)
	return window
}

// presignedPrincipal is who signed: a held key or a session, current, with
// the session token it was issued with, as APICall checks it.
func presignedPrincipal(cred credential, token string, store *Store, now time.Time) (Principal, error) {
	principal, err := store.Resolve(cred.AccessKeyID, token)
	if err != nil {
		return Principal{}, err
	}
	if principal.Expired(now) {
		return Principal{}, fmt.Errorf("%w: %s lapsed %s ago", ErrCredExpired,
			cred.AccessKeyID, now.Sub(principal.Expiration).Truncate(time.Second))
	}
	if principal.SessionToken != "" && !hmac.Equal([]byte(token), []byte(principal.SessionToken)) {
		return Principal{}, ErrSessionMismatch
	}
	return principal, nil
}

// presignedCanonical is SigV4's canonical request for a presigned call: the
// request's method, path and signed headers, its query without the signature,
// and the empty body's hash.
func presignedCanonical(r *http.Request, q url.Values, signed []string) (string, error) {
	headers := make([]string, 0, len(signed))
	for _, name := range signed {
		v, err := headerValue(r, name)
		if err != nil {
			return "", err
		}
		headers = append(headers, name+":"+v+"\n")
	}
	return strings.Join([]string{
		r.Method,
		canonicalURI(r.URL.EscapedPath()),
		canonicalQuery(q),
		strings.Join(headers, ""),
		strings.Join(signed, ";"),
		emptyPayloadHash,
	}, "\n"), nil
}
