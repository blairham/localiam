// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/blairham/localiam/verify"
)

// signedGet is a GET of target signed by the SDK's v4 signer as the S3 client
// signs one, with the empty body's hash.
func signedGet(t *testing.T, target string, creds aws.Credentials, now time.Time) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
	hash := hexSHA(nil)
	req.Header.Set("X-Amz-Content-Sha256", hash)
	s := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if err := s.SignHTTP(context.Background(), creds, req, hash, "s3", testRegion, now); err != nil {
		t.Fatal(err)
	}
	return req
}

// TestSignedHeadersMustAscendOnce: a SignedHeaders list that names a header
// twice, is out of order, has an empty name or is longer than any real
// request's is refused before any header is read. Naming one header thousands
// of times copied its value into the canonical request each time, before the
// signature compare, so one small request allocated gigabytes (#119); a list
// of hundreds of thousands of names made allAmzSigned's per-header scan cost
// seconds of CPU, with no credential needed (#125).
func TestSignedHeadersMustAscendOnce(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	// Today's scope, so the control reaches the signature.
	cred := testAccessKey + "/" + now.Format("20060102") + "/" + testRegion + "/s3/aws4_request"
	many := make([]string, 0, 300)
	for i := range 300 {
		many = append(many, fmt.Sprintf("x-amz-meta-%03d", i))
	}
	big := strings.Repeat("v", 1<<10)
	for _, tc := range []struct {
		want   error
		name   string
		signed string
	}{
		// The control: a list that is well formed reaches the signature.
		{name: "ascending", signed: "host;x-amz-content-sha256;x-amz-date", want: verify.ErrBadSignature},
		{
			name: "repeated", want: verify.ErrIncompleteSignature,
			signed: "host;x-amz-content-sha256;x-amz-date" + strings.Repeat(";x-amz-meta-big", 4000),
		},
		{name: "out of order", signed: "x-amz-date;host;x-amz-content-sha256", want: verify.ErrIncompleteSignature},
		{name: "an empty name", signed: ";host;x-amz-content-sha256;x-amz-date", want: verify.ErrIncompleteSignature},
		{
			name: "too many", want: verify.ErrIncompleteSignature,
			signed: "host;x-amz-content-sha256;x-amz-date;" + strings.Join(many, ";"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "http://s3.test/bucket/a", http.NoBody)
			req.Header.Set("X-Amz-Date", now.Format("20060102T150405Z"))
			req.Header.Set("X-Amz-Content-Sha256", hexSHA(nil))
			if strings.Contains(tc.signed, "x-amz-meta-big") {
				req.Header.Set("X-Amz-Meta-Big", big)
			}
			if strings.Contains(tc.signed, "x-amz-meta-000") {
				for _, n := range many {
					req.Header.Set(n, "v")
				}
			}
			req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+cred+", SignedHeaders="+tc.signed+
				", Signature="+strings.Repeat("0", 64))
			_, err := verify.S3Request(req, s3Exp, s3Store(), nil, now)
			if !errors.Is(err, tc.want) {
				t.Fatalf("header-signed: err = %v, want %v", err, tc.want)
			}
		})
	}
	for _, signed := range []string{"host;host", "x-amz-date;host", ";host"} {
		req := httptest.NewRequest(http.MethodGet, "http://s3.test/bucket/a?X-Amz-Algorithm=AWS4-HMAC-SHA256"+
			"&X-Amz-Credential="+strings.ReplaceAll(cred, "/", "%2F")+"&X-Amz-Date="+now.Format("20060102T150405Z")+
			"&X-Amz-Expires=900&X-Amz-SignedHeaders="+strings.ReplaceAll(signed, ";", "%3B")+
			"&X-Amz-Signature="+strings.Repeat("0", 64), http.NoBody)
		if _, err := verify.S3Presigned(req, s3Exp, s3Store(), nil, now); !errors.Is(err, verify.ErrMalformed) {
			t.Errorf("presigned %q: err = %v, want ErrMalformed", signed, err)
		}
	}
}

// TestS3QueryKeysThatArePrefixes: the canonical query sorts by key, then
// value, as SigV4 does, not by "key=value": those differ when one key is a
// prefix of another whose next byte sorts below '=', and the real S3 client's
// SelectObjectContent (?select&select-type=2) failed to verify (#123).
func TestS3QueryKeysThatArePrefixes(t *testing.T) {
	t.Parallel()
	srv := newS3Server(t, false, s3Store(), nil)
	c := s3Client(srv, testAccessKey, testSecretKey, "", aws.RequestChecksumCalculationWhenRequired)
	_, _ = c.SelectObjectContent(context.Background(), &s3.SelectObjectContentInput{ //nolint:errcheck // server's view
		Bucket: aws.String("bucket"), Key: aws.String("a.csv"),
		Expression: aws.String("select * from s3object"), ExpressionType: types.ExpressionTypeSql,
		InputSerialization:  &types.InputSerialization{CSV: &types.CSVInput{}},
		OutputSerialization: &types.OutputSerialization{CSV: &types.CSVOutput{}},
	})
	seen := srv.last(t)
	if !strings.Contains(seen.header.Get("Authorization"), "AWS4-HMAC-SHA256") {
		t.Fatalf("the request was not header-signed: %v", seen.header)
	}
	if seen.err != nil {
		t.Errorf("SelectObjectContent: %v", seen.err)
	}

	creds := aws.Credentials{AccessKeyID: testAccessKey, SecretAccessKey: testSecretKey}
	for _, q := range []string{"a=1&a1=2", "a=1&a-b=2&a.c=3", "a=2&a=1", "prefix=a%2Fb&list-type=2"} {
		req := signedGet(t, "http://s3.test/bucket?"+q, creds, time.Now())
		if _, err := verify.S3Request(req, s3Exp, s3Store(), nil, time.Now()); err != nil {
			t.Errorf("?%s: %v", q, err)
		}
	}
}

// TestS3SessionClaimsSurviveAKeySwap: a request verified through the store's
// session key carries the claims of the very verification that resolved it.
// They were read again with the store's key afterwards, and a SetSessionKey
// between the two reads verified the request with no claims, which a gateway
// reads as "not a session" and so skips its session policy (#134). The swap
// races the requests; with the old code this fails within a few thousand.
func TestS3SessionClaimsSurviveAKeySwap(t *testing.T) {
	t.Parallel()
	key, k := sessionKey(t)
	other, err := verify.NewSessionKey([]byte(strings.Repeat("o", 32)), "kind-aws")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tok := sessionToken(t, key, s3SessionClaims(now.Add(time.Hour), readLogsPolicy))
	ak, secret := k.SessionCredentials("s1")
	store := verify.NewStore()
	store.Add(parentPrincipal())
	store.SetSessionKey(k)
	req := signedGet(t, "http://s3.test/logs/a", aws.Credentials{
		AccessKeyID: ak, SecretAccessKey: secret, SessionToken: tok,
	}, now)

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		for !stop.Load() {
			store.SetSessionKey(other)
			store.SetSessionKey(k)
		}
	})
	defer func() { stop.Store(true); wg.Wait() }()
	verified := 0
	for range 20000 {
		res, err := verify.S3Request(req, s3Exp, store, nil, now)
		if err != nil {
			continue // resolved while the other key was in place
		}
		verified++
		if res.Session == nil {
			t.Fatalf("verified as a session with no claims, after %d verified", verified)
		}
	}
	if verified == 0 {
		t.Fatal("no request verified; the test exercised nothing")
	}
}
