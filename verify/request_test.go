// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kindstack-io/localiam/verify"
)

// capturedCall is a GetCallerIdentity request exactly as a real client put it
// on the wire, captured from a listener on 127.0.0.1:18765 on 2026-12-17 with
// AWS_ACCESS_KEY_ID=AKIDEXAMPLE and AWS_SECRET_ACCESS_KEY=x. Each signature
// was computed by that client's own signer, never by this package, so these
// are cross-check vectors in the sense of stores_test.go: a canonicalization
// bug here fails them, and a changed one is a finding, not a fix.
type capturedCall struct {
	name    string
	date    string
	headers map[string]string
	auth    string
}

const capturedBody = "Action=GetCallerIdentity&Version=2011-06-15"

var capturedCalls = []capturedCall{
	{
		name: "aws CLI 2.44.2",
		date: "20261217T162801Z",
		headers: map[string]string{
			"Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
		},
		auth: "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261217/us-west-2/sts/aws4_request, " +
			"SignedHeaders=content-type;host;x-amz-date, " +
			"Signature=e2b31e0ec2a0672ed286f306e79c47af0b303eb801bbdc04c856a557116ac8cf",
	},
	{
		name: "boto3 1.45.2",
		date: "20261217T162949Z",
		headers: map[string]string{
			"Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
		},
		auth: "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261217/us-west-2/sts/aws4_request, " +
			"SignedHeaders=content-type;host;x-amz-date, " +
			"Signature=dd3cff9b49011a80cc003b59b1e267feaf69186190ac5b1e7b2992bb3f823f07",
	},
	{
		// The Go SDK signs more headers than botocore, content-length among
		// them, and a session token.
		name: "aws-sdk-go-v2 service/sts 1.57.1",
		date: "20261217T163001Z",
		headers: map[string]string{
			"Content-Type":          "application/x-www-form-urlencoded",
			"Content-Length":        "43",
			"Amz-Sdk-Invocation-Id": "54d1ba1c-20f6-4113-80f5-ab86b8defea8",
			"Amz-Sdk-Request":       "attempt=1; max=1",
			"X-Amz-Security-Token":  "tok",
		},
		auth: "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261217/us-west-2/sts/aws4_request, " +
			"SignedHeaders=amz-sdk-invocation-id;amz-sdk-request;content-length;content-type;host;x-amz-date;" +
			"x-amz-security-token, " +
			"Signature=ee37c51043936ce4a2206c3ba54d51415ecd082b4c8ecbbff89d446bd2ff7f31",
	},
}

func (c capturedCall) request(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18765/", strings.NewReader(body))
	r.Host = "127.0.0.1:18765"
	for k, v := range c.headers {
		r.Header.Set(k, v)
	}
	r.Header.Set("X-Amz-Date", c.date)
	r.Header.Set("Authorization", c.auth)
	return r
}

func capturedStore() *verify.Store {
	s := verify.NewStore()
	s.Add(verify.Principal{AccessKeyID: "AKIDEXAMPLE", SecretKey: "x", ARN: "arn:aws:iam::111122223333:role/app"})
	return s
}

func TestRealClientsSTSCallsVerify(t *testing.T) {
	t.Parallel()
	for _, c := range capturedCalls {
		now, _ := time.Parse("20060102T150405Z", c.date) //nolint:errcheck // a constant
		res, err := verify.APICall(c.request(capturedBody), []byte(capturedBody),
			verify.RequestExpectation{Service: "sts"}, capturedStore(), now.Add(time.Minute))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if res.Principal != "arn:aws:iam::111122223333:role/app" {
			t.Errorf("%s: principal %q", c.name, res.Principal)
		}
	}
}

// TestRealClientsSTSCallsRefuseTampering is the negative half: the same
// captures with one thing changed must not verify, so the test above cannot
// pass because verification accepts anything.
func TestRealClientsSTSCallsRefuseTampering(t *testing.T) {
	t.Parallel()
	for _, c := range capturedCalls {
		now, _ := time.Parse("20060102T150405Z", c.date) //nolint:errcheck // a constant
		at := now.Add(time.Minute)
		exp := verify.RequestExpectation{Service: "sts"}

		other := "Action=GetCallerIdentitx&Version=2011-06-15"
		if _, err := verify.APICall(c.request(other), []byte(other), exp, capturedStore(), at); !errors.Is(
			err, verify.ErrBadSignature,
		) {
			t.Errorf("%s, another body: %v, want ErrBadSignature", c.name, err)
		}

		r := c.request(capturedBody)
		r.Host = "sts.amazonaws.com"
		if _, err := verify.APICall(r, []byte(capturedBody), exp, capturedStore(), at); !errors.Is(
			err, verify.ErrBadSignature,
		) {
			t.Errorf("%s, another host: %v, want ErrBadSignature", c.name, err)
		}

		wrongSecret := verify.NewStore()
		wrongSecret.Add(verify.Principal{AccessKeyID: "AKIDEXAMPLE", SecretKey: "y"})
		if _, err := verify.APICall(c.request(capturedBody), []byte(capturedBody), exp, wrongSecret, at); !errors.Is(
			err, verify.ErrBadSignature,
		) {
			t.Errorf("%s, another secret: %v, want ErrBadSignature", c.name, err)
		}

		if _, err := verify.APICall(c.request(capturedBody), []byte(capturedBody),
			verify.RequestExpectation{Service: "sts", Region: "us-east-1"}, capturedStore(), at); !errors.Is(
			err, verify.ErrWrongScope,
		) {
			t.Errorf("%s, region pinned elsewhere: %v, want ErrWrongScope", c.name, err)
		}

		if _, err := verify.APICall(c.request(capturedBody), []byte(capturedBody), exp, capturedStore(),
			now.Add(16*time.Minute)); !errors.Is(err, verify.ErrExpired) {
			t.Errorf("%s, 16 minutes later: %v, want ErrExpired", c.name, err)
		}
	}
}

func TestMalformedAuthorizationIsIncomplete(t *testing.T) {
	t.Parallel()
	for _, auth := range []string{
		"AWS4-HMAC-SHA1 Credential=AKIDEXAMPLE/20261217/us-west-2/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=00",
		"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261217/us-west-2/sts/aws4_request, Signature=00",
		"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261217/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=00",
		// host unsigned: the signature would not bind the endpoint.
		"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261217/us-west-2/sts/aws4_request, SignedHeaders=x-amz-date, Signature=00",
	} {
		c := capturedCalls[0]
		c.auth = auth
		_, err := verify.APICall(c.request(capturedBody), []byte(capturedBody),
			verify.RequestExpectation{Service: "sts"}, capturedStore(), time.Now())
		if !errors.Is(err, verify.ErrIncompleteSignature) {
			t.Errorf("%q: %v, want ErrIncompleteSignature", auth, err)
		}
	}
}
