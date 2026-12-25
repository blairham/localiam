// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package sts_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awssts "github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/kindstack-io/localiam/internal/sts"
	"github.com/kindstack-io/localiam/verify"
)

// AWS's published SigV4 example credentials, never anything real.
const (
	testKey    = "AKIDEXAMPLE"
	testSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	userKey    = "AKIAUSEREXAMPLE"
	roleARN    = "arn:aws:iam::111122223333:role/team/app"
	userARN    = "arn:aws:iam::111122223333:user/ci"
	session    = "eks-dev-app-a-abcdefghijk012345"
)

func newServer(t *testing.T, now func() time.Time, ps ...verify.Principal) *httptest.Server {
	t.Helper()
	store := verify.NewStore()
	for _, p := range ps {
		store.Add(p)
	}
	h := sts.New(store)
	h.Log = slog.New(slog.DiscardHandler)
	if now != nil {
		h.Now = now
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func rolePrincipal() verify.Principal {
	return verify.Principal{
		AccessKeyID: testKey, SecretKey: testSecret, ARN: roleARN, Service: "app", SessionName: session,
	}
}

// client is the real Go SDK v2 STS client pointed at srv: what a Go workload
// runs, request signing and response parsing included.
func client(srv *httptest.Server, region, key, secret, token string) *awssts.Client {
	return awssts.New(awssts.Options{
		Region:           region,
		BaseEndpoint:     aws.String(srv.URL),
		Credentials:      credentials.NewStaticCredentialsProvider(key, secret, token),
		RetryMaxAttempts: 1,
	})
}

func apiCode(t *testing.T, err error) string {
	t.Helper()
	var ae smithy.APIError
	if !errors.As(err, &ae) {
		t.Fatalf("want an AWS API error, got %v", err)
	}
	return ae.ErrorCode()
}

// TestGetCallerIdentityAnswersTheAssumedRole is the call kind-aws#60 is for:
// a pod holding a role's credentials asks who it is and is told the assumed
// role, in the shape real STS answers with, parsed by the real SDK.
func TestGetCallerIdentityAnswersTheAssumedRole(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil, rolePrincipal())
	// Every region: a client at the global endpoint signs us-east-1, one with
	// a region set signs that.
	for _, region := range []string{"us-east-1", "eu-west-2"} {
		out, err := client(srv, region, testKey, testSecret, "any-session-token").
			GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{})
		if err != nil {
			t.Fatalf("%s: %v", region, err)
		}
		// The role's path is dropped from an assumed-role ARN, as AWS drops it.
		if got, want := aws.ToString(out.Arn), "arn:aws:sts::111122223333:assumed-role/app/"+session; got != want {
			t.Errorf("Arn = %q, want %q", got, want)
		}
		if got := aws.ToString(out.Account); got != "111122223333" {
			t.Errorf("Account = %q", got)
		}
		id, sess, ok := strings.Cut(aws.ToString(out.UserId), ":")
		if !ok || sess != session || !strings.HasPrefix(id, "AROA") || len(id) != 21 {
			t.Errorf("UserId = %q, want AROA + 17 characters, then :%s", aws.ToString(out.UserId), session)
		}
	}
}

func TestGetCallerIdentityAnswersAnIAMUser(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil, verify.Principal{AccessKeyID: userKey, SecretKey: testSecret, ARN: userARN})
	out, err := client(srv, "us-east-1", userKey, testSecret, "").
		GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatal(err)
	}
	if got := aws.ToString(out.Arn); got != userARN {
		t.Errorf("Arn = %q, want %q", got, userARN)
	}
	if id := aws.ToString(out.UserId); !strings.HasPrefix(id, "AIDA") || len(id) != 21 || strings.Contains(id, ":") {
		t.Errorf("UserId = %q, want AIDA + 17 characters", id)
	}
	if got := aws.ToString(out.Account); got != "111122223333" {
		t.Errorf("Account = %q", got)
	}
}

// TestRefusalsUseAWSsCodes pins each refusal to the code real STS answers
// with, as the SDK parses it out of the XML error.
func TestRefusalsUseAWSsCodes(t *testing.T) {
	t.Parallel()
	lapsed := rolePrincipal()
	lapsed.AccessKeyID = "ASIALAPSED"
	lapsed.Expiration = time.Now().Add(-time.Minute)
	sessioned := rolePrincipal()
	sessioned.AccessKeyID = "ASIASESSIONED"
	sessioned.SessionToken = "the-issued-token"
	srv := newServer(t, nil, rolePrincipal(), lapsed, sessioned)

	cases := []struct {
		name, key, secret, token, want string
	}{
		{"unknown key", "AKIDUNKNOWN", testSecret, "", "InvalidClientTokenId"},
		{"wrong secret", testKey, testSecret + "x", "", "SignatureDoesNotMatch"},
		{"lapsed credential", lapsed.AccessKeyID, testSecret, "", "ExpiredToken"},
		{"wrong session token", sessioned.AccessKeyID, testSecret, "another-token", "InvalidClientTokenId"},
	}
	for _, c := range cases {
		_, err := client(srv, "us-east-1", c.key, c.secret, c.token).
			GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{})
		if got := apiCode(t, err); got != c.want {
			t.Errorf("%s: code %q, want %q (%v)", c.name, got, c.want, err)
		}
	}
	// The right session token is accepted, so the case above is refused for
	// the token and nothing else.
	if _, err := client(srv, "us-east-1", sessioned.AccessKeyID, testSecret, "the-issued-token").
		GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{}); err != nil {
		t.Errorf("the issued session token: %v", err)
	}
}

// TestAStaleSignatureIsRefused: a call signed more than 15 minutes from the
// server's clock either way is refused, as AWS refuses it.
func TestAStaleSignatureIsRefused(t *testing.T) {
	t.Parallel()
	for _, skew := range []time.Duration{16 * time.Minute, -16 * time.Minute} {
		srv := newServer(t, func() time.Time { return time.Now().UTC().Add(skew) }, rolePrincipal())
		_, err := client(srv, "us-east-1", testKey, testSecret, "").
			GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{})
		if got := apiCode(t, err); got != "SignatureDoesNotMatch" {
			t.Errorf("skew %s: code %q, want SignatureDoesNotMatch", skew, got)
		}
	}
	// Inside the window it is answered, so the refusals are the clock's.
	srv := newServer(t, func() time.Time { return time.Now().UTC().Add(14 * time.Minute) }, rolePrincipal())
	if _, err := client(srv, "us-east-1", testKey, testSecret, "").
		GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{}); err != nil {
		t.Errorf("14 minutes of skew: %v", err)
	}
}

func TestOtherActionsAreInvalidAction(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil, rolePrincipal())
	_, err := client(srv, "us-east-1", testKey, testSecret, "").AssumeRole(context.Background(),
		&awssts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String("x")})
	if got := apiCode(t, err); got != "InvalidAction" {
		t.Errorf("AssumeRole: code %q, want InvalidAction (%v)", got, err)
	}
}

// signed is a GetCallerIdentity request signed by the SDK's own signer, for
// the cases the client will not produce: a tampered body, a request for
// another service.
func signed(t *testing.T, srvURL, service, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srvURL+"/", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sum := sha256.Sum256([]byte(body))
	if err := v4.NewSigner().SignHTTP(context.Background(),
		aws.Credentials{AccessKeyID: testKey, SecretAccessKey: testSecret},
		req, hex.EncodeToString(sum[:]), service, "us-east-1", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	return req
}

func send(t *testing.T, req *http.Request) (int, string) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body) //nolint:errcheck // the test reads what came
	return resp.StatusCode, string(b)
}

func TestASignatureBindsTheBodyAndTheService(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil, rolePrincipal())
	const body = "Action=GetCallerIdentity&Version=2011-06-15"

	// The control: the same request untouched is answered.
	if code, out := send(t, signed(t, srv.URL, "sts", body)); code != http.StatusOK ||
		!strings.Contains(out, "<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">") {
		t.Fatalf("control: %d %s", code, out)
	}

	tampered := signed(t, srv.URL, "sts", body)
	other := "Action=AssumeRole&Version=2011-06-15"
	tampered.Body, tampered.ContentLength = io.NopCloser(bytes.NewReader([]byte(other))), int64(len(other))
	tampered.Header.Set("Content-Length", "36")
	if code, out := send(
		t,
		tampered,
	); code != http.StatusForbidden ||
		!strings.Contains(out, "<Code>SignatureDoesNotMatch</Code>") {
		t.Errorf("tampered body: %d %s", code, out)
	}

	if code, out := send(t, signed(t, srv.URL, "s3", body)); code != http.StatusForbidden ||
		!strings.Contains(out, "<Code>SignatureDoesNotMatch</Code>") {
		t.Errorf("signed for s3: %d %s", code, out)
	}

	unsigned, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		srv.URL+"/",
		strings.NewReader(body),
	)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := send(t, unsigned); code != http.StatusForbidden ||
		!strings.Contains(out, "<Code>MissingAuthenticationToken</Code>") {
		t.Errorf("unsigned: %d %s", code, out)
	}
}

func TestCallerIdentityShapes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		p                    verify.Principal
		arn, idPrefix, idEnd string
	}{
		{
			verify.Principal{ARN: "arn:aws:iam::111122223333:role/app", SessionName: "s1"},
			"arn:aws:sts::111122223333:assumed-role/app/s1", "AROA", ":s1",
		},
		// No session name: the service stands in, so a session is always named.
		{
			verify.Principal{ARN: "arn:aws-cn:iam::111122223333:role/a/b/app", Service: "svc"},
			"arn:aws-cn:sts::111122223333:assumed-role/app/svc", "AROA", ":svc",
		},
		{
			verify.Principal{ARN: "arn:aws:sts::111122223333:assumed-role/app/given"},
			"arn:aws:sts::111122223333:assumed-role/app/given", "AROA", ":given",
		},
		{verify.Principal{ARN: "arn:aws:iam::111122223333:root"}, "arn:aws:iam::111122223333:root", "111122223333", ""},
	}
	for _, c := range cases {
		got := sts.CallerIdentity(c.p)
		if got.Arn != c.arn || !strings.HasPrefix(got.UserID, c.idPrefix) || !strings.HasSuffix(got.UserID, c.idEnd) ||
			got.Account != "111122223333" {
			t.Errorf("%s: got %+v, want %s with id %s...%s", c.p.ARN, got, c.arn, c.idPrefix, c.idEnd)
		}
	}
	// A role's id is the role's, whatever its path and session: every session
	// of one role shares it, as on AWS.
	a := sts.CallerIdentity(verify.Principal{ARN: "arn:aws:iam::111122223333:role/x/app", SessionName: "one"})
	b := sts.CallerIdentity(verify.Principal{ARN: "arn:aws:iam::111122223333:role/app", SessionName: "two"})
	if strings.Split(a.UserID, ":")[0] != strings.Split(b.UserID, ":")[0] {
		t.Errorf("one role, two ids: %s, %s", a.UserID, b.UserID)
	}
}

// TestGetCallerIdentityAnswersASession: a credential nobody registered, whose
// session token a session key verifies (kind-aws's per-pod credentials), is
// answered with its own role session; two sessions of one role are told apart.
func TestGetCallerIdentityAnswersASession(t *testing.T) {
	t.Parallel()
	key := []byte(strings.Repeat("k", 32))
	k, err := verify.NewSessionKey(key, "kind-aws")
	if err != nil {
		t.Fatal(err)
	}
	store := verify.NewStore()
	// The sessions' service, held: a session resolves only while it is.
	store.Add(verify.Principal{AccessKeyID: testKey, SecretKey: testSecret, ARN: roleARN, Service: "app.api"})
	store.SetSessionKey(k)
	h := sts.New(store)
	h.Log = slog.New(slog.DiscardHandler)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	for _, sid := range []string{"1b4e28ba2fa111d2883f0016d3cca427", "6fa459ea0bef4c3fa0b3f1d8c9e1e2f3"} {
		snam := "eks-dev-api-" + sid
		tok := signSession(t, key, map[string]any{
			"iss": "kind-aws", "sid": sid, "exp": time.Now().Add(time.Hour).Unix(),
			"role": roleARN, "snam": snam, "svc": "app.api",
		})
		ak, secret := k.SessionCredentials(sid)
		out, callErr := client(srv, "us-east-1", ak, secret, tok).
			GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{})
		if callErr != nil {
			t.Fatal(callErr)
		}
		if got, want := aws.ToString(out.Arn), "arn:aws:sts::111122223333:assumed-role/app/"+snam; got != want {
			t.Errorf("Arn = %q, want %q", got, want)
		}
	}

	// Past its expiration the session is ExpiredToken, as a lapsed credential.
	tok := signSession(t, key, map[string]any{
		"iss": "kind-aws", "sid": "s-old", "exp": time.Now().Add(-time.Minute).Unix(), "role": roleARN,
		"svc": "app.api",
	})
	ak, secret := k.SessionCredentials("s-old")
	_, err = client(srv, "us-east-1", ak, secret, tok).
		GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{})
	if code := apiCode(t, err); code != "ExpiredToken" {
		t.Errorf("expired session: %s, want ExpiredToken", code)
	}
}

// signSession signs claims as a session token; test-only, standing in for the
// issuer (verify's cross-check pins the format against SeaweedFS's own).
func signSession(t *testing.T, key []byte, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signing := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString(c)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(signing))
	return signing + "." + enc.EncodeToString(mac.Sum(nil))
}
