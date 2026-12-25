// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package sts_test

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssts "github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/kindstack-io/localiam/internal/sts"
	"github.com/kindstack-io/localiam/verify"
)

const (
	readerARN = "arn:aws:iam::111122223333:role/reader"
	denied    = "AccessDenied"
	invalid   = "ValidationError"
)

// issuing is a stand-in that holds the role principal and the CI user, signs
// sessions with a key, and trusts per trust (nil: nobody).
func issuing(t *testing.T, trust string, ps ...verify.Principal) (*httptest.Server, *verify.Store) {
	t.Helper()
	k, err := verify.NewSessionKey([]byte(strings.Repeat("k", 32)), "localiam")
	if err != nil {
		t.Fatal(err)
	}
	store := verify.NewStore()
	for _, p := range ps {
		store.Add(p)
	}
	store.SetSessionKey(k)
	h := sts.New(store)
	h.Log = slog.New(slog.DiscardHandler)
	if trust != "" {
		tr, err := sts.ParseTrust([]byte(trust))
		if err != nil {
			t.Fatal(err)
		}
		h.SetTrust(tr)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, store
}

const trustReader = `roles:
  ` + readerARN + `:
    - arn:aws:iam::111122223333:role/team/app
`

func assume(
	srv *httptest.Server,
	key, secret, token, role, name string,
	seconds int32,
) (*awssts.AssumeRoleOutput, error) {
	in := &awssts.AssumeRoleInput{RoleArn: aws.String(role), RoleSessionName: aws.String(name)}
	if seconds != 0 {
		in.DurationSeconds = aws.Int32(seconds)
	}
	return client(srv, "us-east-1", key, secret, token).AssumeRole(context.Background(), in)
}

// The issued credential is a real one: the SDK signs with it, and the
// stand-in answers who it is, the role's session.
func TestAssumeRoleIssuesAWorkingCredential(t *testing.T) {
	t.Parallel()
	srv, _ := issuing(t, trustReader, rolePrincipal())
	before := time.Now()
	out, err := assume(srv, testKey, testSecret, "", readerARN, "batch-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	want := "arn:aws:sts::111122223333:assumed-role/reader/batch-1"
	if got := aws.ToString(out.AssumedRoleUser.Arn); got != want {
		t.Errorf("AssumedRoleUser.Arn = %q, want %q", got, want)
	}
	if id := aws.ToString(out.AssumedRoleUser.AssumedRoleId); !strings.HasPrefix(id, "AROA") ||
		!strings.HasSuffix(id, ":batch-1") {
		t.Errorf("AssumedRoleId = %q", id)
	}
	c := out.Credentials
	if exp := aws.ToTime(c.Expiration); exp.Before(before.Add(59*time.Minute)) || exp.After(before.Add(61*time.Minute)) {
		t.Errorf("expires %s, want an hour from now", exp)
	}
	id, err := client(srv, "us-east-1", aws.ToString(c.AccessKeyId), aws.ToString(c.SecretAccessKey),
		aws.ToString(c.SessionToken)).GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatal(err)
	}
	if got := aws.ToString(id.Arn); got != want {
		t.Errorf("the issued credential is %q, want %q", got, want)
	}
}

// Role chaining: the issued session assumes the next role, named in that
// role's trust by its assumed-role ARN.
func TestAssumeRoleChains(t *testing.T) {
	t.Parallel()
	srv, _ := issuing(t, trustReader+`  arn:aws:iam::111122223333:role/writer:
    - arn:aws:sts::111122223333:assumed-role/reader/batch-*
`, rolePrincipal())
	first, err := assume(srv, testKey, testSecret, "", readerARN, "batch-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	c := first.Credentials
	second, err := assume(srv, aws.ToString(c.AccessKeyId), aws.ToString(c.SecretAccessKey),
		aws.ToString(c.SessionToken), "arn:aws:iam::111122223333:role/writer", "wr", 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := aws.ToString(second.AssumedRoleUser.Arn); got != "arn:aws:sts::111122223333:assumed-role/writer/wr" {
		t.Errorf("chained into %q", got)
	}
	// The app's own session is not batch-*: writer does not trust it.
	_, err = assume(srv, testKey, testSecret, "", "arn:aws:iam::111122223333:role/writer", "wr", 0)
	if got := apiCode(t, err); got != denied {
		t.Errorf("untrusted chain: %q (%v)", got, err)
	}
}

func TestAssumeRoleRefusals(t *testing.T) {
	t.Parallel()
	srv, _ := issuing(t, trustReader, rolePrincipal(),
		verify.Principal{AccessKeyID: "AKIDNOSVC", SecretKey: "s", ARN: "arn:aws:iam::111122223333:role/team/app"})
	untrusted, _ := issuing(t, "", rolePrincipal())
	for _, c := range []struct {
		srv  *httptest.Server
		name string
		key  string
		role string
		sess string
		code string
		secs int32
	}{
		{untrusted, "no trust file", testKey, readerARN, "s1", denied, 0},
		{srv, "a role the trust does not name", testKey, "arn:aws:iam::111122223333:role/admin", "s1", denied, 0},
		{srv, "a caller with no service", "AKIDNOSVC", readerARN, "s1", denied, 0},
		{srv, "under 15 minutes", testKey, readerARN, "s1", invalid, 899},
		{srv, "over the role's hour", testKey, readerARN, "s1", invalid, 3601},
		{srv, "not a role ARN", testKey, "arn:aws:iam::111122223333:user/ci", "s1", invalid, 0},
		{srv, "a bad session name", testKey, readerARN, "a b", invalid, 0},
	} {
		secret := testSecret
		if c.key == "AKIDNOSVC" {
			secret = "s"
		}
		_, err := assume(c.srv, c.key, secret, "", c.role, c.sess, c.secs)
		if got := apiCode(t, err); got != c.code {
			t.Errorf("%s: %q, want %s (%v)", c.name, got, c.code, err)
		}
	}
	// The SDK's own lower bound on DurationSeconds: 900 itself is fine.
	if _, err := assume(srv, testKey, testSecret, "", readerARN, "s1", 900); err != nil {
		t.Errorf("900s: %v", err)
	}
}

// Without a session key there is nothing to sign a credential with: the
// action is refused as before this was answered.
func TestAssumeRoleWithoutASessionKeyIsInvalidAction(t *testing.T) {
	t.Parallel()
	store := verify.NewStore()
	store.Add(rolePrincipal())
	h := sts.New(store)
	h.Log = slog.New(slog.DiscardHandler)
	tr, err := sts.ParseTrust([]byte(trustReader))
	if err != nil {
		t.Fatal(err)
	}
	h.SetTrust(tr)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	_, err = assume(srv, testKey, testSecret, "", readerARN, "s1", 0)
	if got := apiCode(t, err); got != "InvalidAction" {
		t.Errorf("%q (%v)", got, err)
	}
}

// A session is bound to the caller's service: removing the caller's
// principal ends the sessions it assumed, as it ends its own.
func TestAnAssumedSessionEndsWithItsCaller(t *testing.T) {
	t.Parallel()
	srv, store := issuing(t, trustReader)
	store.ReplacePreloaded([]verify.Principal{rolePrincipal()})
	out, err := assume(srv, testKey, testSecret, "", readerARN, "s1", 0)
	if err != nil {
		t.Fatal(err)
	}
	c := out.Credentials
	cl := client(
		srv,
		"us-east-1",
		aws.ToString(c.AccessKeyId),
		aws.ToString(c.SecretAccessKey),
		aws.ToString(c.SessionToken),
	)
	if _, callErr := cl.GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{}); callErr != nil {
		t.Fatalf("while the caller is held: %v", callErr)
	}
	store.ReplacePreloaded(nil)
	_, err = cl.GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{})
	if got := apiCode(t, err); got != "InvalidClientTokenId" {
		t.Errorf("after the caller went: %q (%v)", got, err)
	}
}

func TestGetSessionToken(t *testing.T) {
	t.Parallel()
	user := verify.Principal{AccessKeyID: "AKIDCI", SecretKey: "ci-secret", ARN: userARN, Service: "ci"}
	srv, _ := issuing(t, "", user, rolePrincipal())
	out, err := client(srv, "us-east-1", "AKIDCI", "ci-secret", "").
		GetSessionToken(context.Background(), &awssts.GetSessionTokenInput{})
	if err != nil {
		t.Fatal(err)
	}
	c := out.Credentials
	if exp := aws.ToTime(c.Expiration); exp.Before(time.Now().Add(11*time.Hour + 59*time.Minute)) {
		t.Errorf("expires %s, want the default 12 hours", exp)
	}
	id, err := client(srv, "us-east-1", aws.ToString(c.AccessKeyId), aws.ToString(c.SecretAccessKey),
		aws.ToString(c.SessionToken)).GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatal(err)
	}
	if got := aws.ToString(id.Arn); got != userARN {
		t.Errorf("the session is %q, want the user %q", got, userARN)
	}
	// A role's credentials are session credentials: AWS refuses them.
	_, err = client(srv, "us-east-1", testKey, testSecret, "").
		GetSessionToken(context.Background(), &awssts.GetSessionTokenInput{})
	if got := apiCode(t, err); got != denied {
		t.Errorf("a role's GetSessionToken: %q (%v)", got, err)
	}
}

func TestParseTrust(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"an unknown key":     "role:\n  " + readerARN + ": [x]\n",
		"not a role ARN":     "roles:\n  arn:aws:iam::111122223333:user/ci: [x]\n",
		"a wildcard mid-ARN": "roles:\n  " + readerARN + ": ['arn:aws:iam::*:role/app']\n",
		"an empty principal": "roles:\n  " + readerARN + ": ['']\n",
	} {
		if _, err := sts.ParseTrust([]byte(raw)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestTrustNamesAPrincipalThreeWays(t *testing.T) {
	t.Parallel()
	app := rolePrincipal() // arn:aws:iam::111122223333:role/team/app, session eks-dev-app-a-...
	for _, c := range []struct {
		pattern string
		want    bool
	}{
		{"arn:aws:iam::111122223333:role/team/app", true},               // as registered
		{"arn:aws:iam::111122223333:role/app", true},                    // the role, without its path
		{"arn:aws:sts::111122223333:assumed-role/app/" + session, true}, // as GetCallerIdentity answers
		{"arn:aws:sts::111122223333:assumed-role/app/eks-*", true},      // a session prefix
		{"arn:aws:sts::111122223333:assumed-role/app/other", false},     // another session
		{"arn:aws:iam::111122223333:role/ap", false},                    // a prefix without *
		{"arn:aws:iam::444455556666:role/app", false},                   // another account
	} {
		tr, err := sts.ParseTrust([]byte("roles:\n  " + readerARN + ":\n    - '" + c.pattern + "'\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := tr.Allows(app, readerARN); got != c.want {
			t.Errorf("%s: %v, want %v", c.pattern, got, c.want)
		}
		if tr.Allows(app, "arn:aws:iam::111122223333:role/other") {
			t.Errorf("%s: allowed a role the trust does not name", c.pattern)
		}
	}
	var none *sts.Trust
	if none.Allows(app, readerARN) {
		t.Error("nil trust allowed")
	}
}
