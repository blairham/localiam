// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package sts_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	awssts "github.com/aws/aws-sdk-go-v2/service/sts"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/kindstack-io/localiam/internal/sts"
	"github.com/kindstack-io/localiam/verify"
)

// The tokens and the JWKS are go-jose's, not this package's: the verifier is
// checked against another implementation's signatures and key encoding, as
// verify is against the SDKs' (the independence rule, one layer over).

const (
	issuerURL = "https://kubernetes.default.svc.cluster.local"
	webSub    = "system:serviceaccount:shop:web"
	webRole   = "arn:aws:iam::111122223333:role/web"
)

var (
	rsaKey = sync.OnceValue(func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		return k
	})
	otherRSAKey = sync.OnceValue(func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		return k
	})
	ecKey = sync.OnceValue(func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		return k
	})
)

// jwks is the provider's key set, as go-jose encodes it.
func jwks(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &rsaKey().PublicKey, KeyID: "rsa-1", Algorithm: "RS256", Use: "sig"},
		{Key: &ecKey().PublicKey, KeyID: "ec-1", Algorithm: "ES256", Use: "sig"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func webTrust(t *testing.T, audience string) string {
	t.Helper()
	aud := ""
	if audience != "" {
		aud = "\n    audience: " + audience
	}
	return `webIdentity:
  ` + webRole + `:
    - issuer: ` + issuerURL + `
      subject: ` + webSub + `
      service: web
    - issuer: ` + issuerURL + `
      subject: system:serviceaccount:batch:*
      service: web
providers:
  - issuer: ` + issuerURL + aud + `
    jwks: ` + jwks(t) + `
`
}

// idToken is a service account token signed by key (an *rsa.PrivateKey signs
// RS256, an *ecdsa.PrivateKey ES256) with claims over the defaults.
func idToken(t *testing.T, key any, kid string, over map[string]any) string {
	t.Helper()
	alg := jose.RS256
	if _, ok := key.(*ecdsa.PrivateKey); ok {
		alg = jose.ES256
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := map[string]any{
		"iss": issuerURL, "sub": webSub, "aud": []string{"sts.amazonaws.com"},
		"exp": now.Add(time.Hour).Unix(), "nbf": now.Unix(), "iat": now.Unix(),
	}
	for k, v := range over {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// webHolder holds the service web, which the sessions are of.
func webHolder() verify.Principal {
	return verify.Principal{
		AccessKeyID: "AKIDWEBHOLDER0001", SecretKey: "web-holder-secret", Service: "web",
		ARN: "arn:aws:iam::111122223333:role/web-agent",
	}
}

func anonymous(srv *httptest.Server) *awssts.Client {
	return awssts.New(awssts.Options{Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), RetryMaxAttempts: 1})
}

func webIdentity(srv *httptest.Server, token, role, name string) (*awssts.AssumeRoleWithWebIdentityOutput, error) {
	return anonymous(srv).AssumeRoleWithWebIdentity(context.Background(), &awssts.AssumeRoleWithWebIdentityInput{
		RoleArn: aws.String(role), RoleSessionName: aws.String(name), WebIdentityToken: aws.String(token),
	})
}

type tokenString string

func (s tokenString) GetIdentityToken() ([]byte, error) { return []byte(s), nil }

// IRSA end to end: the SDK's web identity provider, as a pod with
// AWS_WEB_IDENTITY_TOKEN_FILE runs it, gets a credential the stand-in then
// answers as the role's session.
func TestWebIdentityIssuesAWorkingCredential(t *testing.T) {
	t.Parallel()
	for name, key := range map[string]struct {
		key any
		kid string
	}{"RS256": {rsaKey(), "rsa-1"}, "ES256": {ecKey(), "ec-1"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, _ := issuing(t, webTrust(t, ""), webHolder())
			prov := stscreds.NewWebIdentityRoleProvider(anonymous(srv), webRole,
				tokenString(idToken(t, key.key, key.kid, nil)),
				func(o *stscreds.WebIdentityRoleOptions) { o.RoleSessionName = "pod-1" })
			creds, err := prov.Retrieve(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(creds.AccessKeyID, "ASIA") || creds.SessionToken == "" ||
				time.Until(creds.Expires) > time.Hour || time.Until(creds.Expires) < 59*time.Minute {
				t.Errorf("credentials %+v", creds)
			}
			id, err := client(srv, "us-east-1", creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken).
				GetCallerIdentity(context.Background(), &awssts.GetCallerIdentityInput{})
			if err != nil {
				t.Fatal(err)
			}
			if got := aws.ToString(id.Arn); got != "arn:aws:sts::111122223333:assumed-role/web/pod-1" {
				t.Errorf("arn %s", got)
			}
		})
	}
}

func TestWebIdentityAnswersTheToken(t *testing.T) {
	t.Parallel()
	srv, _ := issuing(t, webTrust(t, ""), webHolder())
	out, err := webIdentity(srv, idToken(t, rsaKey(), "rsa-1", nil), webRole, "pod-1")
	if err != nil {
		t.Fatal(err)
	}
	if aws.ToString(out.SubjectFromWebIdentityToken) != webSub || aws.ToString(out.Provider) != issuerURL ||
		aws.ToString(out.Audience) != "sts.amazonaws.com" ||
		aws.ToString(out.AssumedRoleUser.Arn) != "arn:aws:sts::111122223333:assumed-role/web/pod-1" {
		t.Errorf("answer %+v %+v", out, out.AssumedRoleUser)
	}
	// A wildcard subject.
	if _, err := webIdentity(srv, idToken(t, rsaKey(), "rsa-1", map[string]any{
		"sub": "system:serviceaccount:batch:nightly",
	}), webRole, "pod-2"); err != nil {
		t.Errorf("batch:*: %v", err)
	}
	// A provider's own audience.
	own, _ := issuing(t, webTrust(t, "my-app"), webHolder())
	if _, err := webIdentity(own, idToken(t, rsaKey(), "rsa-1", map[string]any{"aud": "my-app"}),
		webRole, "pod-3"); err != nil {
		t.Errorf("own audience: %v", err)
	}
	if _, err := webIdentity(own, idToken(t, rsaKey(), "rsa-1", nil), webRole, "pod-3"); apiCode(t, err) !=
		"InvalidIdentityToken" {
		t.Errorf("sts audience to a provider of my-app: %v", err)
	}
}

func TestWebIdentityRefusals(t *testing.T) {
	t.Parallel()
	srv, _ := issuing(t, webTrust(t, ""), webHolder())
	past := time.Now().Add(-time.Minute).Unix()
	cases := []struct {
		name, token, role, session, want string
	}{
		{"expired", idToken(t, rsaKey(), "rsa-1", map[string]any{"exp": past}), webRole, "s1", "ExpiredTokenException"},
		{
			"not yet valid", idToken(t, rsaKey(), "rsa-1", map[string]any{"nbf": time.Now().Add(time.Hour).Unix()}),
			webRole, "s1", "InvalidIdentityToken",
		},
		{"no exp", idToken(t, rsaKey(), "rsa-1", map[string]any{"exp": nil}), webRole, "s1", "InvalidIdentityToken"},
		{
			"another audience", idToken(t, rsaKey(), "rsa-1", map[string]any{"aud": "other"}), webRole, "s1",
			"InvalidIdentityToken",
		},
		{
			"unknown issuer", idToken(t, rsaKey(), "rsa-1", map[string]any{"iss": "https://elsewhere"}), webRole, "s1",
			"InvalidIdentityToken",
		},
		{"another key", idToken(t, otherRSAKey(), "rsa-1", nil), webRole, "s1", "InvalidIdentityToken"},
		{"another key, no kid", idToken(t, otherRSAKey(), "", nil), webRole, "s1", "InvalidIdentityToken"},
		{"tampered", tamper(idToken(t, rsaKey(), "rsa-1", nil)), webRole, "s1", "InvalidIdentityToken"},
		{"garbage", "not.a.token", webRole, "s1", "InvalidIdentityToken"},
		{
			"another subject", idToken(t, rsaKey(), "rsa-1", map[string]any{"sub": "system:serviceaccount:shop:db"}),
			webRole, "s1", denied,
		},
		{"a role nobody federates", idToken(t, rsaKey(), "rsa-1", nil), readerARN, "s1", denied},
		{"bad session name", idToken(t, rsaKey(), "rsa-1", nil), webRole, "s", invalid},
		{"not a role", idToken(t, rsaKey(), "rsa-1", nil), "arn:aws:iam::111122223333:user/x", "s1", invalid},
	}
	for _, c := range cases {
		_, err := webIdentity(srv, c.token, c.role, c.session)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if got := apiCode(t, err); got != c.want {
			t.Errorf("%s: code %q, want %q (%v)", c.name, got, c.want, err)
		}
	}
	// The kid picks the key: the RSA key's token, labeled as the EC key's.
	if _, err := webIdentity(srv, idToken(t, rsaKey(), "ec-1", nil), webRole, "s1"); err == nil {
		t.Error("a token whose kid names another key was accepted")
	}
	// Without a kid, any key of the provider's may have signed it.
	if _, err := webIdentity(srv, idToken(t, rsaKey(), "", nil), webRole, "s1"); err != nil {
		t.Errorf("no kid: %v", err)
	}
}

// tamper changes the token's subject and keeps its signature.
func tamper(tok string) string {
	parts := strings.Split(tok, ".")
	parts[1] = strings.Replace(parts[1], parts[1][:4], "eyJz", 1)
	return strings.Join(parts, ".")
}

func TestWebIdentityWithoutASessionKeyIsInvalidAction(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil, webHolder())
	_, err := webIdentity(srv, idToken(t, rsaKey(), "rsa-1", nil), webRole, "s1")
	if got := apiCode(t, err); got != "InvalidAction" {
		t.Errorf("code %q, want InvalidAction (%v)", got, err)
	}
}

func TestWebIdentityWithoutTrustIsRefused(t *testing.T) {
	t.Parallel()
	srv, _ := issuing(t, "", webHolder())
	_, err := webIdentity(srv, idToken(t, rsaKey(), "rsa-1", nil), webRole, "s1")
	if got := apiCode(t, err); got != "InvalidIdentityToken" {
		t.Errorf("code %q, want InvalidIdentityToken: no provider (%v)", got, err)
	}
}

func TestParseTrustWebIdentity(t *testing.T) {
	t.Parallel()
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallSet, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &small.PublicKey, KeyID: "s"}}})
	good := webTrust(t, "")
	for name, c := range map[string]struct{ trust, want string }{
		"issuer not a provider": {strings.Replace(good, "- issuer: "+issuerURL+"\n      subject: "+webSub,
			"- issuer: https://nowhere\n      subject: "+webSub, 1), "not a listed provider"},
		"no service":     {strings.Replace(good, "      service: web\n", "", 1), "names no service"},
		"inner wildcard": {strings.Replace(good, "shop:web", "*:web", 1), "only a trailing *"},
		"not a role":     {strings.Replace(good, webRole+":", "arn:aws:iam::111122223333:user/web:", 1), "not a role ARN"},
		"no jwks":        {strings.Replace(good, "    jwks: "+jwks(t)+"\n", "", 1), "not a JWKS"},
		"small RSA key":  {strings.Replace(good, jwks(t), string(smallSet), 1), "under 2048 bits"},
		"no usable key": {
			strings.Replace(good, jwks(t), `{"keys": [{"kty": "oct", "k": "AAAA"}]}`, 1),
			"no RSA or P-256",
		},
		"twice": {good + "  - issuer: " + issuerURL + "\n    jwks: " + jwks(t) + "\n", "listed twice"},
	} {
		_, err := sts.ParseTrust([]byte(c.trust))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, err := sts.ParseTrust([]byte(good)); err != nil {
		t.Errorf("good: %v", err)
	}
}

func TestGetAccessKeyInfo(t *testing.T) {
	t.Parallel()
	other := verify.Principal{
		AccessKeyID: "AKIDOTHERACCOUNT01", SecretKey: "x", ARN: "arn:aws:iam::444455556666:user/ci", Service: "ci",
	}
	srv, _ := issuing(t, trustReader, rolePrincipal(), other)
	c := client(srv, "us-east-1", testKey, testSecret, "")
	info := func(id string) (string, error) {
		out, err := c.GetAccessKeyInfo(context.Background(), &awssts.GetAccessKeyInfoInput{AccessKeyId: aws.String(id)})
		if err != nil {
			return "", err
		}
		return aws.ToString(out.Account), nil
	}
	if got, err := info(testKey); err != nil || got != "111122223333" {
		t.Errorf("own key: %q, %v", got, err)
	}
	if got, err := info(other.AccessKeyID); err != nil || got != "444455556666" {
		t.Errorf("held key: %q, %v", got, err)
	}
	if _, err := info("AKIDNOBODYHOLDS0001"); apiCode(t, err) != "InvalidParameterValue" {
		t.Errorf("unknown key: %v", err)
	}
	if _, err := info("not-a-key"); apiCode(t, err) != invalid {
		t.Errorf("malformed key: %v", err)
	}
	// A session asks about its own key, which nothing holds but its token.
	out, err := assume(srv, testKey, testSecret, "", readerARN, "s1", 0)
	if err != nil {
		t.Fatal(err)
	}
	cr := out.Credentials
	sc := client(srv, "us-east-1", aws.ToString(cr.AccessKeyId), aws.ToString(cr.SecretAccessKey),
		aws.ToString(cr.SessionToken))
	got, err := sc.GetAccessKeyInfo(context.Background(),
		&awssts.GetAccessKeyInfoInput{AccessKeyId: cr.AccessKeyId})
	if err != nil || aws.ToString(got.Account) != "111122223333" {
		t.Errorf("own session key: %v, %v", got, err)
	}
}

// A token's alg is checked before its signature, so a token claiming HS256 (the
// alg-confusion shape: HMAC keyed with the public key) is refused as such.
func TestWebIdentityRefusesOtherAlgs(t *testing.T) {
	t.Parallel()
	srv, _ := issuing(t, webTrust(t, ""), webHolder())
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte(strings.Repeat("h", 32))},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(signer).Claims(map[string]any{
		"iss": issuerURL, "sub": webSub, "aud": "sts.amazonaws.com", "exp": time.Now().Add(time.Hour).Unix(),
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	_, err = webIdentity(srv, tok, webRole, "s1")
	if apiCode(t, err) != "InvalidIdentityToken" || !strings.Contains(err.Error(), "alg") {
		t.Errorf("HS256: %v", err)
	}
}

// An entry trusts its own issuer's tokens only: the same subject from another
// provider the trust also knows is refused.
func TestWebIdentityEntryIsPerIssuer(t *testing.T) {
	t.Parallel()
	trust := webTrust(t, "") + "  - issuer: https://other.example\n    jwks: " + jwks(t) + "\n"
	srv, _ := issuing(t, trust, webHolder())
	tok := idToken(t, rsaKey(), "rsa-1", map[string]any{"iss": "https://other.example"})
	if _, err := webIdentity(srv, tok, webRole, "s1"); apiCode(t, err) != denied {
		t.Errorf("another provider's token: %v", err)
	}
}
