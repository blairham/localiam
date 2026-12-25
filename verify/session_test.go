// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"

	"github.com/kindstack-io/localiam/verify"
)

// A session SeaweedFS's own STS minted (chrislusf/seaweedfs:4.57, `aws sts
// assume-role` against its S3 port on 2026-12-17), with the throwaway signing
// key its IAM config was given. The access key and secret are what SeaweedFS
// returned, never computed here: TestSessionCrossCheck re-derives them, so a
// change to either side's formulas fails it. A changed vector is a finding.
const (
	seaweedKey    = "FbO6EmRZsRx1c067u9IrS0+xppRKVa6GUgzc5yRkKCQ=" // gitleaks:allow (test vector)
	seaweedAK     = "ASIA6adf56c717bf6d10"                         // gitleaks:allow (test vector)
	seaweedSecret = "VBfEd469l2q7z+GmWCs3QdxPikADf8R9p1iLHfh+o1Y=" // gitleaks:allow (test vector)
	seaweedToken  = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +      // gitleaks:allow (test vector)
		"eyJpc3MiOiJraW5kLWF3cyIsInN1YiI6ImQ3OTllMGJhZmFjZDNkOGEyY2QxNDBkMjQzMDY4MTdhIiwiZXhwIjoxNzk3NTMxMDM0LCJuYmYi" +
		"OjE3OTc1Mjc0MzQsImlhdCI6MTc5NzUyNzQzNCwianRpIjoiZDc5OWUwYmFmYWNkM2Q4YTJjZDE0MGQyNDMwNjgxN2EiLCJzaWQiOiJkNzk5" +
		"ZTBiYWZhY2QzZDhhMmNkMTQwZDI0MzA2ODE3YSIsInNuYW0iOiJla3Mta2EtcG9kLTYzLWNsaS0xYjRlMjhiYS0yZmExLTExZDItODgzZi0w" +
		"MDE2ZDNjY2E0MjciLCJ0eXAiOiJzZXNzaW9uIiwicm9sZSI6ImFybjphd3M6aWFtOjoxMTExMjIyMjMzMzM6cm9sZS9jYWxsZXIiLCJyaWQi" +
		"OiJBUk9BRkM0MjRFNEI4MUU4Mjc5RjkiLCJhc3N1bWVkIjoiY2FsbGVyOmVrcy1rYS1wb2QtNjMtY2xpLTFiNGUyOGJhLTJmYTEtMTFkMi04" +
		"ODNmLTAwMTZkM2NjYTQyNyIsInByaW5jaXBhbCI6ImFybjphd3M6c3RzOjowMDAwMDAwMDAwMDA6YXNzdW1lZC1yb2xlL2NhbGxlci9la3Mt" +
		"a2EtcG9kLTYzLWNsaS0xYjRlMjhiYS0yZmExLTExZDItODgzZi0wMDE2ZDNjY2E0MjciLCJwb2wiOlsia2luZC1hd3MtYS1yZWFkIl0sImlk" +
		"cCI6IiIsImV4dF91aWQiOiJraW5kLWF3cy1hZG1pbiIsInByb3ZfaXNzIjoiIiwiYXNzdW1lZF9hdCI6IjIwMjYtMTItMTdUMTc6MTA6MzQu" +
		"MDk5MjQ1OTY2WiJ9.xPGrBrXTrGjL-6Z-nxfuddOfeqCJUwPFEotEvrIn-HM"
	seaweedIssuer  = "kind-aws"
	seaweedSession = "eks-ka-pod-63-cli-1b4e28ba-2fa1-11d2-883f-0016d3cca427"
)

func seaweedSessionKey(t *testing.T) *verify.SessionKey {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(seaweedKey)
	if err != nil {
		t.Fatal(err)
	}
	k, err := verify.NewSessionKey(raw, seaweedIssuer)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestSessionCrossCheck: the credentials a SeaweedFS session stands for are
// the ones SeaweedFS handed out, and its claims are the principal.
func TestSessionCrossCheck(t *testing.T) {
	t.Parallel()
	k := seaweedSessionKey(t)
	p, err := k.Principal(seaweedAK, seaweedToken)
	if err != nil {
		t.Fatal(err)
	}
	if p.AccessKeyID != seaweedAK || p.SecretKey != seaweedSecret {
		t.Errorf("credentials = %s / %s, want SeaweedFS's %s / %s", p.AccessKeyID, p.SecretKey, seaweedAK, seaweedSecret)
	}
	if p.ARN != "arn:aws:iam::111122223333:role/caller" || p.SessionName != seaweedSession {
		t.Errorf("ARN %q session %q", p.ARN, p.SessionName)
	}
	if want := time.Date(2026, 12, 17, 18, 10, 34, 0, time.UTC); !p.Expiration.Equal(want) {
		t.Errorf("Expiration = %s, want %s", p.Expiration, want)
	}
	if p.SessionToken != seaweedToken {
		t.Error("the principal must carry its session token")
	}
}

// sessionToken signs claims as a session token. Test-only: it stands in for
// the issuer (kind-aws's agent, or SeaweedFS's STS), whose format the
// cross-check above pins.
func sessionToken(t *testing.T, key []byte, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding
	h, err := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(signing))
	return signing + "." + enc.EncodeToString(mac.Sum(nil))
}

func sessionKey(t *testing.T) ([]byte, *verify.SessionKey) {
	t.Helper()
	key := []byte(strings.Repeat("k", 32))
	k, err := verify.NewSessionKey(key, "kind-aws")
	if err != nil {
		t.Fatal(err)
	}
	return key, k
}

// sessionClaims are session s1's claims.
func sessionClaims(exp time.Time) map[string]any {
	const sid = "s1"
	return map[string]any{
		"iss": "kind-aws", "sid": sid, "sub": sid, "exp": exp.Unix(),
		"role": "arn:aws:iam::111122223333:role/api", "snam": "eks-dev-api-" + sid, "svc": "app.api",
	}
}

// TestRDSAcceptsASessionCredential: a credential nobody registered, signed into
// an RDS token by the real signer, verifies through its session token and
// names the token's role and service.
func TestRDSAcceptsASessionCredential(t *testing.T) {
	t.Parallel()
	key, k := sessionKey(t)
	now := time.Now().UTC()
	tok := sessionToken(t, key, sessionClaims(now.Add(time.Hour)))
	ak, secret := k.SessionCredentials("s1")
	token, err := auth.BuildAuthToken(context.Background(), "mysql:3306", testRegion, "app",
		credentials.NewStaticCredentialsProvider(ak, secret, tok))
	if err != nil {
		t.Fatal(err)
	}
	store := verify.NewStore()
	store.Add(parentPrincipal())
	if _, noKey := verify.RDS(
		token,
		"mysql",
		3306,
		"app",
		testRegion,
		store,
		now,
	); !errors.Is(
		noKey,
		verify.ErrUnknownKey,
	) {
		t.Fatalf("without a session key: %v, want ErrUnknownKey", noKey)
	}
	store.SetSessionKey(k)
	res, err := verify.RDS(token, "mysql", 3306, "app", testRegion, store, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Principal != "arn:aws:iam::111122223333:role/api" || res.Service != "app.api" || res.AccessKeyID != ak {
		t.Errorf("result %+v", res)
	}
}

// TestSessionRefusals: each way a session credential is not one.
func TestSessionRefusals(t *testing.T) {
	t.Parallel()
	key, k := sessionKey(t)
	now := time.Now().UTC()
	good := sessionToken(t, key, sessionClaims(now.Add(time.Hour)))
	ak, secret := k.SessionCredentials("s1")
	otherIssuer := sessionClaims(now.Add(time.Hour))
	otherIssuer["iss"] = "someone-else"
	otherAK, _ := k.SessionCredentials("s2")
	for _, tc := range []struct {
		want  error
		name  string
		ak    string
		token string
	}{
		{
			name: "signed with another key", ak: ak, want: verify.ErrUnknownKey,
			token: sessionToken(t, []byte(strings.Repeat("x", 32)), sessionClaims(now.Add(time.Hour))),
		},
		{name: "tampered claims", ak: ak, token: tamper(good), want: verify.ErrUnknownKey},
		{name: "another issuer", ak: ak, token: sessionToken(t, key, otherIssuer), want: verify.ErrUnknownKey},
		{name: "another session's key", ak: otherAK, token: good, want: verify.ErrUnknownKey},
		{name: "not a token", ak: ak, token: "opaque", want: verify.ErrUnknownKey},
		{
			name: "expired", ak: ak, want: verify.ErrCredExpired,
			token: sessionToken(t, key, sessionClaims(now.Add(-time.Minute))),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			token, err := auth.BuildAuthToken(context.Background(), "mysql:3306", testRegion, "app",
				credentials.NewStaticCredentialsProvider(tc.ak, secret, tc.token))
			if err != nil {
				t.Fatal(err)
			}
			store := verify.NewStore()
			store.Add(parentPrincipal())
			store.SetSessionKey(k)
			if _, err := verify.RDS(token, "mysql", 3306, "app", testRegion, store, now); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// tamper rewrites the claims segment (role escalated) and keeps the signature.
func tamper(token string) string {
	parts := strings.Split(token, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1]) //nolint:errcheck // the test built it
	raw = []byte(strings.Replace(string(raw), "role/api", "role/admin", 1))
	parts[1] = base64.RawURLEncoding.EncodeToString(raw)
	return strings.Join(parts, ".")
}

// TestAHeldKeyWinsOverASession: a preloaded principal is answered as it was,
// whatever session token comes with it.
func TestAHeldKeyWinsOverASession(t *testing.T) {
	t.Parallel()
	_, k := sessionKey(t)
	store := testStore(t)
	store.SetSessionKey(k)
	p, err := store.Resolve(testAccessKey, "anything")
	if err != nil || p.ARN != testARN {
		t.Fatalf("Resolve = %+v, %v", p, err)
	}
}

func TestNewSessionKeyRefusesWeakKeys(t *testing.T) {
	t.Parallel()
	if _, err := verify.NewSessionKey(make([]byte, 31), "kind-aws"); err == nil {
		t.Error("a 31-byte key was accepted")
	}
	if _, err := verify.NewSessionKey(make([]byte, 32), ""); err == nil {
		t.Error("an empty issuer was accepted")
	}
}

// parentPrincipal is the held principal of service app.api that the test
// sessions are bound to.
func parentPrincipal() verify.Principal {
	return verify.Principal{
		AccessKeyID: testAccessKey, SecretKey: testSecretKey, ARN: "arn:aws:iam::111122223333:role/api",
		Service: "app.api",
	}
}

// TestASessionEndsWithItsService: once the store no longer holds a principal
// of the session's service, the session is an unknown key, before its expiry.
func TestASessionEndsWithItsService(t *testing.T) {
	t.Parallel()
	key, k := sessionKey(t)
	now := time.Now().UTC()
	tok := sessionToken(t, key, sessionClaims(now.Add(time.Hour)))
	ak, _ := k.SessionCredentials("s1")
	held := verify.NewStore()
	held.Add(parentPrincipal())
	held.SetSessionKey(k)
	if _, err := held.Resolve(ak, tok); err != nil {
		t.Fatalf("with its service held: %v", err)
	}
	keyless := verify.NewStore()
	keyless.ReplacePreloaded([]verify.Principal{{Service: "app.api"}})
	keyless.SetSessionKey(k)
	if _, err := keyless.Resolve(ak, tok); err != nil {
		t.Errorf("with its service held by a keyless principal: %v", err)
	}
	keyless.ReplacePreloaded([]verify.Principal{{Service: "app.other"}})
	if _, err := keyless.Resolve(ak, tok); !errors.Is(err, verify.ErrUnknownKey) {
		t.Errorf("once the keyless principal is gone: %v, want ErrUnknownKey", err)
	}
	other := parentPrincipal()
	other.Service = "app.other"
	gone := verify.NewStore()
	gone.Add(other)
	gone.SetSessionKey(k)
	if _, err := gone.Resolve(ak, tok); !errors.Is(err, verify.ErrUnknownKey) {
		t.Errorf("without its service: %v, want ErrUnknownKey", err)
	}
}
