// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package sts_test

import (
	"context"
	"encoding/xml"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awssts "github.com/aws/aws-sdk-go-v2/service/sts"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/kindstack-io/localiam/internal/sts"
	"github.com/kindstack-io/localiam/verify"
)

// eksToken is what aws-iam-authenticator's token generator presigns for cluster "demo": the Go
// SDK's own presigner, with x-k8s-aws-id signed beside host.
func eksToken(t *testing.T, srvURL, token string) (string, http.Header) {
	t.Helper()
	cl := awssts.New(awssts.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(srvURL),
		Credentials:  credentials.NewStaticCredentialsProvider(testKey, testSecret, token),
	})
	req, err := awssts.NewPresignClient(cl).PresignGetCallerIdentity(context.Background(),
		&awssts.GetCallerIdentityInput{}, func(o *awssts.PresignOptions) {
			o.ClientOptions = append(o.ClientOptions, func(o *awssts.Options) {
				o.APIOptions = append(o.APIOptions, smithyhttp.AddHeaderValue("x-k8s-aws-id", "demo"))
			})
		})
	if err != nil {
		t.Fatal(err)
	}
	return req.URL, req.SignedHeader
}

// replay sends a presigned URL as an authenticator does, with the cluster
// header it was signed with.
func replay(t *testing.T, url, cluster string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cluster != "" {
		req.Header.Set("x-k8s-aws-id", cluster)
	}
	return send(t, req)
}

func TestPresignedGetCallerIdentityAnswersTheHolder(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil, rolePrincipal())
	url, signedHeader := eksToken(t, srv.URL, "")
	if signedHeader.Get("X-K8s-Aws-Id") != "demo" {
		t.Fatalf("the presigner did not sign the cluster header: %v", signedHeader)
	}
	status, body := replay(t, url, "demo")
	if status != http.StatusOK {
		t.Fatalf("status %d: %s", status, body)
	}
	var got struct {
		Result struct {
			Arn     string `xml:"Arn"`
			UserID  string `xml:"UserId"`
			Account string `xml:"Account"`
		} `xml:"GetCallerIdentityResult"`
	}
	if err := xml.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	want := "arn:aws:sts::111122223333:assumed-role/app/" + session
	if got.Result.Arn != want || got.Result.Account != "111122223333" {
		t.Errorf("answered %+v, want %s", got.Result, want)
	}
}

// A session credential's token rides in the query, and is what resolves it.
func TestPresignedGetCallerIdentityAnswersASession(t *testing.T) {
	t.Parallel()
	p := rolePrincipal()
	p.SessionToken = "sess-tok"
	srv := newServer(t, nil, p)
	url, _ := eksToken(t, srv.URL, "sess-tok")
	if status, body := replay(t, url, "demo"); status != http.StatusOK {
		t.Fatalf("status %d: %s", status, body)
	}
	url, _ = eksToken(t, srv.URL, "another")
	if status, body := replay(t, url, "demo"); status != http.StatusForbidden ||
		!strings.Contains(body, "<Code>InvalidClientTokenId</Code>") {
		t.Errorf("wrong session token: %d %s", status, body)
	}
}

// A kind-aws per-pod credential is registered nowhere: only the session token
// in the query resolves it, as the header does for a signed call.
func TestPresignedGetCallerIdentityAnswersAKeyedSession(t *testing.T) {
	t.Parallel()
	key := []byte(strings.Repeat("k", 32))
	k, err := verify.NewSessionKey(key, "kind-aws")
	if err != nil {
		t.Fatal(err)
	}
	store := verify.NewStore()
	store.Add(verify.Principal{AccessKeyID: testKey, SecretKey: testSecret, ARN: roleARN, Service: "app.api"})
	store.SetSessionKey(k)
	h := sts.New(store)
	h.Log = slog.New(slog.DiscardHandler)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	sid := "1b4e28ba2fa111d2883f0016d3cca427"
	snam := "eks-dev-api-" + sid
	tok := signSession(t, key, map[string]any{
		"iss": "kind-aws", "sid": sid, "exp": time.Now().Add(time.Hour).Unix(),
		"role": roleARN, "snam": snam, "svc": "app.api",
	})
	ak, secret := k.SessionCredentials(sid)
	cl := awssts.New(awssts.Options{
		Region: "us-east-1", BaseEndpoint: aws.String(srv.URL),
		Credentials: credentials.NewStaticCredentialsProvider(ak, secret, tok),
	})
	req, err := awssts.NewPresignClient(cl).PresignGetCallerIdentity(context.Background(),
		&awssts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatal(err)
	}
	status, body := replay(t, req.URL, "")
	if want := "assumed-role/app/" + snam; status != http.StatusOK || !strings.Contains(body, want) {
		t.Errorf("%d %s, want %s", status, body, want)
	}
}

func TestPresignedRefusals(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil, rolePrincipal())
	url, _ := eksToken(t, srv.URL, "")
	for _, c := range []struct{ name, url, cluster, code string }{
		{"another cluster", url, "other", "SignatureDoesNotMatch"},
		{"no cluster header", url, "", "SignatureDoesNotMatch"},
		{"unsigned", srv.URL + "/?Action=GetCallerIdentity&Version=2011-06-15", "demo", "MissingAuthenticationToken"},
	} {
		status, body := replay(t, c.url, c.cluster)
		if status != http.StatusForbidden || !strings.Contains(body, "<Code>"+c.code+"</Code>") {
			t.Errorf("%s: %d %s, want %s", c.name, status, body, c.code)
		}
	}
	other := newServer(t, nil, verify.Principal{AccessKeyID: "AKIDOTHER", SecretKey: "s", ARN: roleARN})
	url, _ = eksToken(t, other.URL, "")
	if status, body := replay(t, url, "demo"); !strings.Contains(body, "<Code>InvalidClientTokenId</Code>") {
		t.Errorf("unknown key: %d %s", status, body)
	}
}
