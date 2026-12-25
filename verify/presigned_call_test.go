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

// presignedVector is an EKS token's presigned GetCallerIdentity, made by a
// real minter on 2026-12-21 with AWS_ACCESS_KEY_ID=AKIDLOCALIAMEXAMPLE and the
// secret below, for cluster "demo". Cross-check vectors, as in request_test.go:
// a canonicalization bug fails them, and a changed one is a finding.
type presignedVector struct {
	name, url, token string
	signedAt         string
}

const presignedSecret = "localiam/example/secret/key/0123456789"

var presignedVectors = []presignedVector{
	{
		// `aws eks get-token --cluster-name demo --region us-east-1`, decoded
		// from its k8s-aws-v1. token: botocore's presigner, with a 60s expiry.
		name: "aws CLI 2.44.5 eks get-token",
		url: "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15" +
			"&X-Amz-Algorithm=AWS4-HMAC-SHA256" +
			"&X-Amz-Credential=AKIDLOCALIAMEXAMPLE%2F20261221%2Fus-east-1%2Fsts%2Faws4_request" +
			"&X-Amz-Date=20261221T164329Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host%3Bx-k8s-aws-id" +
			"&X-Amz-Signature=059709cc5c98e829b39de47ec95c488b04885069d8296f9e621cd94bd8ed8556",
		signedAt: "20261221T164329Z",
	},
	{
		// sts.PresignClient.PresignGetCallerIdentity with x-k8s-aws-id added
		// as aws-iam-authenticator adds it: no X-Amz-Expires, and a session
		// token in the query.
		name: "aws-sdk-go-v2 service/sts 1.57.2 presign",
		url: "https://sts.us-west-2.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15" +
			"&X-Amz-Algorithm=AWS4-HMAC-SHA256" +
			"&X-Amz-Credential=AKIDLOCALIAMEXAMPLE%2F20261221%2Fus-west-2%2Fsts%2Faws4_request" +
			"&X-Amz-Date=20261221T164410Z&X-Amz-Security-Token=sess-tok&X-Amz-SignedHeaders=host%3Bx-k8s-aws-id" +
			"&X-Amz-Signature=0b1c22e99c398fdf4e7240650e99657f728594900c459d3eea4c8a5515951d3c",
		token:    "sess-tok",
		signedAt: "20261221T164410Z",
	},
}

func (v presignedVector) request(cluster string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, v.url, nil)
	if cluster != "" {
		r.Header.Set("x-k8s-aws-id", cluster)
	}
	return r
}

func (v presignedVector) store() *verify.Store {
	s := verify.NewStore()
	s.Add(verify.Principal{
		AccessKeyID: "AKIDLOCALIAMEXAMPLE", SecretKey: presignedSecret, SessionToken: v.token,
		ARN: "arn:aws:iam::111122223333:role/app",
	})
	return s
}

func (v presignedVector) at(t *testing.T, after time.Duration) time.Time {
	t.Helper()
	at, err := time.Parse("20060102T150405Z", v.signedAt)
	if err != nil {
		t.Fatal(err)
	}
	return at.Add(after)
}

var sts = verify.RequestExpectation{Service: "sts"}

func TestPresignedCallVectors(t *testing.T) {
	for _, v := range presignedVectors {
		t.Run(v.name, func(t *testing.T) {
			res, err := verify.PresignedCall(v.request("demo"), sts, v.store(), v.at(t, 10*time.Second))
			if err != nil || res.AccessKeyID != "AKIDLOCALIAMEXAMPLE" || res.Principal != "arn:aws:iam::111122223333:role/app" {
				t.Fatalf("res %+v, err %v", res, err)
			}
			// The cluster is signed: another one's, or none, is refused.
			if _, err := verify.PresignedCall(
				v.request("other"),
				sts,
				v.store(),
				v.at(t, 10*time.Second),
			); !errors.Is(
				err,
				verify.ErrBadSignature,
			) {
				t.Errorf("another cluster: %v", err)
			}
			if _, err := verify.PresignedCall(
				v.request(""),
				sts,
				v.store(),
				v.at(t, 10*time.Second),
			); !errors.Is(
				err,
				verify.ErrBadSignature,
			) {
				t.Errorf("no cluster header: %v", err)
			}
			// A query changed after signing is refused.
			r := v.request("demo")
			r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "GetCallerIdentity", "GetSessionToken", 1)
			if _, err := verify.PresignedCall(
				r,
				sts,
				v.store(),
				v.at(t, 10*time.Second),
			); !errors.Is(
				err,
				verify.ErrBadSignature,
			) {
				t.Errorf("changed action: %v", err)
			}
		})
	}
}

// The window is X-Amz-Expires, else 15 minutes.
func TestPresignedCallWindow(t *testing.T) {
	cli, sdk := presignedVectors[0], presignedVectors[1]
	if _, err := verify.PresignedCall(
		cli.request("demo"),
		sts,
		cli.store(),
		cli.at(t, 61*time.Second),
	); !errors.Is(
		err,
		verify.ErrExpired,
	) {
		t.Errorf("CLI token after its 60s: %v", err)
	}
	if _, err := verify.PresignedCall(sdk.request("demo"), sts, sdk.store(), sdk.at(t, 14*time.Minute)); err != nil {
		t.Errorf("SDK token at 14m: %v", err)
	}
	if _, err := verify.PresignedCall(
		sdk.request("demo"),
		sts,
		sdk.store(),
		sdk.at(t, 16*time.Minute),
	); !errors.Is(
		err,
		verify.ErrExpired,
	) {
		t.Errorf("SDK token at 16m: %v", err)
	}
	if _, err := verify.PresignedCall(
		cli.request("demo"),
		sts,
		cli.store(),
		cli.at(t, -6*time.Minute),
	); !errors.Is(
		err,
		verify.ErrNotYetValid,
	) {
		t.Errorf("signed 6m in the future: %v", err)
	}
}

func TestPresignedCallRefusals(t *testing.T) {
	cli, sdk := presignedVectors[0], presignedVectors[1]
	now := cli.at(t, 10*time.Second)
	plain := httptest.NewRequest(http.MethodGet, "https://sts.amazonaws.com/?Action=GetCallerIdentity", nil)
	if _, err := verify.PresignedCall(plain, sts, cli.store(), now); !errors.Is(err, verify.ErrMissingAuth) {
		t.Errorf("unsigned: %v", err)
	}
	if _, err := verify.PresignedCall(
		cli.request("demo"),
		verify.RequestExpectation{Service: "s3"},
		cli.store(),
		now,
	); !errors.Is(
		err,
		verify.ErrWrongScope,
	) {
		t.Errorf("other service: %v", err)
	}
	if _, err := verify.PresignedCall(
		cli.request("demo"),
		verify.RequestExpectation{Service: "sts", Region: "eu-west-1"},
		cli.store(),
		now,
	); !errors.Is(
		err,
		verify.ErrWrongScope,
	) {
		t.Errorf("other region: %v", err)
	}
	if _, err := verify.PresignedCall(
		cli.request("demo"),
		sts,
		verify.NewStore(),
		now,
	); !errors.Is(
		err,
		verify.ErrUnknownKey,
	) {
		t.Errorf("unknown key: %v", err)
	}
	wrongTok := sdk
	wrongTok.token = "another"
	if _, err := verify.PresignedCall(
		sdk.request("demo"),
		sts,
		wrongTok.store(),
		sdk.at(t, time.Minute),
	); !errors.Is(
		err,
		verify.ErrSessionMismatch,
	) {
		t.Errorf("session token mismatch: %v", err)
	}
	expired := cli.store()
	expired.Add(verify.Principal{
		AccessKeyID: "AKIDLOCALIAMEXAMPLE", SecretKey: presignedSecret,
		ARN: "arn:aws:iam::111122223333:role/app", Expiration: now.Add(-time.Minute),
	})
	if _, err := verify.PresignedCall(cli.request("demo"), sts, expired, now); !errors.Is(err, verify.ErrCredExpired) {
		t.Errorf("lapsed credential: %v", err)
	}
	r := cli.request("demo")
	r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "host%3Bx-k8s-aws-id", "x-k8s-aws-id", 1)
	if _, err := verify.PresignedCall(r, sts, cli.store(), now); !errors.Is(err, verify.ErrMalformed) {
		t.Errorf("host not signed: %v", err)
	}
}
