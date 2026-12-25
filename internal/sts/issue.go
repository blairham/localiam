// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package sts

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/kindstack-io/localiam/verify"
)

// Session lifetimes, in seconds, as AWS bounds them: AssumeRole from 15
// minutes to the role's MaxSessionDuration, whose default, an hour, is the
// only one a role here has (and the cap on a chained role in AWS regardless);
// GetSessionToken from 15 minutes to 36 hours, 12 by default.
const (
	minSession          = 900
	maxRoleSession      = 3600
	defaultTokenSession = 43200
	maxTokenSession     = 129600
)

// sessionNamePattern is RoleSessionName's, AWS's [\w+=,.@-]{2,64}.
var sessionNamePattern = regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)

// Credentials is an issued credential, as STS answers it.
type Credentials struct {
	AccessKeyID     string `xml:"AccessKeyId"`
	SecretAccessKey string `xml:"SecretAccessKey"`
	SessionToken    string `xml:"SessionToken"`
	Expiration      string `xml:"Expiration"`
}

type assumedRoleUser struct {
	Arn           string `xml:"Arn"`
	AssumedRoleID string `xml:"AssumedRoleId"`
}

type assumeRoleResponse struct {
	XMLName  xml.Name `xml:"AssumeRoleResponse"`
	Xmlns    string   `xml:"xmlns,attr"`
	Result   assumeRoleResult
	Metadata responseMetadata `xml:"ResponseMetadata"`
}

type assumeRoleResult struct {
	XMLName         xml.Name        `xml:"AssumeRoleResult"`
	Credentials     Credentials     `xml:"Credentials"`
	AssumedRoleUser assumedRoleUser `xml:"AssumedRoleUser"`
}

type getSessionTokenResponse struct {
	XMLName  xml.Name `xml:"GetSessionTokenResponse"`
	Xmlns    string   `xml:"xmlns,attr"`
	Result   getSessionTokenResult
	Metadata responseMetadata `xml:"ResponseMetadata"`
}

type getSessionTokenResult struct {
	XMLName     xml.Name    `xml:"GetSessionTokenResult"`
	Credentials Credentials `xml:"Credentials"`
}

// apiError is an STS error answer.
type apiError struct {
	code, msg string
	status    int
}

// codeAccessDenied is AWS's code for a call the caller may not make.
const codeAccessDenied = "AccessDenied"

func validation(msg string) *apiError {
	return &apiError{status: http.StatusBadRequest, code: "ValidationError", msg: msg}
}

// assumeRole answers AssumeRole for caller.
//
// The credential is a session in the format the store already resolves
// (verify.SessionKey), signed with the store's session key, so it is held
// nowhere and verifies on every localiam that holds the key, SeaweedFS
// included. Its service is the caller's: a session resolves only while its
// service is held, so removing the caller's principal ends the sessions it
// chained into too, and the data planes authorize it by the caller's spec.
// Session tags and policies are accepted and not applied, as localiam's
// policy is the service's spec.
func (h *Handler) assumeRole(caller verify.Principal, params url.Values) (any, *apiError) {
	role, name := params.Get("RoleArn"), params.Get("RoleSessionName")
	if !isRoleARN(role) {
		return nil, validation(fmt.Sprintf("%q at 'roleArn' is not a role ARN", role))
	}
	if !sessionNamePattern.MatchString(name) {
		return nil, validation(fmt.Sprintf("Value '%s' at 'roleSessionName' failed to satisfy constraint: "+
			"Member must satisfy regular expression pattern: [\\w+=,.@-]{2,64}", name))
	}
	seconds, aerr := duration(params, maxRoleSession, maxRoleSession)
	if aerr != nil {
		return nil, aerr
	}
	if !h.trust.Load().Allows(caller, role) {
		return nil, &apiError{status: http.StatusForbidden, code: codeAccessDenied, msg: fmt.Sprintf(
			"User: %s is not authorized to perform: sts:AssumeRole on resource: %s", CallerIdentity(caller).Arn, role,
		)}
	}
	creds, aerr := h.issue(caller, role, name, seconds)
	if aerr != nil {
		return nil, aerr
	}
	id := CallerIdentity(verify.Principal{ARN: role, SessionName: name})
	return assumeRoleResponse{Xmlns: xmlns, Result: assumeRoleResult{
		Credentials:     creds,
		AssumedRoleUser: assumedRoleUser{Arn: id.Arn, AssumedRoleID: id.UserID},
	}}, nil
}

// getSessionToken answers GetSessionToken: a session of the caller itself,
// which AWS issues only to an IAM user or the root user.
func (h *Handler) getSessionToken(caller verify.Principal, params url.Values) (any, *apiError) {
	if caller.SessionToken != "" || sessionRole(caller) != "" {
		return nil, &apiError{
			status: http.StatusForbidden, code: codeAccessDenied,
			msg: "Cannot call GetSessionToken with session credentials",
		}
	}
	seconds, aerr := duration(params, defaultTokenSession, maxTokenSession)
	if aerr != nil {
		return nil, aerr
	}
	creds, aerr := h.issue(caller, caller.ARN, "", seconds)
	if aerr != nil {
		return nil, aerr
	}
	return getSessionTokenResponse{Xmlns: xmlns, Result: getSessionTokenResult{Credentials: creds}}, nil
}

// duration reads DurationSeconds, def when absent.
func duration(params url.Values, def, maxSeconds int) (int, *apiError) {
	raw := params.Get("DurationSeconds")
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	switch {
	case err != nil:
		return 0, validation(fmt.Sprintf("Value '%s' at 'durationSeconds' is not a number", raw))
	case n < minSession:
		return 0, validation(fmt.Sprintf("Value '%d' at 'durationSeconds' failed to satisfy constraint: "+
			"Member must have value greater than or equal to %d", n, minSession))
	case n > maxSeconds:
		return 0, validation(fmt.Sprintf("The requested DurationSeconds exceeds the MaxSessionDuration "+
			"set for this role (%d).", maxSeconds))
	}
	return n, nil
}

// issue signs a session for role, named name, of caller's service.
func (h *Handler) issue(caller verify.Principal, role, name string, seconds int) (Credentials, *apiError) {
	key := h.Store.SessionKey()
	if key == nil {
		return Credentials{}, &apiError{
			status: http.StatusBadRequest, code: "InvalidAction",
			msg: "localiam issues credentials only with -session-key-file",
		}
	}
	if caller.Service == "" {
		return Credentials{}, &apiError{status: http.StatusForbidden, code: codeAccessDenied, msg: fmt.Sprintf(
			"%s has no service, and a session localiam issues resolves only while its service is held",
			CallerIdentity(caller).Arn,
		)}
	}
	var b [16]byte
	_, _ = rand.Read(b[:]) //nolint:errcheck // crypto/rand.Read never fails
	sid := hex.EncodeToString(b[:])
	expires := h.Now().Add(time.Duration(seconds) * time.Second).UTC().Truncate(time.Second)
	claims := map[string]any{
		"iss": key.Issuer, "sid": sid, "exp": expires.Unix(), "iat": h.Now().Unix(),
		"role": role, "svc": caller.Service,
	}
	if name != "" {
		claims["snam"] = name
	}
	token, err := signSession(key.Key, claims)
	if err != nil {
		return Credentials{}, &apiError{status: http.StatusInternalServerError, code: "InternalFailure", msg: err.Error()}
	}
	ak, secret := key.SessionCredentials(sid)
	return Credentials{
		AccessKeyID: ak, SecretAccessKey: secret, SessionToken: token, Expiration: expires.Format(time.RFC3339),
	}, nil
}

// signSession is an HS256 JWT of claims, the session token format
// verify.SessionKey reads. It is written here, not shared with verify, so the
// verifier stays a separate reading of the format (TestSessionCrossCheck pins
// that one to a token SeaweedFS minted).
func signSession(key []byte, claims map[string]any) (string, error) {
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString(c)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(signing))
	return signing + "." + enc.EncodeToString(mac.Sum(nil)), nil
}
