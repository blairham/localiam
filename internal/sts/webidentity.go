// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package sts

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"

	"github.com/kindstack-io/localiam/verify"
)

type webIdentityResponse struct {
	XMLName  xml.Name `xml:"AssumeRoleWithWebIdentityResponse"`
	Xmlns    string   `xml:"xmlns,attr"`
	Result   webIdentityResult
	Metadata responseMetadata `xml:"ResponseMetadata"`
}

type webIdentityResult struct {
	XMLName                     xml.Name        `xml:"AssumeRoleWithWebIdentityResult"`
	SubjectFromWebIdentityToken string          `xml:"SubjectFromWebIdentityToken"`
	Audience                    string          `xml:"Audience"`
	Provider                    string          `xml:"Provider"`
	AssumedRoleUser             assumedRoleUser `xml:"AssumedRoleUser"`
	Credentials                 Credentials     `xml:"Credentials"`
}

// answerWebIdentity answers AssumeRoleWithWebIdentity: IRSA's call, made with
// the projected service account token. The token is checked against the
// trust's providers (verifyIDToken), and its issuer and sub against the role's
// webIdentity: entries. The session is of the entry's service, as AssumeRole's
// is of its caller's, so it resolves only while that service is held.
func (h *Handler) answerWebIdentity(w http.ResponseWriter, reqID string, params url.Values) {
	if h.Store.SessionKey() == nil {
		writeError(w, reqID, http.StatusBadRequest, "InvalidAction", fmt.Sprintf(
			"Could not find operation %s for version %s (localiam issues credentials only with -session-key-file)",
			actionWebIdentity, Version,
		))
		return
	}
	out, aerr := h.webIdentity(params)
	if aerr != nil {
		h.Log.Info("localiam: sts call refused", "action", actionWebIdentity, "code", aerr.code,
			"role", oneLine(params.Get("RoleArn")))
		writeError(w, reqID, aerr.status, aerr.code, aerr.msg)
		return
	}
	h.Log.Info("localiam: sts credential issued", "action", actionWebIdentity,
		"subject", oneLine(out.Result.SubjectFromWebIdentityToken), "role", oneLine(params.Get("RoleArn")))
	out.Metadata = responseMetadata{RequestID: reqID}
	writeXML(w, http.StatusOK, out)
}

func (h *Handler) webIdentity(params url.Values) (webIdentityResponse, *apiError) {
	var out webIdentityResponse
	role, name, token := params.Get("RoleArn"), params.Get("RoleSessionName"), params.Get("WebIdentityToken")
	if !isRoleARN(role) {
		return out, validation(fmt.Sprintf("%q at 'roleArn' is not a role ARN", role))
	}
	if !sessionNamePattern.MatchString(name) {
		return out, validation(fmt.Sprintf("Value '%s' at 'roleSessionName' failed to satisfy constraint: "+
			"Member must satisfy regular expression pattern: [\\w+=,.@-]{2,64}", name))
	}
	if token == "" {
		return out, validation("Value null at 'webIdentityToken' failed to satisfy constraint: Member must not be null")
	}
	seconds, aerr := duration(params, maxRoleSession, maxRoleSession)
	if aerr != nil {
		return out, aerr
	}
	trust := h.trust.Load()
	claims, provider, err := verifyIDToken(token, trust.oidcProviders(), h.Now())
	switch {
	case errors.Is(err, errIDTokenExpired):
		return out, &apiError{status: http.StatusBadRequest, code: "ExpiredTokenException", msg: "Token is expired"}
	case errors.Is(err, errIDTokenProvider):
		return out, &apiError{status: http.StatusBadRequest, code: codeInvalidIdentityToken, msg: fmt.Sprintf(
			"No OpenIDConnect provider found in your account for %s", claims.Issuer,
		)}
	case errors.Is(err, errIDTokenAudience):
		return out, &apiError{status: http.StatusBadRequest, code: codeInvalidIdentityToken, msg: "Incorrect token audience"}
	case err != nil:
		return out, &apiError{status: http.StatusBadRequest, code: codeInvalidIdentityToken, msg: err.Error()}
	}
	entry, ok := trust.AllowsWebIdentity(claims.Issuer, claims.Subject, role)
	if !ok {
		return out, &apiError{
			status: http.StatusForbidden, code: codeAccessDenied,
			msg: "Not authorized to perform sts:AssumeRoleWithWebIdentity",
		}
	}
	creds, aerr := h.issue(verify.Principal{ARN: role, Service: entry.Service}, role, name, seconds)
	if aerr != nil {
		return out, aerr
	}
	id := CallerIdentity(verify.Principal{ARN: role, SessionName: name})
	aud := provider.Audience
	if aud == "" {
		aud = defaultAudience
	}
	out = webIdentityResponse{Xmlns: xmlns, Result: webIdentityResult{
		SubjectFromWebIdentityToken: claims.Subject,
		Audience:                    aud,
		Provider:                    claims.Issuer,
		AssumedRoleUser:             assumedRoleUser{Arn: id.Arn, AssumedRoleID: id.UserID},
		Credentials:                 creds,
	}}
	return out, nil
}

// codeInvalidIdentityToken is AWS's code for a web identity token it will not
// accept: malformed, badly signed, from an unknown provider or for another
// audience. An expired one is ExpiredTokenException instead.
const codeInvalidIdentityToken = "InvalidIdentityToken"

type accessKeyInfoResponse struct {
	XMLName  xml.Name `xml:"GetAccessKeyInfoResponse"`
	Xmlns    string   `xml:"xmlns,attr"`
	Result   accessKeyInfoResult
	Metadata responseMetadata `xml:"ResponseMetadata"`
}

type accessKeyInfoResult struct {
	XMLName xml.Name `xml:"GetAccessKeyInfoResult"`
	Account string   `xml:"Account"`
}

// accessKeyIDPattern is AccessKeyId's, AWS's [\w]+ up to 128, without AWS's minimum
// of 16: localiam's keys are whatever its principals name, AWS's own
// example key (AKIDEXAMPLE, 11) among them.
var accessKeyIDPattern = regexp.MustCompile(`^\w{1,128}$`)

// answerAccessKeyInfo answers GetAccessKeyInfo. AWS decodes the account from
// any key id it issued; localiam's key ids are arbitrary strings, so it
// answers from what it holds: the caller's own key, session or not, and every
// key in the store. A session key in someone else's hands is not held
// anywhere (its token is the credential), so it is not known here.
func (h *Handler) answerAccessKeyInfo(w http.ResponseWriter, reqID string, caller verify.Principal, params url.Values) {
	id := params.Get("AccessKeyId")
	if !accessKeyIDPattern.MatchString(id) {
		writeError(w, reqID, http.StatusBadRequest, "ValidationError", fmt.Sprintf(
			"Value '%s' at 'accessKeyId' failed to satisfy constraint: "+
				"Member must satisfy regular expression pattern: [\\w]+ of length up to 128", id,
		))
		return
	}
	var account string
	if id == caller.AccessKeyID {
		account = CallerIdentity(caller).Account
	} else if p, ok := h.Store.Lookup(id); ok {
		account = CallerIdentity(p).Account
	}
	if account == "" {
		writeError(w, reqID, http.StatusBadRequest, "InvalidParameterValue",
			"localiam holds no access key with that id, and cannot decode an account from one")
		return
	}
	writeXML(w, http.StatusOK, accessKeyInfoResponse{
		Xmlns: xmlns, Result: accessKeyInfoResult{Account: account}, Metadata: responseMetadata{RequestID: reqID},
	})
}
