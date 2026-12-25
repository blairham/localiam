// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

// Package sts stands in for AWS STS's Query API over the credentials localiam
// holds, so that a workload's first check that it has an identity,
// `aws sts get-caller-identity`, is answered locally instead of reaching AWS
// with credentials AWS never issued.
//
// # What the clients send
//
// Measured, not assumed: the aws CLI v2 (2.44.2), boto3 (1.45.2, whose model
// declares protocols ["query"]) and aws-sdk-go-v2's service/sts (v1.57.1) all
// POST "/" with a form-encoded Action=GetCallerIdentity&Version=2011-06-15,
// signed with SigV4 in the Authorization header. None of them speaks STS over
// the JSON or CBOR protocols, so neither is served.
//
// The other form is a presigned GET: an EKS token (`aws eks get-token`,
// aws-iam-authenticator) is a GetCallerIdentity URL presigned with
// x-k8s-aws-id signed, which a Kubernetes authenticator replays to STS with
// that header to learn who holds it. A request with no Authorization header
// is checked that way (verify.PresignedCall).
//
// GetCallerIdentity and GetAccessKeyInfo are answered over the credentials the
// store holds. AssumeRole, GetSessionToken and AssumeRoleWithWebIdentity (whose
// OIDC token is checked in oidc.go, and which is unsigned) issue sessions in the format the store's
// session key verifies (issue.go), decided by a Trust; without a session key
// they, like every other action, are InvalidAction, which is what AWS says for
// an action it does not have: a client fails loudly rather than getting
// credentials nothing could verify.
package sts

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/kindstack-io/localiam/verify"
)

// Version is the only STS API version there is.
const Version = "2011-06-15"

// xmlns is the namespace every STS response carries.
const xmlns = "https://sts.amazonaws.com/doc/" + Version + "/"

// The actions answered.
const (
	actionGetCallerIdentity = "GetCallerIdentity"
	actionAssumeRole        = "AssumeRole"
	actionGetSessionToken   = "GetSessionToken"
	actionWebIdentity       = "AssumeRoleWithWebIdentity"
	actionAccessKeyInfo     = "GetAccessKeyInfo"
)

// codeBadSignature is AWS's code for every signature it will not accept,
// stale ones included.
const codeBadSignature = "SignatureDoesNotMatch"

// maxBody bounds a request body: a GetCallerIdentity body is 43 bytes, and the
// largest STS request (AssumeRole with a session policy) is a few KiB.
const maxBody = 64 << 10

// Handler answers the STS Query API.
type Handler struct {
	Store *verify.Store
	Now   func() time.Time
	Log   *slog.Logger
	// trust decides AssumeRole; see SetTrust.
	trust atomic.Pointer[Trust]
}

// New returns a Handler over store.
func New(store *verify.Store) *Handler {
	return &Handler{Store: store, Now: func() time.Time { return time.Now().UTC() }, Log: slog.Default()}
}

// ServeHTTP handles one Query API call.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := requestID()
	w.Header().Set("X-Amzn-Requestid", reqID)
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		writeError(w, reqID, http.StatusBadRequest, "MalformedInput", "The request body could not be read.")
		return
	}
	// AssumeRoleWithWebIdentity is unsigned: the SDKs send it with anonymous
	// credentials, since the web identity token is the credential. It is
	// answered before any signature is looked for, signed or not, as AWS does.
	if params, perr := queryParams(r, body); perr == nil && params.Get("Action") == actionWebIdentity {
		h.answerWebIdentity(w, reqID, params)
		return
	}
	exp := verify.RequestExpectation{Service: "sts"}
	res, err := verify.APICall(r, body, exp, h.Store, h.Now())
	token := r.Header.Get("X-Amz-Security-Token")
	if errors.Is(err, verify.ErrMissingAuth) {
		// No Authorization header: a presigned call, as an EKS token is
		// (`aws eks get-token`, aws-iam-authenticator), replayed by whatever
		// verifies it with the x-k8s-aws-id header it signed.
		res, err = verify.PresignedCall(r, exp, h.Store, h.Now())
		token = r.URL.Query().Get("X-Amz-Security-Token")
	}
	if err != nil {
		status, code, msg := errorFor(err)
		// Only the code: the error quotes the caller's own Authorization
		// header and dates, which are the request's to send, not the log's
		// to keep.
		h.Log.Info("localiam: sts call refused", "code", code, "requestId", reqID)
		writeError(w, reqID, status, code, msg)
		return
	}
	params, err := queryParams(r, body)
	if err != nil {
		writeError(w, reqID, http.StatusBadRequest, "MalformedInput", "The request parameters could not be parsed.")
		return
	}
	action := params.Get("Action")
	switch action {
	case actionGetCallerIdentity, actionAssumeRole, actionGetSessionToken, actionAccessKeyInfo:
	default:
		writeError(w, reqID, http.StatusBadRequest, "InvalidAction",
			fmt.Sprintf("Could not find operation %s for version %s", action, Version))
		return
	}
	// APICall just resolved it, a held key or a session token's: an error here
	// is a principal removed in between, refused as any unknown key is.
	p, err := h.Store.Resolve(res.AccessKeyID, token)
	if err != nil {
		status, code, msg := errorFor(err)
		writeError(w, reqID, status, code, msg)
		return
	}
	if action == actionAccessKeyInfo {
		h.answerAccessKeyInfo(w, reqID, p, params)
		return
	}
	if action != actionGetCallerIdentity {
		h.answerIssue(w, reqID, action, p, params)
		return
	}
	id := CallerIdentity(p)
	// A session's ARN is its token's claims, which the caller wrote: no line
	// breaks reach the log.
	h.Log.Info("localiam: sts GetCallerIdentity", "accessKeyId", res.AccessKeyID, "arn", oneLine(id.Arn))
	writeXML(w, http.StatusOK, getCallerIdentityResponse{
		Xmlns:    xmlns,
		Result:   id,
		Metadata: responseMetadata{RequestID: reqID},
	})
}

// answerIssue answers an action that issues a credential.
func (h *Handler) answerIssue(w http.ResponseWriter, reqID, action string, p verify.Principal, params url.Values) {
	// Without a session key there is nothing to sign a credential with, so the
	// action is one this stand-in does not have, whatever its parameters.
	if h.Store.SessionKey() == nil {
		writeError(w, reqID, http.StatusBadRequest, "InvalidAction", fmt.Sprintf(
			"Could not find operation %s for version %s (localiam issues credentials only with -session-key-file)",
			action, Version,
		))
		return
	}
	var (
		out  any
		aerr *apiError
	)
	// The logged name is a literal, never the request's Action: log lines carry
	// nothing the caller wrote but what oneLine has cleaned.
	name := actionGetSessionToken
	if action == actionAssumeRole {
		name = actionAssumeRole
		out, aerr = h.assumeRole(p, params)
	} else {
		out, aerr = h.getSessionToken(p, params)
	}
	if aerr != nil {
		h.Log.Info("localiam: sts call refused", "action", name, "code", aerr.code,
			"arn", oneLine(CallerIdentity(p).Arn))
		writeError(w, reqID, aerr.status, aerr.code, aerr.msg)
		return
	}
	h.Log.Info("localiam: sts credential issued", "action", name, "arn", oneLine(CallerIdentity(p).Arn),
		"role", oneLine(params.Get("RoleArn")))
	switch r := out.(type) {
	case assumeRoleResponse:
		r.Metadata = responseMetadata{RequestID: reqID}
		out = r
	case getSessionTokenResponse:
		r.Metadata = responseMetadata{RequestID: reqID}
		out = r
	}
	writeXML(w, http.StatusOK, out)
}

// SetTrust replaces the trust AssumeRole is decided by; nil trusts nobody.
func (h *Handler) SetTrust(t *Trust) { h.trust.Store(t) }

// Trust is the trust AssumeRole is decided by, nil when it trusts nobody.
func (h *Handler) Trust() *Trust { return h.trust.Load() }

// oneLine is s with its line breaks removed, for a log line.
func oneLine(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\r", "")
}

// queryParams are the call's parameters: the form body of a POST, and the
// query string of either method, as the Query protocol allows both.
func queryParams(r *http.Request, body []byte) (url.Values, error) {
	params := r.URL.Query()
	if r.Method == http.MethodPost {
		form, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, err
		}
		for k, vs := range form {
			params[k] = append(params[k], vs...)
		}
	}
	return params, nil
}

// errorFor maps a verification failure onto the error AWS STS answers with.
// The codes and messages are AWS's own (InvalidClientTokenId's, without a
// closing period, as real STS answered it on 2026-12-17), because clients branch on the code:
// the AWS CLI prints it, and the SDKs raise a typed error from it.
func errorFor(err error) (status int, code, msg string) {
	switch {
	case errors.Is(err, verify.ErrMissingAuth):
		return http.StatusForbidden, "MissingAuthenticationToken", "Request is missing Authentication Token"
	case errors.Is(err, verify.ErrIncompleteSignature), errors.Is(err, verify.ErrMalformed):
		return http.StatusBadRequest, "IncompleteSignature", "The request signature does not conform to AWS standards."
	case errors.Is(err, verify.ErrUnknownKey), errors.Is(err, verify.ErrSessionMismatch):
		return http.StatusForbidden, "InvalidClientTokenId", "The security token included in the request is invalid"
	case errors.Is(err, verify.ErrCredExpired):
		return http.StatusForbidden, "ExpiredToken", "The security token included in the request is expired"
	case errors.Is(err, verify.ErrExpired):
		return http.StatusForbidden, codeBadSignature, "Signature expired: " + err.Error()
	case errors.Is(err, verify.ErrNotYetValid):
		return http.StatusForbidden, codeBadSignature, "Signature not yet current: " + err.Error()
	case errors.Is(err, verify.ErrWrongScope):
		return http.StatusForbidden, codeBadSignature, "Credential should be scoped to correct service: 'sts'. " +
			err.Error()
	default:
		return http.StatusForbidden, codeBadSignature,
			"The request signature we calculated does not match the signature you provided. " +
				"Check your AWS Secret Access Key and signing method. Consult the service documentation for details."
	}
}

// Identity is GetCallerIdentityResult.
type Identity struct {
	Arn     string `xml:"Arn"`
	UserID  string `xml:"UserId"`
	Account string `xml:"Account"`
}

// CallerIdentity is who a principal is, in the shapes real STS answers with:
//
//	role  arn:aws:iam::111122223333:role/path/app  -> arn:aws:sts::111122223333:assumed-role/app/<session>
//	                                                  UserId AROA...:<session>
//	user  arn:aws:iam::111122223333:user/ci        -> the same ARN, UserId AIDA...
//	root  arn:aws:iam::111122223333:root           -> the same ARN, UserId 111122223333
//
// An assumed-role ARN drops the role's path, as AWS's does. The role and user
// ids are derived from the ARN, so they are stable across restarts and the
// same for every session of a role, as real unique ids are.
func CallerIdentity(p verify.Principal) Identity {
	parts := strings.SplitN(p.ARN, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" {
		return Identity{Arn: p.ARN, UserID: uniqueID("AIDA", p.ARN)}
	}
	partition, account, resource := parts[1], parts[4], parts[5]
	switch {
	case parts[2] == "iam" && strings.HasPrefix(resource, "role/"):
		name := resource[strings.LastIndex(resource, "/")+1:]
		session := sessionName(p)
		return Identity{
			Arn:     fmt.Sprintf("arn:%s:sts::%s:assumed-role/%s/%s", partition, account, name, session),
			UserID:  uniqueID("AROA", roleARN(partition, account, name)) + ":" + session,
			Account: account,
		}
	case parts[2] == "sts" && strings.HasPrefix(resource, "assumed-role/"):
		rs := strings.SplitN(strings.TrimPrefix(resource, "assumed-role/"), "/", 2)
		session := sessionName(p)
		if len(rs) == 2 {
			session = rs[1]
		}
		return Identity{
			Arn:     p.ARN,
			UserID:  uniqueID("AROA", roleARN(partition, account, rs[0])) + ":" + session,
			Account: account,
		}
	case parts[2] == "iam" && resource == "root":
		return Identity{Arn: p.ARN, UserID: account, Account: account}
	default:
		return Identity{Arn: p.ARN, UserID: uniqueID("AIDA", p.ARN), Account: account}
	}
}

// roleARN is a role's ARN without its path, so the role id does not depend on
// which form of the ARN a principal was registered with.
func roleARN(partition, account, name string) string {
	return fmt.Sprintf("arn:%s:iam::%s:role/%s", partition, account, name)
}

// sessionName is the principal's role session, falling back to its service
// and then its key: STS always names a session, so something must stand in.
func sessionName(p verify.Principal) string {
	switch {
	case p.SessionName != "":
		return p.SessionName
	case p.Service != "":
		return p.Service
	default:
		return p.AccessKeyID
	}
}

// uniqueID is an IAM unique id: a four-letter prefix naming the kind (AROA a
// role, AIDA a user) and 17 characters of uppercase base32, 21 in all, as
// AWS's are.
func uniqueID(prefix, of string) string {
	sum := sha256.Sum256([]byte(of))
	return prefix + base32.StdEncoding.EncodeToString(sum[:])[:17]
}

type getCallerIdentityResponse struct {
	XMLName  xml.Name         `xml:"GetCallerIdentityResponse"`
	Xmlns    string           `xml:"xmlns,attr"`
	Result   Identity         `xml:"GetCallerIdentityResult"`
	Metadata responseMetadata `xml:"ResponseMetadata"`
}

type responseMetadata struct {
	RequestID string `xml:"RequestId"`
}

type errorResponse struct {
	XMLName   xml.Name `xml:"ErrorResponse"`
	Xmlns     string   `xml:"xmlns,attr"`
	Error     errorBody
	RequestID string `xml:"RequestId"`
}

type errorBody struct {
	XMLName xml.Name `xml:"Error"`
	Type    string   `xml:"Type"`
	Code    string   `xml:"Code"`
	Message string   `xml:"Message"`
}

func writeError(w http.ResponseWriter, reqID string, status int, code, msg string) {
	writeXML(w, status, errorResponse{
		Xmlns:     xmlns,
		Error:     errorBody{Type: "Sender", Code: code, Message: msg},
		RequestID: reqID,
	})
}

func writeXML(w http.ResponseWriter, status int, v any) {
	b, err := xml.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(status)
	if _, err := w.Write(append([]byte(xml.Header), b...)); err != nil {
		slog.Warn("localiam: writing sts response", "error", err)
	}
}

// requestID is a random UUID, the shape of AWS's request ids.
func requestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) //nolint:errcheck // crypto/rand.Read never fails
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
