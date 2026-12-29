// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Session principals: credentials nobody registered, because their session
// token carries them.
//
// The format is SeaweedFS's stateless STS session (weed/iam/sts, as of 4.57),
// so one signing key lets SeaweedFS's S3 gateway and localiam verify the same
// credentials, with no store to register in and no race between an issuer
// handing a credential out and a verifier learning it:
//
//	session token  an HS256 JWT signed with the key, carrying iss, exp, sid
//	               (the session id), role, snam (the role session name)
//	access key     "ASIA" + hex(sha256("access-key:" + sid))[:16]
//	secret key     base64(HMAC-SHA256(key, "secret-key:" + sid))
//
// The secret is never in the token: only a holder of the key can derive it, so
// a token alone signs nothing. localiam reads one claim SeaweedFS does not
// write, svc, the principal's service (its spec's name).
//
// The formulas are SeaweedFS's, checked against a session its own STS minted
// (TestSessionCrossCheck); see the independence rule in the package comment.

// sessionMinKey is the shortest signing key accepted: a key is what every
// session's secret is derived from.
const sessionMinKey = 32

// Errors a session token produces. Each is reported as an unknown key: AWS
// answers a bad session token with InvalidClientTokenId, the same as for a
// key it never issued.
var (
	errSessionMalformed = errors.New("localiam: session token is not a signed session")
	errSessionSignature = errors.New("localiam: session token signature does not verify")
	errSessionIssuer    = errors.New("localiam: session token is from another issuer")
	errSessionKey       = errors.New("localiam: access key is not the session token's")
)

// SessionKey verifies session tokens: the issuer they must name and the key
// they are signed with.
type SessionKey struct {
	Issuer string
	Key    []byte
}

// LoadSessionKey reads a signing key, base64 as SeaweedFS's IAM config holds
// it, from a file.
func LoadSessionKey(path, issuer string) (*SessionKey, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-provided path
	if err != nil {
		return nil, fmt.Errorf("reading the session key: %w", err)
	}
	k, err := ParseSessionKey(raw, issuer)
	if err != nil {
		return nil, fmt.Errorf("session key %s: %w", path, err)
	}
	return k, nil
}

// ParseSessionKey is LoadSessionKey for a key file's content.
func ParseSessionKey(raw []byte, issuer string) (*SessionKey, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("not base64: %w", err)
	}
	return NewSessionKey(key, issuer)
}

// NewSessionKey is a SessionKey; the issuer is required and the key at least
// 32 bytes.
func NewSessionKey(key []byte, issuer string) (*SessionKey, error) {
	if issuer == "" {
		return nil, errors.New("session key: an issuer is required")
	}
	if len(key) < sessionMinKey {
		return nil, fmt.Errorf("session key: %d bytes, want at least %d", len(key), sessionMinKey)
	}
	return &SessionKey{Key: key, Issuer: issuer}, nil
}

// SessionCredentials are the access key and secret a session id stands for.
func (k *SessionKey) SessionCredentials(sid string) (accessKeyID, secretKey string) {
	sum := sha256.Sum256([]byte("access-key:" + sid))
	mac := hmac.New(sha256.New, k.Key)
	mac.Write([]byte("secret-key:" + sid))
	return "ASIA" + hex.EncodeToString(sum[:8]), base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// sessionClaims are the token's claims as they are written: SeaweedFS's
// (role, principal, pol and spol are what its S3 gateway authorizes with) and
// localiam's svc.
type sessionClaims struct {
	Issuer        string   `json:"iss"`
	Subject       string   `json:"sub"`
	SessionID     string   `json:"sid"`
	Role          string   `json:"role"`
	SessionName   string   `json:"snam"`
	Principal     string   `json:"principal"`
	Assumed       string   `json:"assumed"`
	Service       string   `json:"svc"`
	SessionPolicy string   `json:"spol"`
	Policies      []string `json:"pol"`
	Expires       int64    `json:"exp"`
	IssuedAt      int64    `json:"iat"`
}

// SessionClaims are what a verified session token says about its session,
// for a caller to authorize it by.
//
//   - Role is the role ARN the session is of (role), and Principal the
//     assumed-role ARN it acts as (principal), when the issuer wrote one.
//   - Policies are the names of the policies the session is granted (pol),
//     which the caller resolves to documents; SessionPolicy is the session
//     policy (spol), an IAM policy document as JSON, empty when the session
//     carries none. With one, a request must be allowed by both, as STS
//     intersects a session policy with the role's (policy.Authorize).
//   - Service is the localiam service the session belongs to (svc).
//
// Field order is fieldalignment's.
type SessionClaims struct {
	Expires       time.Time
	IssuedAt      time.Time
	Issuer        string
	Subject       string
	SessionID     string
	Role          string
	SessionName   string
	Principal     string
	Assumed       string
	Service       string
	SessionPolicy string
	Policies      []string
}

// Claims verifies a session token, signed with the key, naming the issuer and
// belonging to accessKeyID, and returns its claims. Expiry is not checked
// here, so a caller can tell a lapsed session from a forged one: Principal's
// Expiration is Expires.
func (k *SessionKey) Claims(accessKeyID, token string) (*SessionClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errSessionMalformed
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := decodeSegment(parts[0], &header); err != nil || header.Alg != "HS256" {
		return nil, errSessionMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errSessionMalformed
	}
	mac := hmac.New(sha256.New, k.Key)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, errSessionSignature
	}
	var c sessionClaims
	if err := decodeSegment(parts[1], &c); err != nil || c.SessionID == "" || c.Role == "" || c.Expires == 0 {
		return nil, errSessionMalformed
	}
	if c.Issuer != k.Issuer {
		return nil, errSessionIssuer
	}
	ak, _ := k.SessionCredentials(c.SessionID)
	if !hmac.Equal([]byte(ak), []byte(accessKeyID)) {
		return nil, errSessionKey
	}
	out := &SessionClaims{
		Issuer: c.Issuer, Subject: c.Subject, SessionID: c.SessionID, Role: c.Role, SessionName: c.SessionName,
		Principal: c.Principal, Assumed: c.Assumed, Service: c.Service, SessionPolicy: c.SessionPolicy,
		Policies: c.Policies, Expires: time.Unix(c.Expires, 0).UTC(),
	}
	if c.IssuedAt != 0 {
		out.IssuedAt = time.Unix(c.IssuedAt, 0).UTC()
	}
	return out, nil
}

// Principal is the credential a session token stands for, when it is signed
// with the key, names the issuer and belongs to accessKeyID. Its expiration
// is the token's: Verify and APICall refuse it past that, as a lapsed
// credential.
func (k *SessionKey) Principal(accessKeyID, token string) (Principal, error) {
	c, err := k.Claims(accessKeyID, token)
	if err != nil {
		return Principal{}, err
	}
	return c.principal(k, token), nil
}

// principal is the credential the claims stand for under k.
func (c *SessionClaims) principal(k *SessionKey, token string) Principal {
	ak, secret := k.SessionCredentials(c.SessionID)
	return Principal{
		AccessKeyID:  ak,
		SecretKey:    secret,
		SessionToken: token,
		ARN:          c.Role,
		Service:      c.Service,
		SessionName:  c.SessionName,
		Expiration:   c.Expires,
	}
}

// decodeSegment decodes one base64url JSON segment of a JWT.
func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
