// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package sts

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// The OIDC token checks AssumeRoleWithWebIdentity makes, in the order it makes
// them. Each is a distinct error so a test can tell which one refused.
var (
	errIDTokenMalformed = errors.New("the token is not a signed JWT")
	errIDTokenAlg       = errors.New("the token's alg is not RS256 or ES256")
	errIDTokenProvider  = errors.New("no OpenIDConnect provider for the token's issuer")
	errIDTokenSignature = errors.New("the token's signature does not verify with its provider's keys")
	errIDTokenExpired   = errors.New("the token is expired")
	errIDTokenNotYet    = errors.New("the token is not yet valid")
	errIDTokenAudience  = errors.New("the token's audience is not the provider's")
)

// defaultAudience is the audience an EKS service account token for STS
// carries (IRSA's eks.amazonaws.com/audience default), and the one AWS expects
// of a provider whose client ids name nothing else.
const defaultAudience = "sts.amazonaws.com"

// Provider stands in for an IAM OIDC identity provider: the issuer whose
// tokens AssumeRoleWithWebIdentity accepts, the keys they must be signed
// with, and the audience they must carry. The keys are given, not fetched:
// a cluster's service account issuer is its API server, whose JWKS
// (`kubectl get --raw /openid/v1/jwks`) needs a credential to read, and a
// stand-in that fetched keys would trust whatever answered.
type Provider struct {
	Issuer   string          `yaml:"issuer"`
	Audience string          `yaml:"audience,omitempty"`
	JWKS     json.RawMessage `yaml:"-"`
	keys     []jwk
}

// jwk is one key of a JWKS, the RSA and P-256 ones a Kubernetes or EKS issuer
// publishes.
type jwk struct {
	pub crypto.PublicKey
	kid string
}

// jwkJSON is one key of a JWKS document, as written.
type jwkJSON struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// parseJWKS reads a JWKS document. A key of a type it does not verify with is
// skipped, as a client skips one; a set with no usable key is an error, since
// it would refuse every token.
func parseJWKS(raw []byte) ([]jwk, error) {
	var set struct {
		Keys []jwkJSON `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	var keys []jwk
	for _, k := range set.Keys {
		pub, err := k.publicKey()
		switch {
		case errors.Is(err, errSkipKey):
		case err != nil:
			return nil, err
		default:
			keys = append(keys, jwk{kid: k.Kid, pub: pub})
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks: no RSA or P-256 signing key")
	}
	return keys, nil
}

// errSkipKey is a key of a kind or use the verifier does not check with, which
// a client skips rather than refusing the set.
var errSkipKey = errors.New("jwks: key skipped")

// publicKey is k's key, or errSkipKey.
func (k jwkJSON) publicKey() (crypto.PublicKey, error) {
	switch {
	case k.Use != "" && k.Use != "sig":
		return nil, errSkipKey
	case k.Kty == "RSA":
		return k.rsa()
	case k.Kty == "EC" && k.Crv == "P-256":
		return k.p256()
	}
	return nil, errSkipKey
}

func (k jwkJSON) rsa() (*rsa.PublicKey, error) {
	n, err1 := b64Int(k.N)
	e, err2 := b64Int(k.E)
	if err1 != nil || err2 != nil || !e.IsInt64() || e.Int64() < 3 || n.BitLen() < 2048 {
		return nil, fmt.Errorf("jwks: RSA key %q is malformed or under 2048 bits", k.Kid)
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

func (k jwkJSON) p256() (*ecdsa.PublicKey, error) {
	x, err1 := base64.RawURLEncoding.DecodeString(k.X)
	y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
		return nil, fmt.Errorf("jwks: EC key %q is not a P-256 point", k.Kid)
	}
	// The uncompressed encoding, 0x04 then X and Y; parsing it checks the point
	// is on the curve.
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return nil, fmt.Errorf("jwks: EC key %q is not a P-256 point", k.Kid)
	}
	return pub, nil
}

func b64Int(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, errors.New("not base64url")
	}
	return new(big.Int).SetBytes(b), nil
}

// idClaims are the claims of a web identity token that STS reads.
type idClaims struct {
	Expires   *int64   `json:"exp"`
	NotBefore *int64   `json:"nbf"`
	Issuer    string   `json:"iss"`
	Subject   string   `json:"sub"`
	Audience  audience `json:"aud"`
}

// audience is aud, a string or an array of them.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// verifyIDToken checks token against the providers and returns its claims and
// the provider that signed it. The issuer picks the provider before any
// signature is checked, as STS looks a provider up by the token's iss.
func verifyIDToken(token string, providers map[string]*Provider, now time.Time) (idClaims, *Provider, error) {
	parts, header, c, err := parseIDToken(token)
	if err != nil {
		return c, nil, err
	}
	p := providers[c.Issuer]
	if p == nil {
		return c, nil, errIDTokenProvider
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return c, nil, errIDTokenMalformed
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !p.verifies(header.Alg, header.Kid, digest[:], sig) {
		return c, nil, errIDTokenSignature
	}
	switch {
	case now.Unix() >= *c.Expires:
		return c, nil, errIDTokenExpired
	case c.NotBefore != nil && now.Unix() < *c.NotBefore:
		return c, nil, errIDTokenNotYet
	}
	want := p.Audience
	if want == "" {
		want = defaultAudience
	}
	for _, a := range c.Audience {
		if a == want {
			return c, p, nil
		}
	}
	return c, nil, errIDTokenAudience
}

// idHeader is the JOSE header of a web identity token.
type idHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

// parseIDToken splits token and decodes its header and claims, refusing an alg
// it does not verify before reading further.
func parseIDToken(token string) ([]string, idHeader, idClaims, error) {
	var (
		h idHeader
		c idClaims
	)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, h, c, errIDTokenMalformed
	}
	if err := decodeJWTSegment(parts[0], &h); err != nil {
		return nil, h, c, errIDTokenMalformed
	}
	if h.Alg != "RS256" && h.Alg != "ES256" {
		return nil, h, c, errIDTokenAlg
	}
	if err := decodeJWTSegment(parts[1], &c); err != nil || c.Expires == nil {
		return nil, h, c, errIDTokenMalformed
	}
	return parts, h, c, nil
}

// verifies reports whether any of the provider's keys of alg's type, the one
// kid names when it names one, made sig over digest.
func (p *Provider) verifies(alg, kid string, digest, sig []byte) bool {
	for _, k := range p.keys {
		if kid != "" && k.kid != "" && k.kid != kid {
			continue
		}
		switch pub := k.pub.(type) {
		case *rsa.PublicKey:
			if alg == "RS256" && rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig) == nil {
				return true
			}
		case *ecdsa.PublicKey:
			// JWS's ES256 signature is r||s, 32 bytes each, not ASN.1.
			if alg == "ES256" && len(sig) == 64 &&
				ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
				return true
			}
		}
	}
	return false
}

// decodeJWTSegment decodes one base64url JSON segment of a JWT.
func decodeJWTSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
