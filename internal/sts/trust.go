// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package sts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/kindstack-io/localiam/verify"
)

// The fields of an ARN this package reads.
const (
	partARN    = "arn"
	serviceIAM = "iam"
	serviceSTS = "sts"
)

// Trust stands in for the roles' trust policies: for each role ARN, the
// principals that may assume it. A role it does not name cannot be assumed by
// anyone, as a role whose trust policy names nobody, so with no trust file
// AssumeRole is refused for every role.
//
// It is not an IAM policy document: no conditions, no Deny, no service
// principals. It answers the one question AssumeRole asks, and, with
// webIdentity: and providers:, the one AssumeRoleWithWebIdentity asks.
//
//	roles:
//	  arn:aws:iam::111122223333:role/reader:
//	    - arn:aws:iam::111122223333:role/app         # the role's sessions, every one
//	    - arn:aws:iam::111122223333:user/ci
//	    - arn:aws:sts::111122223333:assumed-role/app/batch-*
//
// A trailing * matches any rest; nothing else is a wildcard.
type Trust struct {
	Roles map[string][]string `yaml:"roles"`
	// WebIdentity is, for each role ARN, who may assume it with
	// AssumeRoleWithWebIdentity; see WebIdentity.
	WebIdentity map[string][]WebIdentity `yaml:"webIdentity,omitempty"`
	// Providers are the OIDC providers whose tokens it accepts.
	Providers []providerSpec `yaml:"providers,omitempty"`
	providers map[string]*Provider
}

// WebIdentity stands in for a trust policy statement with a federated
// principal: a token from Issuer whose sub matches Subject (a trailing * matches
// any rest), as IRSA's StringEquals or StringLike on "<issuer>:sub" does. The
// session is of Service, the localiam service whose spec authorizes it and
// which must be held for it to resolve, as AssumeRole's is its caller's.
//
//	webIdentity:
//	  arn:aws:iam::111122223333:role/web:
//	    - issuer: https://kubernetes.default.svc.cluster.local
//	      subject: system:serviceaccount:shop:web
//	      service: web
//	providers:
//	  - issuer: https://kubernetes.default.svc.cluster.local
//	    audience: sts.amazonaws.com   # the default
//	    jwks: {"keys": [...]}         # kubectl get --raw /openid/v1/jwks
type WebIdentity struct {
	Issuer  string `yaml:"issuer"`
	Subject string `yaml:"subject"`
	Service string `yaml:"service"`
}

// providerSpec is a providers: entry as written: its jwks is the JWKS
// document, JSON being YAML.
type providerSpec struct {
	Issuer   string    `yaml:"issuer"`
	Audience string    `yaml:"audience,omitempty"`
	JWKS     yaml.Node `yaml:"jwks"`
}

// ParseTrust reads a trust file. Unknown keys are an error, so a misspelled
// one is not a role nobody may assume.
func ParseTrust(raw []byte) (*Trust, error) {
	var t Trust
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("trust: %w", err)
	}
	for role, ps := range t.Roles {
		if !isRoleARN(role) {
			return nil, fmt.Errorf("trust: %q is not a role ARN", role)
		}
		for _, p := range ps {
			if p == "" || strings.Contains(strings.TrimSuffix(p, "*"), "*") {
				return nil, fmt.Errorf("trust: role %s: principal %q (only a trailing * is a wildcard)", role, p)
			}
		}
	}
	if err := t.parseWebIdentity(); err != nil {
		return nil, err
	}
	return &t, nil
}

// Allows reports whether p may assume role. A principal is named by the ARN
// it was registered with, by the ARN GetCallerIdentity answers for it, or,
// for a role's session, by the role's ARN, as a trust policy names a role to
// mean every session of it.
func (t *Trust) Allows(p verify.Principal, role string) bool {
	if t == nil {
		return false
	}
	names := []string{p.ARN, CallerIdentity(p).Arn}
	if r := sessionRole(p); r != "" {
		names = append(names, r)
	}
	for _, pattern := range t.Roles[role] {
		for _, n := range names {
			if prefix, ok := strings.CutSuffix(pattern, "*"); ok && strings.HasPrefix(n, prefix) || pattern == n {
				return true
			}
		}
	}
	return false
}

// sessionRole is the IAM role ARN, without its path, of a principal that is a
// role's session: a role principal, or one registered by its assumed-role ARN.
func sessionRole(p verify.Principal) string {
	parts := strings.SplitN(p.ARN, ":", 6)
	if len(parts) != 6 || parts[0] != partARN {
		return ""
	}
	partition, account, resource := parts[1], parts[4], parts[5]
	switch {
	case parts[2] == serviceIAM && strings.HasPrefix(resource, "role/"):
		return roleARN(partition, account, resource[strings.LastIndex(resource, "/")+1:])
	case parts[2] == serviceSTS && strings.HasPrefix(resource, "assumed-role/"):
		name, _, _ := strings.Cut(strings.TrimPrefix(resource, "assumed-role/"), "/")
		return roleARN(partition, account, name)
	}
	return ""
}

// isRoleARN reports whether s is arn:<partition>:iam::<account>:role/<path/name>.
func isRoleARN(s string) bool {
	parts := strings.SplitN(s, ":", 6)
	return len(parts) == 6 && parts[0] == partARN && parts[1] != "" && parts[2] == serviceIAM && parts[3] == "" &&
		parts[4] != "" && strings.HasPrefix(parts[5], "role/") && len(parts[5]) > len("role/")
}

// parseWebIdentity checks the webIdentity: and providers: sections and reads
// each provider's keys.
func (t *Trust) parseWebIdentity() error {
	if err := t.parseProviders(); err != nil {
		return err
	}
	for role, ws := range t.WebIdentity {
		if !isRoleARN(role) {
			return fmt.Errorf("trust: %q is not a role ARN", role)
		}
		for _, w := range ws {
			switch {
			case t.providers[w.Issuer] == nil:
				return fmt.Errorf("trust: role %s: issuer %q is not a listed provider", role, w.Issuer)
			case w.Subject == "" || strings.Contains(strings.TrimSuffix(w.Subject, "*"), "*"):
				return fmt.Errorf("trust: role %s: subject %q (only a trailing * is a wildcard)", role, w.Subject)
			case w.Service == "":
				return fmt.Errorf("trust: role %s: subject %s names no service", role, w.Subject)
			}
		}
	}
	return nil
}

// parseProviders reads each provider's keys.
func (t *Trust) parseProviders() error {
	t.providers = map[string]*Provider{}
	for _, s := range t.Providers {
		if s.Issuer == "" {
			return errors.New("trust: a provider names no issuer")
		}
		if t.providers[s.Issuer] != nil {
			return fmt.Errorf("trust: provider %s is listed twice", s.Issuer)
		}
		var doc any
		if err := s.JWKS.Decode(&doc); err != nil || doc == nil {
			return fmt.Errorf("trust: provider %s: jwks is not a JWKS document", s.Issuer)
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return fmt.Errorf("trust: provider %s: %w", s.Issuer, err)
		}
		keys, err := parseJWKS(raw)
		if err != nil {
			return fmt.Errorf("trust: provider %s: %w", s.Issuer, err)
		}
		t.providers[s.Issuer] = &Provider{Issuer: s.Issuer, Audience: s.Audience, JWKS: raw, keys: keys}
	}
	return nil
}

// AllowsWebIdentity is the entry that lets a token from issuer with subject
// sub assume role, if one does.
func (t *Trust) AllowsWebIdentity(issuer, sub, role string) (WebIdentity, bool) {
	if t == nil {
		return WebIdentity{}, false
	}
	for _, w := range t.WebIdentity[role] {
		if w.Issuer != issuer {
			continue
		}
		if prefix, ok := strings.CutSuffix(w.Subject, "*"); ok && strings.HasPrefix(sub, prefix) || w.Subject == sub {
			return w, true
		}
	}
	return WebIdentity{}, false
}

// oidcProviders are the providers by issuer; none for a nil trust.
func (t *Trust) oidcProviders() map[string]*Provider {
	if t == nil {
		return nil
	}
	return t.providers
}
