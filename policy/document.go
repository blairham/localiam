// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// IAM policy documents, evaluated as AWS evaluates identity-based policies
// and session policies:
//
//   - A request is allowed only if some statement allows it and none denies
//     it: an explicit Deny wins over every Allow, and nothing matching is an
//     implicit deny.
//   - A session policy narrows, never widens: with one, a request must be
//     allowed by the base policies AND by the session policies, and a Deny in
//     either denies (Authorize). That is the intersection STS gives a session
//     assumed with a session policy.
//   - Action matches case-insensitively, Resource case-sensitively, both with
//     `*` (any run of characters, none included) and `?` (exactly one). In an
//     ARN a wildcard stays inside its colon-separated segment, except in the
//     last (the resource), where `arn:aws:s3:::bucket/*` reaches every key
//     whatever its slashes and colons.
//
// What it does not do, it refuses rather than approximates: a statement with a
// Condition, a Principal or a NotPrincipal fails ParseDocument. A condition
// evaluated as always true would grant what its author meant to restrict, and
// as always false would make a Deny with a condition deny nothing. A policy
// variable (${aws:username}) in a Resource fails it too under Version
// 2012-10-17, where IAM substitutes one, for the same reason: matched
// literally it matches nothing, and a Deny naming one would deny nobody.
// Under the older versions IAM matches it literally, and so does this.

// Decision is the outcome of evaluating policies for one request.
type Decision int

// The three outcomes. Only Allow permits the request.
const (
	// ImplicitDeny is no statement allowing the request.
	ImplicitDeny Decision = iota
	// Allow is a statement allowing it and none denying it.
	Allow
	// ExplicitDeny is a statement denying it, whatever allows it.
	ExplicitDeny
)

func (d Decision) String() string {
	switch d {
	case Allow:
		return "Allow"
	case ExplicitDeny:
		return "ExplicitDeny"
	default:
		return "ImplicitDeny"
	}
}

// Document is an IAM policy document. Only ParseDocument's output (or
// json.Unmarshal's, which runs ParseDocument) is valid input to Evaluate: a
// Document built by hand is not checked, and a statement with none of its
// lists set matches every request.
type Document struct {
	Version   string
	Statement []Statement
}

// UnmarshalJSON reads a policy document as ParseDocument does, refusing what
// it refuses, so a policy decoded with json.Unmarshal (a session policy from
// SessionClaims.SessionPolicy, say) is never evaluated without the checks: a
// plain decode would drop a Condition and keep an Effect of "deny".
func (d *Document) UnmarshalJSON(raw []byte) error {
	p, err := ParseDocument(raw)
	if err != nil {
		return err
	}
	*d = *p
	return nil
}

// Statement is one statement of a Document. Exactly one of Action and
// NotAction is set, and exactly one of Resource and NotResource.
type Statement struct {
	Sid         string
	Effect      string
	Action      []string
	NotAction   []string
	Resource    []string
	NotResource []string
}

// document is a Document as it is written: Statement and each list may be a
// single value or an array, and the fields the evaluator refuses are read so
// they can be refused.
type document struct {
	Version   string    `json:"Version"`
	Statement statement `json:"Statement"`
}

type statement []rawStatement

type rawStatement struct {
	Sid          string          `json:"Sid"`
	Effect       string          `json:"Effect"`
	Action       stringList      `json:"Action"`
	NotAction    stringList      `json:"NotAction"`
	Resource     stringList      `json:"Resource"`
	NotResource  stringList      `json:"NotResource"`
	Condition    json.RawMessage `json:"Condition"`
	Principal    json.RawMessage `json:"Principal"`
	NotPrincipal json.RawMessage `json:"NotPrincipal"`
}

// stringList is a policy element that is one string or an array of them.
//
// null leaves it unset, as if it were not written, so the "exactly one of"
// checks see it absent; it used to become [""], which passed them, and a
// Deny with "Action": null denied nothing while "NotAction": null allowed
// everything. An empty array or an empty string is refused, as AWS refuses
// both: a list that names nothing is never what its author meant.
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		return nil
	}
	var many []string
	if bytes.HasPrefix(b, []byte("[")) {
		if err := json.Unmarshal(b, &many); err != nil {
			return err
		}
	} else {
		var one string
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		many = []string{one}
	}
	if len(many) == 0 {
		return errors.New("an empty list")
	}
	if slices.Contains(many, "") {
		return errors.New("an empty string")
	}
	*l = many
	return nil
}

// UnmarshalJSON reads a Statement element, one statement object or an array
// of them, each with only the keys IAM defines (statementKeys), none twice.
func (s *statement) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		return nil
	}
	var raws []json.RawMessage
	if bytes.HasPrefix(b, []byte("[")) {
		if err := json.Unmarshal(b, &raws); err != nil {
			return err
		}
	} else {
		raws = []json.RawMessage{b}
	}
	out := make(statement, 0, len(raws))
	for i, raw := range raws {
		if err := checkKeys(raw, statementKeys); err != nil {
			return fmt.Errorf("statement %d: %w", i, err)
		}
		var one rawStatement
		if err := json.Unmarshal(raw, &one); err != nil {
			return fmt.Errorf("statement %d: %w", i, err)
		}
		out = append(out, one)
	}
	*s = out
	return nil
}

// The keys a policy document and a statement may hold, spelled as IAM spells
// them. encoding/json alone would ignore any other key, fold case and let the
// last of two duplicates win, so "Conditions": {...} parsed as an unconditional
// Allow and "Condition": {...}, "Condition": null got past the refusal of a
// Condition; checkKeys refuses all three, as IAM does.
var (
	documentKeys  = []string{"Version", "Id", "Statement"}
	statementKeys = []string{
		"Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Resource", "NotResource", "Condition",
	}
)

// checkKeys reports an error unless raw is a JSON object whose keys are all in
// allowed, exactly as spelled there, and each appears once.
func checkKeys(raw []byte, allowed []string) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	seen := make(map[string]bool, len(allowed))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		switch {
		case !ok:
			return fmt.Errorf("key %v", tok)
		case !slices.Contains(allowed, key):
			return fmt.Errorf("unknown element %q", key)
		case seen[key]:
			return fmt.Errorf("element %q appears twice", key)
		}
		seen[key] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	return nil
}

// ParseDocument reads an IAM policy document from its JSON. It refuses one it
// cannot evaluate faithfully (see the comment above Decision) or that AWS
// would refuse: an Effect other than Allow or Deny, a statement without
// exactly one of Action/NotAction and one of Resource/NotResource, an empty
// list or string in one, an element IAM does not define or one written twice,
// an unknown Version.
func ParseDocument(raw []byte) (*Document, error) {
	var d document
	if err := checkKeys(raw, documentKeys); err != nil {
		return nil, fmt.Errorf("policy document: %w", err)
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("policy document: %w", err)
	}
	switch d.Version {
	case "", "2012-10-17", "2008-10-17":
	default:
		return nil, fmt.Errorf("policy document: Version %q", d.Version)
	}
	if len(d.Statement) == 0 {
		return nil, errors.New("policy document: no Statement")
	}
	out := &Document{Version: d.Version, Statement: make([]Statement, 0, len(d.Statement))}
	for i, s := range d.Statement {
		if err := s.check(d.Version); err != nil {
			return nil, fmt.Errorf("policy document: statement %d (%q): %w", i, s.Sid, err)
		}
		out.Statement = append(out.Statement, Statement{
			Sid: s.Sid, Effect: s.Effect,
			Action: s.Action, NotAction: s.NotAction, Resource: s.Resource, NotResource: s.NotResource,
		})
	}
	return out, nil
}

func (s *rawStatement) check(version string) error {
	switch {
	case version == "2012-10-17" && (hasVariable(s.Resource) || hasVariable(s.NotResource)):
		return errors.New("has a policy variable in its Resource, which this evaluator does not substitute")
	case s.Effect != "Allow" && s.Effect != "Deny":
		return fmt.Errorf("effect %q, want Allow or Deny", s.Effect)
	case (s.Action == nil) == (s.NotAction == nil):
		return errors.New("needs exactly one of Action and NotAction")
	case (s.Resource == nil) == (s.NotResource == nil):
		return errors.New("needs exactly one of Resource and NotResource")
	case present(s.Condition):
		return errors.New("has a Condition, which this evaluator does not evaluate")
	case present(s.Principal), present(s.NotPrincipal):
		return errors.New("names a Principal: a resource-based policy, which this evaluator does not evaluate")
	}
	return nil
}

// hasVariable reports whether a resource list holds a policy variable, which
// IAM substitutes under Version 2012-10-17 (and only matches literally under
// the older versions). Matched literally here it would match nothing, which is
// safe in an Allow's Resource and nowhere else: a Deny on
// arn:aws:s3:::b/${aws:username}/* would deny nobody, and a NotResource naming
// one would exclude nothing.
func hasVariable(l stringList) bool {
	return slices.ContainsFunc(l, func(v string) bool { return strings.Contains(v, "${") })
}

// present reports whether an optional element was written, null counting as
// absent.
func present(raw json.RawMessage) bool {
	return len(raw) > 0 && !bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// Evaluate is d's decision for action on resource.
func (d *Document) Evaluate(action, resource string) Decision {
	return Evaluate(action, resource, d)
}

// Evaluate is the decision of a set of policies taken together, as an
// identity's policies are: ExplicitDeny if any statement denies, else Allow if
// any allows, else ImplicitDeny. A nil document is skipped.
func Evaluate(action, resource string, docs ...*Document) Decision {
	decision := ImplicitDeny
	for _, d := range docs {
		if d == nil {
			continue
		}
		for i := range d.Statement {
			s := &d.Statement[i]
			if !s.matches(action, resource) {
				continue
			}
			// Only "Allow" grants. ParseDocument admits no other Effect, but a
			// Document built otherwise may hold one, and treating anything
			// that is not "Deny" as an Allow made "deny" grant.
			switch s.Effect {
			case "Deny":
				return ExplicitDeny
			case "Allow":
				decision = Allow
			}
		}
	}
	return decision
}

// Authorize is the decision for a session's request: base are the policies
// the session's role is granted, session its session policies, nil when it
// has none. With session policies the request must be allowed by both sets,
// as STS intersects them; a Deny in either is ExplicitDeny.
func Authorize(action, resource string, base, session []*Document) Decision {
	b := Evaluate(action, resource, base...)
	if session == nil {
		return b
	}
	s := Evaluate(action, resource, session...)
	switch {
	case b == ExplicitDeny || s == ExplicitDeny:
		return ExplicitDeny
	case b == Allow && s == Allow:
		return Allow
	default:
		return ImplicitDeny
	}
}

// S3Resource is the ARN an S3 action is authorized on: the bucket's for a
// bucket action (key empty), arn:aws:s3:::bucket, and the object's otherwise,
// arn:aws:s3:::bucket/key.
func S3Resource(bucket, key string) string {
	if key == "" {
		return "arn:aws:s3:::" + bucket
	}
	return "arn:aws:s3:::" + bucket + "/" + key
}

// matches reports whether the statement applies to action on resource.
func (s *Statement) matches(action, resource string) bool {
	if s.Action != nil && !anyMatch(s.Action, action, matchAction) {
		return false
	}
	if s.NotAction != nil && anyMatch(s.NotAction, action, matchAction) {
		return false
	}
	if s.Resource != nil && !anyMatch(s.Resource, resource, matchResource) {
		return false
	}
	if s.NotResource != nil && anyMatch(s.NotResource, resource, matchResource) {
		return false
	}
	return true
}

func anyMatch(patterns []string, value string, match func(pattern, value string) bool) bool {
	for _, p := range patterns {
		if match(p, value) {
			return true
		}
	}
	return false
}

// matchAction matches an action pattern, case-insensitively as IAM does
// (s3:getobject is s3:GetObject).
func matchAction(pattern, action string) bool {
	return glob(strings.ToLower(pattern), strings.ToLower(action))
}

// arnSegments is how many colon-separated segments an ARN has, the last
// being the resource, which may itself hold colons.
const arnSegments = 6

// matchResource matches a resource pattern. In an ARN each wildcard stays
// within its segment, but in the last, the resource, which may hold "/" and
// ":" of its own.
func matchResource(pattern, resource string) bool {
	if pattern == "*" {
		return true
	}
	pp, rp := strings.SplitN(pattern, ":", arnSegments), strings.SplitN(resource, ":", arnSegments)
	if len(pp) != arnSegments || len(rp) != arnSegments {
		return glob(pattern, resource)
	}
	for i := range pp {
		if !glob(pp[i], rp[i]) {
			return false
		}
	}
	return true
}

// glob reports whether s matches pattern, in which `*` matches any run of
// characters (none included) and `?` exactly one character. Every other
// character is literal: policy variables, and with them the 2012-10-17
// escapes `${*}`, `${?}` and `${$}`, are refused by ParseDocument where IAM
// would substitute them, so none reaches here as anything but text.
//
// The iterative form, which backtracks only to the last `*`, so a hostile
// pattern of many stars costs linear-ish time rather than exponential.
//
// A `*` in the pattern is tested before the literal case: a value may hold a
// `*` or `?` of its own (an S3 key may), and taking the pattern's `*` as a
// literal match for it records no backtrack point, so `b/secret/*` failed to
// match the key `b/secret/*x` and a Deny on that prefix let it through.
func glob(pattern, s string) bool {
	p, v := []rune(pattern), []rune(s)
	pi, vi := 0, 0
	star, mark := -1, 0
	for vi < len(v) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, vi
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]):
			pi++
			vi++
		case star >= 0:
			pi = star + 1
			mark++
			vi = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
