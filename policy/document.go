// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
// as always false would make a Deny with a condition deny nothing; a policy
// variable (${aws:username}) is matched literally, so it matches nothing.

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

// Document is an IAM policy document.
type Document struct {
	Version   string
	Statement []Statement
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
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("[")) {
		var many []string
		if err := json.Unmarshal(b, &many); err != nil {
			return err
		}
		*l = many
		return nil
	}
	var one string
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*l = stringList{one}
	return nil
}

func (s *statement) UnmarshalJSON(b []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("[")) {
		var many []rawStatement
		if err := json.Unmarshal(b, &many); err != nil {
			return err
		}
		*s = many
		return nil
	}
	var one rawStatement
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*s = statement{one}
	return nil
}

// ParseDocument reads an IAM policy document from its JSON. It refuses one it
// cannot evaluate faithfully (see the comment above Decision) or that AWS
// would refuse: an Effect other than Allow or Deny, a statement without
// exactly one of Action/NotAction and one of Resource/NotResource, an unknown
// Version.
func ParseDocument(raw []byte) (*Document, error) {
	var d document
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
		if err := s.check(); err != nil {
			return nil, fmt.Errorf("policy document: statement %d (%q): %w", i, s.Sid, err)
		}
		out.Statement = append(out.Statement, Statement{
			Sid: s.Sid, Effect: s.Effect,
			Action: s.Action, NotAction: s.NotAction, Resource: s.Resource, NotResource: s.NotResource,
		})
	}
	return out, nil
}

func (s *rawStatement) check() error {
	switch {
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
			if s.Effect == "Deny" {
				return ExplicitDeny
			}
			decision = Allow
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
// character is literal: there is no escape, as IAM has none.
//
// The iterative form, which backtracks only to the last `*`, so a hostile
// pattern of many stars costs linear-ish time rather than exponential.
func glob(pattern, s string) bool {
	p, v := []rune(pattern), []rune(s)
	pi, vi := 0, 0
	star, mark := -1, 0
	for vi < len(v) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]):
			pi++
			vi++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, vi
			pi++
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
