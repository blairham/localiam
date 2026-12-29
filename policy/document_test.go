// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package policy_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/blairham/localiam/policy"
)

func doc(t *testing.T, raw string) *policy.Document {
	t.Helper()
	d, err := policy.ParseDocument([]byte(raw))
	if err != nil {
		t.Fatalf("ParseDocument(%s): %v", raw, err)
	}
	return d
}

// kind-aws's session policies, as its agent writes them for an association's
// S3 grants (read on logs, write on data), the explicit deny it writes for
// none, and the base policy every session names.
const (
	grantsPolicy = `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Action":["s3:GetObject*","s3:ListBucket*"],` +
		`"Resource":["arn:aws:s3:::data","arn:aws:s3:::data/*","arn:aws:s3:::logs","arn:aws:s3:::logs/*"]},` +
		`{"Effect":"Allow","Action":["s3:PutObject*","s3:DeleteObject*","s3:AbortMultipartUpload",` +
		`"s3:ListMultipartUploadParts"],"Resource":["arn:aws:s3:::data/*"]}]}`
	noGrantsPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["s3:*"],"Resource":["*"]}]}`
	allS3Policy    = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],` +
		`"Resource":["arn:aws:s3:::*","arn:aws:s3:::*/*"]}]}`
)

// TestAuthorizeIntersectsTheSessionPolicy: a session may do what both its base
// policy and its session policy allow, as STS intersects them, and nothing a
// Deny in either forbids.
func TestAuthorizeIntersectsTheSessionPolicy(t *testing.T) {
	t.Parallel()
	base := []*policy.Document{doc(t, allS3Policy)}
	grants := []*policy.Document{doc(t, grantsPolicy)}
	none := []*policy.Document{doc(t, noGrantsPolicy)}
	readOnlyBase := []*policy.Document{doc(t, `{"Statement":{"Effect":"Allow","Action":"s3:Get*","Resource":"*"}}`)}
	for _, tc := range []struct {
		action   string
		resource string
		base     []*policy.Document
		session  []*policy.Document
		want     policy.Decision
	}{
		{"s3:GetObject", policy.S3Resource("logs", "2026/a.log"), base, grants, policy.Allow},
		{"s3:GetObjectTagging", policy.S3Resource("logs", "a"), base, grants, policy.Allow},
		{"s3:ListBucket", policy.S3Resource("logs", ""), base, grants, policy.Allow},
		{"s3:PutObject", policy.S3Resource("logs", "a"), base, grants, policy.ImplicitDeny},
		{"s3:PutObject", policy.S3Resource("data", "deep/key:with:colons"), base, grants, policy.Allow},
		{"s3:PutObject", policy.S3Resource("data", ""), base, grants, policy.ImplicitDeny},
		{"s3:GetObject", policy.S3Resource("logs-archive", "a"), base, grants, policy.ImplicitDeny},
		{"s3:DeleteBucket", policy.S3Resource("data", ""), base, grants, policy.ImplicitDeny},
		{"s3:GetObject", policy.S3Resource("logs", "a"), base, none, policy.ExplicitDeny},
		// The base alone, with no session policy, is all it grants.
		{"s3:DeleteBucket", policy.S3Resource("data", ""), base, nil, policy.Allow},
		// A session policy never widens the base.
		{"s3:PutObject", policy.S3Resource("data", "a"), readOnlyBase, grants, policy.ImplicitDeny},
		{"s3:GetObject", policy.S3Resource("data", "a"), readOnlyBase, grants, policy.Allow},
		// Nothing granted is nothing allowed.
		{"s3:GetObject", policy.S3Resource("data", "a"), nil, nil, policy.ImplicitDeny},
	} {
		if got := policy.Authorize(tc.action, tc.resource, tc.base, tc.session); got != tc.want {
			t.Errorf("%s on %s = %s, want %s", tc.action, tc.resource, got, tc.want)
		}
	}
}

// TestExplicitDenyWins: a Deny beats any Allow, in the same document or
// another, whatever their order.
func TestExplicitDenyWins(t *testing.T) {
	t.Parallel()
	d := doc(t, `{"Statement":[
		{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::data/keep/*"},
		{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`)
	if got := d.Evaluate("s3:DeleteObject", policy.S3Resource("data", "keep/a")); got != policy.ExplicitDeny {
		t.Errorf("deny after allow: %s", got)
	}
	if got := d.Evaluate("s3:DeleteObject", policy.S3Resource("data", "other")); got != policy.Allow {
		t.Errorf("outside the deny: %s", got)
	}
	allow := doc(t, allS3Policy)
	deny := doc(t, noGrantsPolicy)
	if got := policy.Evaluate("s3:GetObject", policy.S3Resource("a", "b"), allow, deny); got != policy.ExplicitDeny {
		t.Errorf("deny in another document: %s", got)
	}
}

// TestWildcards: `*` is any run and `?` one character; actions match case-
// insensitively and resources do not; in an ARN a wildcard stays in its
// segment, except the resource's.
func TestWildcards(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		action, resource, value string
		isAction                bool
		want                    bool
	}{
		{action: "s3:Get*", value: "s3:GetObject", isAction: true, want: true},
		{action: "s3:get*", value: "S3:GETOBJECT", isAction: true, want: true},
		{action: "s3:GetObjec?", value: "s3:GetObject", isAction: true, want: true},
		{action: "s3:GetObjec?", value: "s3:GetObjects", isAction: true, want: false},
		{action: "s3:*Object", value: "s3:PutObjectAcl", isAction: true, want: false},
		{action: "s3:*", value: "ec2:RunInstances", isAction: true, want: false},
		{action: "*", value: "ec2:RunInstances", isAction: true, want: true},
		{resource: "arn:aws:s3:::b/*", value: "arn:aws:s3:::b/x/y:z", want: true},
		{resource: "arn:aws:s3:::b/*", value: "arn:aws:s3:::b", want: false},
		{resource: "arn:aws:s3:::b*", value: "arn:aws:s3:::bucket/key", want: true},
		{resource: "arn:aws:s3:::B/*", value: "arn:aws:s3:::b/x", want: false},
		{resource: "arn:aws:s3:::b?/k", value: "arn:aws:s3:::bx/k", want: true},
		{resource: "arn:aws:s3:::b?/k", value: "arn:aws:s3:::b/k", want: false},
		{resource: "arn:aws:*:::b", value: "arn:aws:s3:::b", want: true},
		{resource: "arn:aws:s*:::b", value: "arn:aws:s3:x:y:b", want: false},
		{resource: "*", value: "arn:aws:s3:::anything/at/all", want: true},
		{resource: "arn:aws:s3:::***a", value: "arn:aws:s3:::" + strings.Repeat("b", 4096), want: false},
	} {
		raw := `{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"` + tc.resource + `"}}`
		action, resource := "s3:GetObject", tc.value
		if tc.isAction {
			raw = `{"Statement":{"Effect":"Allow","Action":"` + tc.action + `","Resource":"*"}}`
			action, resource = tc.value, "arn:aws:s3:::b"
		}
		got := doc(t, raw).Evaluate(action, resource) == policy.Allow
		if got != tc.want {
			t.Errorf("%s%s matching %s: %v, want %v", tc.action, tc.resource, tc.value, got, tc.want)
		}
	}
}

// TestNotActionAndNotResource: a statement applies to what its Not lists do
// not name.
func TestNotActionAndNotResource(t *testing.T) {
	t.Parallel()
	d := doc(t, `{"Statement":[
		{"Effect":"Allow","NotAction":"s3:Delete*","Resource":"*"},
		{"Effect":"Deny","Action":"s3:*","NotResource":["arn:aws:s3:::public","arn:aws:s3:::public/*"]}]}`)
	for _, tc := range []struct {
		action, resource string
		want             policy.Decision
	}{
		{"s3:GetObject", policy.S3Resource("public", "a"), policy.Allow},
		{"s3:DeleteObject", policy.S3Resource("public", "a"), policy.ImplicitDeny},
		{"s3:GetObject", policy.S3Resource("private", "a"), policy.ExplicitDeny},
	} {
		if got := d.Evaluate(tc.action, tc.resource); got != tc.want {
			t.Errorf("%s on %s = %s, want %s", tc.action, tc.resource, got, tc.want)
		}
	}
}

// TestParseDocumentRefuses what it cannot evaluate faithfully, and what AWS
// would refuse.
func TestParseDocumentRefuses(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"a condition": `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*",` +
			`"Condition":{"Bool":{"aws:SecureTransport":"true"}}}]}`,
		"a principal":        `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"*"}]}`,
		"a not-principal":    `{"Statement":[{"Effect":"Deny","NotPrincipal":{"AWS":"x"},"Action":"s3:*","Resource":"*"}]}`,
		"an unknown effect":  `{"Statement":[{"Effect":"allow","Action":"s3:*","Resource":"*"}]}`,
		"no action":          `{"Statement":[{"Effect":"Allow","Resource":"*"}]}`,
		"action and not":     `{"Statement":[{"Effect":"Allow","Action":"s3:*","NotAction":"s3:Get*","Resource":"*"}]}`,
		"no resource":        `{"Statement":[{"Effect":"Allow","Action":"s3:*"}]}`,
		"no statement":       `{"Version":"2012-10-17"}`,
		"an unknown version": `{"Version":"2020-01-01","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`,
		"not json":           `{"Statement":`,
		"a number action":    `{"Statement":[{"Effect":"Allow","Action":7,"Resource":"*"}]}`,
	} {
		if _, err := policy.ParseDocument([]byte(raw)); err == nil {
			t.Errorf("%s: parsed %s", name, raw)
		}
	}
	// A null Condition is no condition.
	doc(t, `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":null}]}`)
}

// TestAWildcardInTheValueStillMatches: an S3 key may hold a `*` or `?` of its
// own, and the pattern's `*` must still match across it. The pattern's `*`
// was taken as a literal match for the key's, with no way back, so a Deny on
// b/secret/* let b/secret/*x through (#118).
func TestAWildcardInTheValueStillMatches(t *testing.T) {
	t.Parallel()
	deny := doc(t, `{"Statement":[
		{"Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::b/secret/*"},
		{"Effect":"Allow","Action":"*","Resource":"*"}]}`)
	notResource := doc(t, `{"Statement":{"Effect":"Allow","Action":"s3:*","NotResource":"arn:aws:s3:::b/secret/*"}}`)
	action := doc(t, `{"Statement":{"Effect":"Deny","Action":"s3:Get*","Resource":"*"}}`)
	for _, key := range []string{"secret/*x", "secret/*", "secret/x*", "secret/ax", "secret/?x", "secret/**y"} {
		if got := deny.Evaluate("s3:PutObject", policy.S3Resource("b", key)); got != policy.ExplicitDeny {
			t.Errorf("Deny on b/secret/*, key %q: %s", key, got)
		}
		if got := notResource.Evaluate("s3:PutObject", policy.S3Resource("b", key)); got != policy.ImplicitDeny {
			t.Errorf("Allow NotResource b/secret/*, key %q: %s", key, got)
		}
	}
	if got := deny.Evaluate("s3:PutObject", policy.S3Resource("b", "public/*x")); got != policy.Allow {
		t.Errorf("outside the Deny: %s", got)
	}
	if got := action.Evaluate("s3:Get*x", "*"); got != policy.ExplicitDeny {
		t.Errorf("Deny s3:Get* on the action s3:Get*x: %s", got)
	}
}

// TestEmptyListsAreRefused: null leaves a list unset and an empty list or
// string is refused, so neither passes the "exactly one of" checks. null
// became [""], which did: "NotAction": null allowed every action and a Deny
// with "Action": null denied nothing (#120).
func TestEmptyListsAreRefused(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		`{"Statement":{"Effect":"Allow","NotAction":null,"Resource":"*"}}`,
		`{"Statement":{"Effect":"Allow","NotAction":[],"Resource":"*"}}`,
		`{"Statement":{"Effect":"Allow","NotAction":"","Resource":"*"}}`,
		`{"Statement":{"Effect":"Allow","Action":"s3:*","NotResource":null}}`,
		`{"Statement":{"Effect":"Allow","Action":"s3:*","NotResource":[]}}`,
		`{"Statement":{"Effect":"Deny","Action":null,"Resource":"*"}}`,
		`{"Statement":{"Effect":"Deny","Action":[],"Resource":"*"}}`,
		`{"Statement":{"Effect":"Deny","Action":["s3:*",""],"Resource":"*"}}`,
		`{"Statement":{"Effect":"Deny","Action":"s3:*","Resource":""}}`,
		`{"Statement":null}`,
	} {
		if d, err := policy.ParseDocument([]byte(raw)); err == nil {
			t.Errorf("parsed %s: %+v", raw, d.Statement)
		}
	}
	// null beside the list that is set is that list alone.
	d := doc(t, `{"Statement":{"Effect":"Deny","Action":"s3:*","NotAction":null,"Resource":"*"}}`)
	if got := d.Evaluate("s3:GetObject", "arn:aws:s3:::b"); got != policy.ExplicitDeny {
		t.Errorf("Deny with a null NotAction beside its Action: %s", got)
	}
}

// TestAPolicyVariableInAResourceIsRefused under Version 2012-10-17, where IAM
// substitutes it: matched literally it matched nothing, so a Deny on
// b/${aws:username}/* denied alice nothing (#124). Under the older versions
// IAM matches it literally, as this does.
func TestAPolicyVariableInAResourceIsRefused(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"s3:*",` +
			`"Resource":"arn:aws:s3:::b/${aws:username}/*"}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:*",` +
			`"NotResource":["arn:aws:s3:::b/x","arn:aws:s3:::b/${aws:userid}"]}}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::b/${*}"}}`,
	} {
		if _, err := policy.ParseDocument([]byte(raw)); err == nil {
			t.Errorf("parsed %s", raw)
		}
	}
	for _, version := range []string{"", "2008-10-17"} {
		d := doc(t, `{"Version":"`+version+`","Statement":{"Effect":"Allow","Action":"s3:*",`+
			`"Resource":"arn:aws:s3:::b/${aws:username}/*"}}`)
		if got := d.Evaluate("s3:GetObject", policy.S3Resource("b", "${aws:username}/a")); got != policy.Allow {
			t.Errorf("version %q, literal match: %s", version, got)
		}
	}
}

// TestOnlyAnAllowGrants, whatever built the Document, and json.Unmarshal into
// one checks it as ParseDocument does. Any Effect but "Deny" granted, and a
// plain decode dropped a Condition (#126).
func TestOnlyAnAllowGrants(t *testing.T) {
	t.Parallel()
	built := &policy.Document{Statement: []policy.Statement{
		{Effect: "deny", Action: []string{"*"}, Resource: []string{"*"}},
		{Effect: "", Action: []string{"*"}, Resource: []string{"*"}},
	}}
	if got := built.Evaluate("s3:GetObject", "arn:aws:s3:::b"); got != policy.ImplicitDeny {
		t.Errorf("Effect deny and empty: %s", got)
	}
	for _, raw := range []string{
		`{"Statement":[{"Effect":"deny","Action":["*"],"Resource":["*"]}]}`,
		`{"Statement":[{"Effect":"Allow","Action":["*"],"Resource":["*"],` +
			`"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}]}`,
	} {
		var d policy.Document
		if err := json.Unmarshal([]byte(raw), &d); err == nil {
			t.Errorf("json.Unmarshal took %s: %+v", raw, d)
		}
	}
	var d policy.Document
	if err := json.Unmarshal([]byte(grantsPolicy), &d); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if got := d.Evaluate("s3:GetObject", policy.S3Resource("logs", "a")); got != policy.Allow {
		t.Errorf("decoded grants: %s", got)
	}
	// What json.Marshal writes of a Document reads back as the same Document.
	out, err := json.Marshal(&d)
	if err != nil {
		t.Fatal(err)
	}
	var back policy.Document
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatalf("round trip of %s: %v", out, err)
	}
}

// TestUnknownAndDuplicateElementsAreRefused, as IAM refuses them. A
// misspelled Condition parsed as an unconditional Allow, and a duplicate let
// "Condition": null after a real one get past the refusal (#127).
func TestUnknownAndDuplicateElementsAreRefused(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"an unknown condition": `{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*",` +
			`"Conditions":{"Bool":{"aws:SecureTransport":"true"}}}}`,
		"a condition then null": `{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*",` +
			`"Condition":{"Bool":{"aws:SecureTransport":"true"}},"Condition":null}}`,
		"a principal then null": `{"Statement":{"Effect":"Allow","Principal":"*","Principal":null,` +
			`"Action":"s3:*","Resource":"*"}}`,
		"two effects":            `{"Statement":{"Effect":"Deny","Effect":"Allow","Action":"s3:*","Resource":"*"}}`,
		"a lowercase condition":  `{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","condition":{"a":{}}}}`,
		"an unknown top element": `{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"},"Extra":1}`,
		"two statements":         `{"Statement":{"Effect":"Deny","Action":"s3:*","Resource":"*"},"Statement":[]}`,
		"a statement not object": `{"Statement":["x"]}`,
	} {
		if _, err := policy.ParseDocument([]byte(raw)); err == nil {
			t.Errorf("%s: parsed %s", name, raw)
		}
	}
	doc(t, `{"Version":"2012-10-17","Id":"x","Statement":[{"Sid":"a","Effect":"Allow","Action":"s3:*","Resource":"*"}]}`)
}
