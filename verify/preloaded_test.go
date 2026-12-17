// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify

import "testing"

// ReplacePreloaded swaps only what it preloaded: a principal Add registered
// survives every replacement, and one dropped from the preloaded set goes.
func TestReplacePreloadedKeepsRegisteredPrincipals(t *testing.T) {
	t.Parallel()
	s := NewStore()
	a := Principal{AccessKeyID: "A", SecretKey: "a", Service: "svc.a"}
	b := Principal{AccessKeyID: "B", SecretKey: "b", Service: "svc.b"}
	reg := Principal{AccessKeyID: "R", SecretKey: "r", Service: "svc.r"}
	s.ReplacePreloaded([]Principal{a})
	s.Add(reg)
	s.ReplacePreloaded([]Principal{b})
	if _, ok := s.Lookup("A"); ok {
		t.Error("a principal dropped from the preloaded set is still held")
	}
	if _, ok := s.Lookup("B"); !ok {
		t.Error("the new preloaded principal is not held")
	}
	if _, ok := s.Lookup("R"); !ok {
		t.Error("a registered principal was dropped by a replacement")
	}
	if !s.holdsService("svc.b") || s.holdsService("svc.a") {
		t.Error("session binding does not follow the replacement")
	}
}

// A keyless principal holds its service and nothing else: no request finds it,
// by the empty key it has or otherwise, and a replacement without it lets the
// service go.
func TestAKeylessPrincipalHoldsOnlyItsService(t *testing.T) {
	t.Parallel()
	s := NewStore()
	s.ReplacePreloaded([]Principal{{Service: "svc.a", ARN: "arn:a"}, {Service: "svc.b"}})
	if !s.holdsService("svc.a") || !s.holdsService("svc.b") || s.holdsService("svc.c") {
		t.Error("a keyless principal does not hold its service, and only it")
	}
	if p, err := s.Resolve("", ""); err == nil {
		t.Errorf("a request naming no access key resolves to %+v", p)
	}
	if n := s.Len(); n != 0 {
		t.Errorf("%d credentials held, want none", n)
	}
	s.ReplacePreloaded([]Principal{{Service: "svc.b"}})
	if s.holdsService("svc.a") || !s.holdsService("svc.b") {
		t.Error("the services held do not follow the replacement")
	}
}

// A principal has both halves of a credential, or neither and a service.
func TestParsePrincipalsRefusesHalfACredential(t *testing.T) {
	t.Parallel()
	for raw, ok := range map[string]bool{
		`[{"accessKeyId":"A","secretKey":"s"}]`:                 true,
		`[{"service":"svc.a"}]`:                                 true,
		`[{"accessKeyId":"A","service":"svc.a"}]`:               false,
		`[{"secretKey":"s","service":"svc.a"}]`:                 false,
		`[{"arn":"arn:aws:iam::111122223333:role/no-service"}]`: false,
	} {
		if _, err := ParsePrincipals([]byte(raw)); (err == nil) != ok {
			t.Errorf("%s: %v, want accepted %t", raw, err, ok)
		}
	}
}
