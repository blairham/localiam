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
