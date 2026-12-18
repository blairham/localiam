// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import "testing"

// TestScramMatchesRFC7677 pins the SCRAM-SHA-256 client to the RFC's own
// exchange, so it is checked against bytes this package did not produce.
func TestScramMatchesRFC7677(t *testing.T) {
	t.Parallel()
	s := newScramClient("user", "pencil", "rOprNGfwEbeRWgbNEkqO")
	if got := s.clientFirst(); got != "n,,n=user,r=rOprNGfwEbeRWgbNEkqO" {
		t.Fatalf("client-first %q", got)
	}
	final, err := s.clientFinal("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")
	if err != nil {
		t.Fatal(err)
	}
	want := "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
	if final != want {
		t.Fatalf("client-final\n got %s\nwant %s", final, want)
	}
	if err := s.verifyServer("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="); err != nil {
		t.Fatal(err)
	}
	if err := s.verifyServer("v=AAAATRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="); err == nil {
		t.Fatal("a wrong server signature was accepted")
	}
	if _, err := newScramClient("", "x", "abc").clientFinal("r=xyz,s=AAAA,i=1"); err == nil {
		t.Fatal("a server nonce that does not extend ours was accepted")
	}
}

func TestIsRDSToken(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]bool{
		"db.example:5432/?Action=connect&DBUser=app&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=ab": true,
		"db.example:5432?Action=connect&DBUser=app&X-Amz-Signature=ab":                                   true,
		"correct horse battery staple": false,
		"a?b=c&X-Amz-Signature=1":      false,
		"?Action=connect&DBUser=a":     false,
	} {
		if got := isRDSToken(s); got != want {
			t.Errorf("isRDSToken(%q) = %v, want %v", s, got, want)
		}
	}
}
