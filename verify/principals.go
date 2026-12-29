// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Principal is one credential localiam has issued, and the identity it stands
// for. SecretKey is what the verifier re-derives the signing key from, which is
// only possible because localiam mints its own credentials — there is no AWS in
// the loop, and there is no network call anywhere in verification.
//
// A preloaded principal with neither key nor secret only names its service: it
// keeps the service's sessions valid (see Store.Resolve) and is no credential.
type Principal struct {
	Expiration   time.Time `json:"expiration,omitempty"`
	AccessKeyID  string    `json:"accessKeyId"`
	SecretKey    string    `json:"secretKey"`
	SessionToken string    `json:"sessionToken,omitempty"`
	Service      string    `json:"service,omitempty"`
	ARN          string    `json:"arn"`
	// SessionName is the role session a credential for a role ARN stands for,
	// as STS names it in the assumed-role ARN GetCallerIdentity answers with.
	// Only the STS stand-in reads it; verification never does.
	SessionName string `json:"sessionName,omitempty"`
}

// Expired reports whether the credential has lapsed as of now.
func (p Principal) Expired(now time.Time) bool {
	return !p.Expiration.IsZero() && now.After(p.Expiration)
}

// keyless reports whether p only names a service.
func (p Principal) keyless() bool { return p.AccessKeyID == "" && p.SecretKey == "" }

// Store maps access key IDs to principals. It is safe for concurrent use: the
// STS shim issues into it while adapters verify against it.
type Store struct {
	by       map[string]Principal
	sessions *SessionKey
	// preloaded are the access keys ReplacePreloaded put here, which its next
	// call may take away again; a key Add put here is never one of them.
	preloaded map[string]bool
	// services are those its keyless principals named.
	services map[string]bool
	mu       sync.RWMutex
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{by: make(map[string]Principal), preloaded: make(map[string]bool)}
}

// ReplacePreloaded makes ps the store's preloaded principals: those a previous
// call preloaded and ps no longer holds are removed, and every one of ps is
// added or replaced. Principals Add registered are kept, so re-reading a
// principals file never drops a credential an agent registered.
//
// A principal with no key and no secret only holds its service. It is never
// stored under its empty key, where a request naming no key would find it, with
// an empty secret anyone can sign with.
//
// The swap is one critical section: a lookup sees the old set or the new one,
// never a service whose principal was removed and not yet re-added.
func (s *Store) ReplacePreloaded(ps []Principal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]bool, len(ps))
	services := map[string]bool{}
	for _, p := range ps {
		if p.keyless() {
			services[p.Service] = true
		} else {
			next[p.AccessKeyID] = true
		}
	}
	for k := range s.preloaded {
		if !next[k] {
			delete(s.by, k)
		}
	}
	for _, p := range ps {
		if !p.keyless() {
			s.by[p.AccessKeyID] = p
		}
	}
	s.preloaded, s.services = next, services
}

// Add registers or replaces a principal.
func (s *Store) Add(p Principal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.by[p.AccessKeyID] = p
}

// Lookup resolves an access key ID. Expiry is NOT checked here — Verify does
// that, so it can tell an expired credential apart from one that never existed.
func (s *Store) Lookup(accessKeyID string) (Principal, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.by[accessKeyID]
	return p, ok
}

// SetSessionKey makes the store also resolve session principals: credentials
// nobody added, which their session token carries (see SessionKey).
func (s *Store) SetSessionKey(k *SessionKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions = k
}

// Resolve is Lookup, and then, for a key the store does not hold that arrives
// with a session token, the principal the token stands for when the store has
// a session key that verifies it. Expiry is not checked here, as in Lookup.
//
// A session is bound to its service: it resolves only while the store holds a
// principal of the service the token names, with a key or without one, as SeaweedFS ends a session whose
// role is deleted. So removing a service's principal (an association deleted)
// refuses its sessions at once, rather than at their expiry.
func (s *Store) Resolve(accessKeyID, sessionToken string) (Principal, error) {
	p, _, err := s.resolve(accessKeyID, sessionToken)
	return p, err
}

// resolve is Resolve, also returning the claims of the session it resolved,
// nil for a held key. They come from the one verification of the token, with
// the one session key read: reading the key again for the claims afterwards
// raced SetSessionKey, and a swap between the two reads verified the request
// with no claims, which a gateway reads as "not a session" (#134).
func (s *Store) resolve(accessKeyID, sessionToken string) (Principal, *SessionClaims, error) {
	if p, ok := s.Lookup(accessKeyID); ok {
		return p, nil, nil
	}
	s.mu.RLock()
	k := s.sessions
	s.mu.RUnlock()
	if k == nil || sessionToken == "" {
		return Principal{}, nil, fmt.Errorf("%w: %s", ErrUnknownKey, accessKeyID)
	}
	c, err := k.Claims(accessKeyID, sessionToken)
	if err != nil {
		return Principal{}, nil, fmt.Errorf("%w: %s: %w", ErrUnknownKey, accessKeyID, err)
	}
	p := c.principal(k, sessionToken)
	if !s.holdsService(p.Service) {
		return Principal{}, nil, fmt.Errorf("%w: %s: its session's service %q is not held", ErrUnknownKey,
			accessKeyID, p.Service)
	}
	return p, c, nil
}

// holdsService reports whether a held principal, keyless ones included, is of
// service.
func (s *Store) holdsService(service string) bool {
	if service == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.services[service] {
		return true
	}
	for _, p := range s.by {
		if p.Service == service {
			return true
		}
	}
	return false
}

// Sweep drops every credential that lapsed before now and reports how many went.
// The issuer mints a fresh credential on each SDK refresh, so without this the
// store grows for the life of the server.
func (s *Store) Sweep(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, p := range s.by {
		if p.Expired(now) {
			delete(s.by, k)
			n++
		}
	}
	return n
}

// All returns a snapshot of every registered principal.
func (s *Store) All() []Principal {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Principal, 0, len(s.by))
	for _, p := range s.by {
		out = append(out, p)
	}
	return out
}

// Len reports how many principals are registered.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.by)
}

// LoadStore reads a JSON array of principals from a file — static
// bootstrap set, before any STS shim has issued anything.
func LoadStore(path string) (*Store, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-provided path
	if err != nil {
		return nil, fmt.Errorf("reading principals: %w", err)
	}
	ps, err := ParsePrincipals(raw)
	if err != nil {
		return nil, fmt.Errorf("parsing principals %s: %w", path, err)
	}
	s := NewStore()
	s.ReplacePreloaded(ps)
	return s, nil
}

// ParsePrincipals reads a principals file's content: a JSON array of
// principals, each with an access key and a secret, or with neither and a
// service.
func ParsePrincipals(raw []byte) ([]Principal, error) {
	var ps []Principal
	if err := json.Unmarshal(raw, &ps); err != nil {
		return nil, err
	}
	for _, p := range ps {
		switch {
		case p.keyless() && p.Service == "":
			return nil, fmt.Errorf("principal %q: give accessKeyId and secretKey, or a service", p.ARN)
		case !p.keyless() && (p.AccessKeyID == "" || p.SecretKey == ""):
			return nil, fmt.Errorf("principal %q: accessKeyId and secretKey are required together", p.ARN)
		}
	}
	return ps, nil
}

// SessionKey is the key the store resolves sessions with, nil without one.
func (s *Store) SessionKey() *SessionKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessions
}
