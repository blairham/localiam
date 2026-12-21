// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package sts

import (
	"bytes"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/blairham/localiam/verify"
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
// It is not an IAM policy document: no conditions, no Deny, no service or
// federated principals. It answers the one question AssumeRole asks.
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
