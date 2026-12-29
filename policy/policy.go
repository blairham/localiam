// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

// Package policy answers what a principal may do, two ways.
//
// The first, in this file, reads a service's AWS permissions from a
// per-service spec — one YAML file per service with a
// `podIdentity.permissions` block — so a cluster enforces exactly what the
// deployed service is allowed to do. The data-plane proxies authorize by it.
//
// The second, in document.go, evaluates IAM policy documents (Allow and Deny,
// Action and Resource with wildcards, explicit deny first, a session policy
// intersecting the base policy as STS does), for an S3 gateway authorizing a
// session by the policies its token names. It is public so that gateway
// imports this one evaluator rather than writing a second: an authorization
// check is security-critical code, and two copies drift apart.
//
// # Why a spec rather than a policy document
//
// The spec should be the same file the deployment grants permissions from. A
// test-only permission file drifts from the deployed one the day it is written;
// reading the deployed spec means a cluster catches the class of bug that spec is
// prone to: a missing grant fails on a laptop instead of at pod start after
// deploy.
//
// # Scope
//
// The spec reader is deliberately NOT a general IAM engine — no conditions,
// no deny precedence. It answers only the questions the three data planes
// actually ask, because those are the only ones an adapter can act on. See
// docs/architecture/iam-auth.md § Policy. The document evaluator is no general
// engine either: it refuses a document with a Condition rather than guess at
// one (see ParseDocument).
package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Spec is the part of a service spec localiam cares about.
type Spec struct {
	PodIdentity *PodIdentity `yaml:"podIdentity"`
	Name        string       `yaml:"-"`
}

// PodIdentity mirrors the spec's `podIdentity:` block.
type PodIdentity struct {
	// Permissions absent means the service runs on a SHARED data-services
	// role, which grants everything. That is the deployed behavior, so localiam
	// reproduces it rather than defaulting closed — a cluster that denied here
	// would fail services that work in prod.
	Permissions *Permissions `yaml:"permissions"`
}

// Permissions mirrors `podIdentity.permissions`.
//
// ⚠ Declaring ANY permissions block is a wholesale role swap, not an additive
// grant: the pod moves off the shared role and only what is listed survives.
// That is the wholesale-role-swap footgun — add a `msk:` block and the unlisted
// `rds-db:connect` is silently lost, so every new pod fails PAM auth hours
// later on restart. Modeling it faithfully means a cluster fails that immediately
// instead.
type Permissions struct {
	MSK         *MSK `yaml:"msk"`
	RDS         *RDS `yaml:"rds"`
	ElastiCache bool `yaml:"elastiCache"`
	// ElastiCacheUsers narrows elastiCache to these ElastiCache users (patterns),
	// as an elasticache:Connect grant naming user ARNs does. Empty: any user.
	ElastiCacheUsers []string `yaml:"elastiCacheUsers"`
}

// MSK mirrors `podIdentity.permissions.msk`.
//
// Topics is a read+write shorthand alongside the directional
// readTopics/writeTopics fields. Specs use both forms, so both have to work.
type MSK struct {
	Topics           []string `yaml:"topics"`
	ReadTopics       []string `yaml:"readTopics"`
	WriteTopics      []string `yaml:"writeTopics"`
	ConfigReadTopics []string `yaml:"configReadTopics"`
	AdminTopics      []string `yaml:"adminTopics"`
	Groups           []string `yaml:"groups"`
	TransactionalIDs []string `yaml:"transactionalIds"`
	Cluster          bool     `yaml:"cluster"`
}

// RDS mirrors `podIdentity.permissions.rds`.
//
// DBUser is the common case, a service with a database user of its own;
// DBUsers is for a role whose rds-db:connect names several. Both count.
type RDS struct {
	DBUser   string   `yaml:"dbUser"`
	Database string   `yaml:"database"`
	DBUsers  []string `yaml:"dbUsers"`
}

// Load reads one service spec. The service name comes from the file name, which
// is how the deploy pipeline identifies it.
func Load(path string) (*Spec, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-provided path
	if err != nil {
		return nil, fmt.Errorf("policy: reading %s: %w", path, err)
	}
	return Parse(path, raw)
}

// Parse reads one service spec's content; path names it, as in Load.
func Parse(path string, raw []byte) (*Spec, error) {
	var s Spec
	if err := yaml.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("policy: parsing %s: %w", path, err)
	}
	s.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	return &s, nil
}

// LoadDir reads every *.yaml in a service spec directory.
func LoadDir(dir string) (map[string]*Spec, error) {
	entries, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, fmt.Errorf("policy: globbing %s: %w", dir, err)
	}
	out := make(map[string]*Spec, len(entries))
	for _, e := range entries {
		s, err := Load(e)
		if err != nil {
			return nil, err
		}
		out[s.Name] = s
	}
	return out, nil
}

// ── Decisions ───────────────────────────────────────────────────────────────
//
// Every decision returns true when the spec declares no permissions, because
// that is the shared-role case and the shared role grants everything.

// unrestricted reports the shared-role case.
func (s *Spec) unrestricted() bool {
	return s.PodIdentity == nil || s.PodIdentity.Permissions == nil
}

func (s *Spec) perms() *Permissions {
	if s.PodIdentity == nil {
		return nil
	}
	return s.PodIdentity.Permissions
}

// MayConnectRedisAs reports whether the service may authenticate to
// ElastiCache as user: elastiCache, and when elastiCacheUsers is set, a user
// it names.
func (s *Spec) MayConnectRedisAs(user string) bool {
	if s.unrestricted() {
		return true
	}
	p := s.perms()
	return p.ElastiCache && (len(p.ElastiCacheUsers) == 0 || matchAny(p.ElastiCacheUsers, user))
}

// MayConnectPostgresAs reports whether the service may connect as dbUser. A
// spec's `*` means any user, which the schema explicitly allows.
func (s *Spec) MayConnectPostgresAs(dbUser string) bool {
	if s.unrestricted() {
		return true
	}
	r := s.perms().RDS
	if r == nil || dbUser == "" {
		return false
	}
	return slices.ContainsFunc(append([]string{r.DBUser}, r.DBUsers...), func(u string) bool {
		return u == "*" || u == dbUser
	})
}

// MayConnectKafka reports whether the service may open an MSK connection.
func (s *Spec) MayConnectKafka() bool {
	if s.unrestricted() {
		return true
	}
	m := s.perms().MSK
	return m != nil && m.Cluster
}

// MayReadTopic reports DescribeTopic + ReadData on a topic.
func (s *Spec) MayReadTopic(topic string) bool {
	return s.topicAllowed(topic, func(m *MSK) [][]string {
		return [][]string{m.Topics, m.ReadTopics}
	})
}

// MayWriteTopic reports DescribeTopic + WriteData on a topic.
func (s *Spec) MayWriteTopic(topic string) bool {
	return s.topicAllowed(topic, func(m *MSK) [][]string {
		return [][]string{m.Topics, m.WriteTopics, m.AdminTopics}
	})
}

// MayUseGroup reports DescribeGroup / AlterGroup on a consumer group.
func (s *Spec) MayUseGroup(group string) bool {
	return s.topicAllowed(group, func(m *MSK) [][]string { return [][]string{m.Groups} })
}

// MayUseTransactionalID reports Describe/AlterTransactionalId. A transactional
// producer needs this explicitly — the cluster-level idempotent-write grant
// alone does not cover InitTransactions.
func (s *Spec) MayUseTransactionalID(id string) bool {
	return s.topicAllowed(id, func(m *MSK) [][]string { return [][]string{m.TransactionalIDs} })
}

// MayDescribeTopic reports DescribeTopic on a topic: any grant on it, since
// every topic action depends on describing it.
func (s *Spec) MayDescribeTopic(topic string) bool {
	return s.topicAllowed(topic, func(m *MSK) [][]string {
		return [][]string{m.Topics, m.ReadTopics, m.WriteTopics, m.AdminTopics, m.ConfigReadTopics}
	})
}

// MayAdminTopic reports CreateTopic, DeleteTopic and AlterTopic on a topic: the
// adminTopics grant, which is what a spec names for a topic its service
// creates or manages. topics and writeTopics are data-plane grants and do not
// reach it, as kafka-cluster:WriteData does not cover CreateTopic.
func (s *Spec) MayAdminTopic(topic string) bool {
	return s.topicAllowed(topic, func(m *MSK) [][]string { return [][]string{m.AdminTopics} })
}

// MayDescribeTopicConfig reports DescribeTopicDynamicConfiguration on a topic:
// configReadTopics, or adminTopics, whose holder manages the topic anyway.
func (s *Spec) MayDescribeTopicConfig(topic string) bool {
	return s.topicAllowed(topic, func(m *MSK) [][]string { return [][]string{m.ConfigReadTopics, m.AdminTopics} })
}

// MayAdminCluster reports the cluster-level admin actions (AlterCluster,
// DescribeClusterDynamicConfiguration, and every other one a broker checks on
// the cluster resource). No spec field grants them, so only the shared role,
// which grants everything, has them.
func (s *Spec) MayAdminCluster() bool { return s.unrestricted() }

func (s *Spec) topicAllowed(name string, pick func(*MSK) [][]string) bool {
	if s.unrestricted() {
		return true
	}
	m := s.perms().MSK
	if m == nil {
		return false
	}
	for _, list := range pick(m) {
		if matchAny(list, name) {
			return true
		}
	}
	return false
}

// matchAny reports whether name matches any pattern.
//
// Only a TRAILING "*" is a wildcard, which is the only form the specs use
// (`api-*`, `my-reference-*`). Deliberately not path.Match or a regexp: those
// would give `.` and `?` meanings the spec authors never intended, and a
// pattern that silently matches more than its author meant is the one mistake
// an authorization check must not make.
func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		switch {
		case p == "*":
			return true
		case strings.HasSuffix(p, "*"):
			if strings.HasPrefix(name, strings.TrimSuffix(p, "*")) {
				return true
			}
		case p == name:
			return true
		}
	}
	return false
}
