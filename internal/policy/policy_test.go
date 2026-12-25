// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package policy_test

import (
	"path/filepath"
	"testing"

	"github.com/kindstack-io/localiam/internal/policy"
)

func load(t *testing.T, name string) *policy.Spec {
	t.Helper()
	s, err := policy.Load(filepath.Join("testdata", name+".yaml"))
	if err != nil {
		t.Fatalf("loading %s: %v", name, err)
	}
	return s
}

// TestTheSharedRoleGrantsEverything pins the production default: a spec with no
// permissions block runs on the shared data-services role, which grants
// everything. A cluster that defaulted CLOSED here would deny services that work
// perfectly well in production — the opposite of fidelity.
func TestTheSharedRoleGrantsEverything(t *testing.T) {
	t.Parallel()
	s := load(t, "shared-role")

	if !s.MayConnectRedisAs("app") || !s.MayConnectKafka() || !s.MayConnectPostgresAs("anyone") {
		t.Error("the shared role should grant every connect")
	}
	if !s.MayReadTopic("anything") || !s.MayWriteTopic("anything") || !s.MayUseGroup("anything") {
		t.Error("the shared role should grant every topic and group")
	}
	if !s.MayAdminTopic("anything") || !s.MayDescribeTopicConfig("anything") || !s.MayAdminCluster() {
		t.Error("the shared role should grant every admin action")
	}
}

// TestDeclaringOnePermissionRevokesTheRest is the wholesale-role-swap
// footgun, executable.
//
// `permissions:` is a wholesale role swap, not an additive grant: the pod moves
// off the shared role and only what is listed survives. Add an `msk:`
// block and the unlisted `rds-db:connect` is silently lost, so every new pod
// fails PAM auth on restart — hours later, because running pods keep using
// cached shared-role credentials. A cluster enforcing this fails it
// immediately instead.
func TestDeclaringOnePermissionRevokesTheRest(t *testing.T) {
	t.Parallel()
	s := load(t, "msk-only")

	if !s.MayConnectKafka() {
		t.Error("the declared msk grant should still work")
	}
	if s.MayConnectPostgresAs("processor_app") {
		t.Error("an undeclared rds grant must NOT survive the role swap")
	}
	if s.MayConnectRedisAs("app") {
		t.Error("an undeclared elastiCache grant must NOT survive the role swap")
	}
}

func TestTopicsShorthandGrantsBothDirections(t *testing.T) {
	t.Parallel()
	s := load(t, "api")

	if !s.MayReadTopic("requests") || !s.MayWriteTopic("requests") {
		t.Error("the topics: shorthand should grant read and write")
	}
	if s.MayReadTopic("not-granted") || s.MayWriteTopic("not-granted") {
		t.Error("an unlisted topic must be denied")
	}
	if !s.MayConnectRedisAs("app") {
		t.Error("elastiCache: true should grant Redis connect")
	}
}

func TestDirectionalGrantsAreDirectional(t *testing.T) {
	t.Parallel()
	s := load(t, "worker")

	if !s.MayReadTopic("events") {
		t.Error("readTopics should grant read")
	}
	if s.MayWriteTopic("events") {
		t.Error("readTopics must NOT grant write")
	}
	if !s.MayWriteTopic("events-processed") {
		t.Error("writeTopics should grant write")
	}
	if s.MayReadTopic("events-processed") {
		t.Error("writeTopics must NOT grant read")
	}
}

func TestPostgresIdentityIsTheDbUser(t *testing.T) {
	t.Parallel()
	s := load(t, "worker")

	if !s.MayConnectPostgresAs("worker_app") {
		t.Error("the declared dbUser should be allowed")
	}
	if s.MayConnectPostgresAs("app_admin") {
		t.Error("a different dbUser must be denied")
	}
}

// TestATransactionalIdNeedsItsOwnGrant pins the footgun the schema calls out:
// the cluster-level idempotent-write grant does not cover InitTransactions, so
// a transactional producer fails at startup without an explicit grant.
func TestATransactionalIdNeedsItsOwnGrant(t *testing.T) {
	t.Parallel()

	if s := load(t, "worker"); !s.MayUseTransactionalID("worker-txn-1") {
		t.Error("a granted transactional id should be allowed")
	}
	// api has cluster: true and topic grants but no transactionalIds.
	if s := load(t, "api"); s.MayUseTransactionalID("api-txn-1") {
		t.Error("cluster: true must NOT imply a transactional id grant")
	}
}

// TestWildcardsMatchOnlyAsAPrefix pins the matcher's deliberate narrowness. A
// pattern that silently matches more than its author meant is the one mistake
// an authorization check must not make, so `*` is honored only at the end and
// regex/glob metacharacters stay literal.
func TestWildcardsMatchOnlyAsAPrefix(t *testing.T) {
	t.Parallel()
	s := load(t, "api") // groups: api-*, shared-*

	tests := []struct {
		group string
		want  bool
	}{
		{group: "api-consumers-1-abc", want: true},
		{group: "shared-settings", want: true},
		{group: "api-", want: true},
		{group: "api", want: false},        // the prefix is "api-", not "api"
		{group: "xapi-thing", want: false}, // contains "api-", but a prefix is not a substring
		{group: "API-upper", want: false},  // case-sensitive, like IAM
		{group: "", want: false},
	}
	for _, tc := range tests {
		if got := s.MayUseGroup(tc.group); got != tc.want {
			t.Errorf("MayUseGroup(%q) = %v, want %v", tc.group, got, tc.want)
		}
	}
}

func TestLoadDirReadsEverySpec(t *testing.T) {
	t.Parallel()
	specs, err := policy.LoadDir("testdata")
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	for _, want := range []string{"api", "worker", "shared-role", "msk-only"} {
		if _, ok := specs[want]; !ok {
			t.Errorf("spec %q missing from %v", want, specs)
		}
	}
}

// TestOneRoleMayHoldSeveralDbUsers: an rds-db:connect policy may name several
// users, and the role may connect as each of them and no other.
func TestOneRoleMayHoldSeveralDbUsers(t *testing.T) {
	t.Parallel()
	s, err := policy.Parse("multi.yaml", []byte(`
podIdentity:
  permissions:
    rds:
      dbUsers: [orders_app, orders_migrator]
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"orders_app", "orders_migrator"} {
		if !s.MayConnectPostgresAs(u) {
			t.Errorf("%s is listed and should be allowed", u)
		}
	}
	for _, u := range []string{"billing_app", ""} {
		if s.MayConnectPostgresAs(u) {
			t.Errorf("%q is not listed and must be denied", u)
		}
	}
}

// elastiCacheUsers narrows elastiCache to the users it names, by pattern, as a
// grant naming ElastiCache user ARNs does; without elastiCache it grants
// nothing.
func TestElastiCacheUsersNarrowTheGrant(t *testing.T) {
	t.Parallel()
	s := &policy.Spec{PodIdentity: &policy.PodIdentity{Permissions: &policy.Permissions{
		ElastiCache: true, ElastiCacheUsers: []string{"app", "batch-*"},
	}}}
	for user, want := range map[string]bool{"app": true, "batch-1": true, "admin": false, "": false} {
		if got := s.MayConnectRedisAs(user); got != want {
			t.Errorf("as %q: %v, want %v", user, got, want)
		}
	}
	s.PodIdentity.Permissions.ElastiCache = false
	if s.MayConnectRedisAs("app") {
		t.Error("elastiCacheUsers without elastiCache granted connect")
	}
}

// Topic admin is adminTopics only: a data-plane grant does not create or
// delete a topic, and no spec field reaches the cluster (localiam#91).
func TestAdminNeedsItsOwnGrant(t *testing.T) {
	t.Parallel()
	s := &policy.Spec{PodIdentity: &policy.PodIdentity{Permissions: &policy.Permissions{MSK: &policy.MSK{
		Cluster: true, Topics: []string{"events"}, WriteTopics: []string{"out"},
		AdminTopics: []string{"scratch-*"}, ConfigReadTopics: []string{"config-*"},
	}}}}
	for _, tc := range []struct {
		name string
		got  bool
		want bool
	}{
		{"admin scratch-1", s.MayAdminTopic("scratch-1"), true},
		{"admin events (topics)", s.MayAdminTopic("events"), false},
		{"admin out (writeTopics)", s.MayAdminTopic("out"), false},
		{"admin config-1 (configReadTopics)", s.MayAdminTopic("config-1"), false},
		{"describe config config-1", s.MayDescribeTopicConfig("config-1"), true},
		{"describe config scratch-1 (adminTopics)", s.MayDescribeTopicConfig("scratch-1"), true},
		{"describe config events", s.MayDescribeTopicConfig("events"), false},
		{"cluster", s.MayAdminCluster(), false},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

// Every topic grant includes describing the topic, as every MSK topic action
// depends on DescribeTopic (localiam#99).
func TestEveryTopicGrantDescribes(t *testing.T) {
	t.Parallel()
	s := &policy.Spec{PodIdentity: &policy.PodIdentity{Permissions: &policy.Permissions{MSK: &policy.MSK{
		Topics: []string{"t"}, ReadTopics: []string{"r"}, WriteTopics: []string{"w"},
		AdminTopics: []string{"a"}, ConfigReadTopics: []string{"c"}, Groups: []string{"g"},
	}}}}
	for _, topic := range []string{"t", "r", "w", "a", "c"} {
		if !s.MayDescribeTopic(topic) {
			t.Errorf("%s: not described", topic)
		}
	}
	if s.MayDescribeTopic("g") || s.MayDescribeTopic("other") {
		t.Error("a topic with no grant is described")
	}
	if !load(t, "shared-role").MayDescribeTopic("anything") {
		t.Error("the shared role does not describe")
	}
}
