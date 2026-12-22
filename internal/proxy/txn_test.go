// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"testing"

	"github.com/twmb/franz-go/pkg/kgo"
)

// A transactional producer whose transactional id is granted commits through
// the proxy with authorization on, as it does through the plain splice
// (localiam#98).
func TestAGrantedTransactionCommits(t *testing.T) {
	t.Parallel()
	p := newPolicy()
	p.allow["TransactionalId/allowed-txn"] = true
	ctx := timeout(t)
	producer := kclient(t, authzHarness(t, p), kgo.TransactionalID("allowed-txn"))
	if err := producer.BeginTransaction(); err != nil {
		t.Fatal(err)
	}
	if err := producer.ProduceSync(ctx, &kgo.Record{Topic: "allowed", Value: []byte("x")}).FirstErr(); err != nil {
		t.Fatalf("transactional produce: %v", err)
	}
	if err := producer.EndTransaction(ctx, kgo.TryCommit); err != nil {
		t.Fatalf("commit: %v", err)
	}
}
