// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// Metadata through the proxy, as MSK answers it (localiam#99): a topic the
// service may not describe is left out of an all-topics answer and refused
// by name, and auto-creation needs CreateTopic.

func metadata(t *testing.T, c *kgo.Client, auto bool, topics ...string) *kmsg.MetadataResponse {
	t.Helper()
	req := kmsg.NewPtrMetadataRequest()
	req.AllowAutoTopicCreation = auto
	if topics != nil {
		req.Topics = []kmsg.MetadataRequestTopic{}
		for _, n := range topics {
			req.Topics = append(req.Topics, kmsg.MetadataRequestTopic{Topic: kmsg.StringPtr(n)})
		}
	}
	return request[*kmsg.MetadataResponse](t, c, req)
}

func topicCodes(resp *kmsg.MetadataResponse) map[string]int16 {
	out := map[string]int16{}
	for _, tp := range resp.Topics {
		out[*tp.Topic] = tp.ErrorCode
	}
	return out
}

func TestMetadataListsOnlyDescribedTopics(t *testing.T) {
	t.Parallel()
	c := kclient(t, authzHarness(t, newPolicy()))
	resp := metadata(t, c, false)
	names := make([]string, 0, len(resp.Topics))
	for _, tp := range resp.Topics {
		names = append(names, *tp.Topic)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"allowed", "denied"}) {
		t.Errorf("all topics: %v, want allowed and denied, not hidden", names)
	}
	if len(resp.Brokers) != 1 {
		t.Errorf("brokers: %+v", resp.Brokers)
	}
}

func TestMetadataRefusesANamedTopicItMayNotDescribe(t *testing.T) {
	t.Parallel()
	c := kclient(t, authzHarness(t, newPolicy()))
	resp := metadata(t, c, false, "allowed", "hidden")
	codes := topicCodes(resp)
	if codes["allowed"] != 0 || codes["hidden"] != 29 || len(codes) != 2 {
		t.Fatalf("codes %v", codes)
	}
	for _, tp := range resp.Topics {
		if *tp.Topic == "hidden" && len(tp.Partitions) != 0 {
			t.Errorf("hidden's partitions were given: %+v", tp.Partitions)
		}
		if *tp.Topic == "allowed" && len(tp.Partitions) != 1 {
			t.Errorf("allowed's partitions: %+v", tp.Partitions)
		}
	}
	// A producer to it is told so, as on MSK.
	err := kclient(t, authzHarness(t, newPolicy())).
		ProduceSync(timeout(t), &kgo.Record{Topic: "hidden", Value: []byte("x")}).FirstErr()
	if !errors.Is(err, kerr.TopicAuthorizationFailed) {
		t.Errorf("produce to hidden: %v", err)
	}
}

func TestMetadataAutoCreationNeedsCreateTopic(t *testing.T) {
	t.Parallel()
	p := newPolicy()
	p.allow["DescribeTopic/new-a"] = true
	p.allow["DescribeTopic/new-b"] = true
	p.allow["CreateTopic/new-b"] = true
	c := kclient(t, authzHarness(t, p, kfake.AllowAutoTopicCreation()))

	if codes := topicCodes(metadata(t, c, true, "new-a")); codes["new-a"] != 29 {
		t.Errorf("auto-create without CreateTopic: %v, want 29", codes)
	}
	if codes := topicCodes(metadata(t, c, false, "new-a")); codes["new-a"] != 3 {
		t.Errorf("new-a after a refused creation: %v, want 3 (it does not exist)", codes)
	}
	// A topic that already exists needs no creation, so asking to auto-create
	// it alongside one that is refused still answers it.
	if codes := topicCodes(metadata(t, c, true, "allowed", "new-a")); codes["allowed"] != 0 || codes["new-a"] != 29 {
		t.Errorf("an existing topic beside a refused creation: %v", codes)
	}
	if codes := topicCodes(metadata(t, c, true, "new-b")); codes["new-b"] != 0 {
		t.Errorf("auto-create with CreateTopic: %v", codes)
	}
	if codes := topicCodes(metadata(t, c, false, "new-b")); codes["new-b"] != 0 {
		t.Errorf("new-b was not created: %v", codes)
	}
}
