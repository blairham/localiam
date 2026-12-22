// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"testing"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// The admin APIs end to end: franz-go's client sends each one through the
// proxy to kfake, and the policy decides (localiam#91). The issue's case is
// the first test: a key without CreateTopic on a topic must not create it.

func adminPolicy() *policy {
	p := newPolicy()
	for _, g := range []string{
		"CreateTopic/made-here", "DeleteTopic/allowed", "AlterTopic/allowed",
		"DescribeTopicDynamicConfiguration/allowed", "DescribeTopic/made-here", "DescribeTopic/not-granted",
	} {
		p.allow[g] = true
	}
	return p
}

func request[R kmsg.Response](t *testing.T, c *kgo.Client, req kmsg.Request) R {
	t.Helper()
	resp, err := c.Request(timeout(t), req)
	if err != nil {
		t.Fatalf("%T: %v", req, err)
	}
	r, ok := resp.(R)
	if !ok {
		t.Fatalf("%T answered with %T", req, resp)
	}
	return r
}

// topicExists asks the broker, through the proxy, whether topic exists.
func topicExists(t *testing.T, c *kgo.Client, topic string) bool {
	t.Helper()
	req := kmsg.NewPtrMetadataRequest()
	req.Topics = []kmsg.MetadataRequestTopic{{Topic: kmsg.StringPtr(topic)}}
	resp := request[*kmsg.MetadataResponse](t, c, req)
	return len(resp.Topics) == 1 && resp.Topics[0].ErrorCode == 0
}

func TestCreateTopicsNeedsCreateTopic(t *testing.T) {
	t.Parallel()
	c := kclient(t, authzHarness(t, adminPolicy()))
	req := kmsg.NewPtrCreateTopicsRequest()
	for _, n := range []string{"made-here", "not-granted"} {
		req.Topics = append(req.Topics, kmsg.CreateTopicsRequestTopic{Topic: n, NumPartitions: 1, ReplicationFactor: 1})
	}
	// One denied topic refuses the request: every topic answers 29.
	resp := request[*kmsg.CreateTopicsResponse](t, c, req)
	for _, tp := range resp.Topics {
		if tp.ErrorCode != 29 {
			t.Errorf("%s: code %d, want 29", tp.Topic, tp.ErrorCode)
		}
	}
	if topicExists(t, c, "not-granted") || topicExists(t, c, "made-here") {
		t.Fatal("a refused CreateTopics reached the broker")
	}
	req.Topics = req.Topics[:1]
	if resp := request[*kmsg.CreateTopicsResponse](t, c, req); resp.Topics[0].ErrorCode != 0 {
		t.Fatalf("made-here: code %d", resp.Topics[0].ErrorCode)
	}
	if !topicExists(t, c, "made-here") {
		t.Fatal("made-here was not created")
	}
}

func TestDeleteTopicsNeedsDeleteTopic(t *testing.T) {
	t.Parallel()
	c := kclient(t, authzHarness(t, adminPolicy()))
	req := kmsg.NewPtrDeleteTopicsRequest()
	req.TopicNames = []string{"denied"}
	if resp := request[*kmsg.DeleteTopicsResponse](t, c, req); resp.Topics[0].ErrorCode != 29 {
		t.Errorf("denied: code %d, want 29", resp.Topics[0].ErrorCode)
	}
	if !topicExists(t, c, "denied") {
		t.Fatal("a refused DeleteTopics reached the broker")
	}
	req.TopicNames = []string{"allowed"}
	if resp := request[*kmsg.DeleteTopicsResponse](t, c, req); resp.Topics[0].ErrorCode != 0 {
		t.Errorf("allowed: code %d", resp.Topics[0].ErrorCode)
	}
}

func TestCreatePartitionsAndDeleteRecordsAreTopicAdmin(t *testing.T) {
	t.Parallel()
	c := kclient(t, authzHarness(t, adminPolicy()))
	cp := kmsg.NewPtrCreatePartitionsRequest()
	cp.Topics = []kmsg.CreatePartitionsRequestTopic{{Topic: "denied", Count: 3}}
	if resp := request[*kmsg.CreatePartitionsResponse](t, c, cp); resp.Topics[0].ErrorCode != 29 {
		t.Errorf("CreatePartitions denied: code %d, want 29", resp.Topics[0].ErrorCode)
	}
	cp.Topics[0].Topic = "allowed"
	if resp := request[*kmsg.CreatePartitionsResponse](t, c, cp); resp.Topics[0].ErrorCode != 0 {
		t.Errorf("CreatePartitions allowed: code %d", resp.Topics[0].ErrorCode)
	}
	dr := kmsg.NewPtrDeleteRecordsRequest()
	dr.Topics = []kmsg.DeleteRecordsRequestTopic{{
		Topic: "denied", Partitions: []kmsg.DeleteRecordsRequestTopicPartition{{Partition: 0, Offset: 0}},
	}}
	if resp := request[*kmsg.DeleteRecordsResponse](t, c, dr); resp.Topics[0].Partitions[0].ErrorCode != 29 {
		t.Errorf("DeleteRecords denied: code %d, want 29", resp.Topics[0].Partitions[0].ErrorCode)
	}
}

func TestConfigsNeedTheirTopicOrTheCluster(t *testing.T) {
	t.Parallel()
	c := kclient(t, authzHarness(t, adminPolicy()))
	describe := func(kind kmsg.ConfigResourceType, name string) int16 {
		req := kmsg.NewPtrDescribeConfigsRequest()
		req.Resources = []kmsg.DescribeConfigsRequestResource{{ResourceType: kind, ResourceName: name}}
		return request[*kmsg.DescribeConfigsResponse](t, c, req).Resources[0].ErrorCode
	}
	if got := describe(2, "allowed"); got != 0 {
		t.Errorf("describe allowed: %d", got)
	}
	if got := describe(2, "denied"); got != 29 {
		t.Errorf("describe denied: %d, want 29", got)
	}
	if got := describe(4, "0"); got != 31 {
		t.Errorf("describe broker 0: %d, want 31", got)
	}
	alter := func(kind kmsg.ConfigResourceType, name string) int16 {
		req := kmsg.NewPtrIncrementalAlterConfigsRequest()
		req.Resources = []kmsg.IncrementalAlterConfigsRequestResource{{
			ResourceType: kind, ResourceName: name,
			Configs: []kmsg.IncrementalAlterConfigsRequestResourceConfig{{Name: "retention.ms", Value: kmsg.StringPtr("1000")}},
		}}
		return request[*kmsg.IncrementalAlterConfigsResponse](t, c, req).Resources[0].ErrorCode
	}
	if got := alter(2, "allowed"); got != 0 {
		t.Errorf("alter allowed: %d", got)
	}
	if got := alter(2, "denied"); got != 29 {
		t.Errorf("alter denied: %d, want 29", got)
	}
	if got := alter(4, "0"); got != 31 {
		t.Errorf("alter broker 0: %d, want 31", got)
	}
	ac := kmsg.NewPtrAlterConfigsRequest()
	ac.Resources = []kmsg.AlterConfigsRequestResource{{ResourceType: 2, ResourceName: "denied"}}
	if got := request[*kmsg.AlterConfigsResponse](t, c, ac).Resources[0].ErrorCode; got != 29 {
		t.Errorf("AlterConfigs denied: %d, want 29", got)
	}
}

// An API the proxy does not decode needs the cluster admin grant; without it
// the connection is closed, since there is no response to deny with.
func TestOtherAdminAPIsNeedTheCluster(t *testing.T) {
	t.Parallel()
	acls := func(p *policy) error {
		req := kmsg.NewPtrDescribeACLsRequest()
		req.ResourceType, req.ResourcePatternType, req.Operation, req.PermissionType = 1, 1, 1, 1 // ANY
		_, err := kclient(t, authzHarness(t, p)).Request(timeout(t), req)
		return err
	}
	if err := acls(adminPolicy()); err == nil {
		t.Error("DescribeAcls without the cluster grant was answered")
	}
	p := adminPolicy()
	p.allow["AlterCluster/cluster"] = true
	if err := acls(p); err != nil {
		t.Errorf("DescribeAcls with the cluster grant: %v", err)
	}
}

// Describing config needs only the describe grants: a topic granted
// DescribeTopicDynamicConfiguration alone is described, and a broker with
// DescribeClusterDynamicConfiguration alone is described but not altered.
func TestDescribeConfigsNeedsOnlyDescribe(t *testing.T) {
	t.Parallel()
	p := newPolicy()
	p.allow["DescribeTopicDynamicConfiguration/denied"] = true
	p.allow["DescribeClusterDynamicConfiguration/cluster"] = true
	c := kclient(t, authzHarness(t, p))
	describe := kmsg.NewPtrDescribeConfigsRequest()
	describe.Resources = []kmsg.DescribeConfigsRequestResource{{ResourceType: 2, ResourceName: "denied"}}
	if got := request[*kmsg.DescribeConfigsResponse](t, c, describe).Resources[0].ErrorCode; got != 0 {
		t.Errorf("describe a topic granted describe only: %d", got)
	}
	describe.Resources = []kmsg.DescribeConfigsRequestResource{{ResourceType: 4, ResourceName: "0"}}
	if got := request[*kmsg.DescribeConfigsResponse](t, c, describe).Resources[0].ErrorCode; got != 0 {
		t.Errorf("describe a broker with the cluster describe grant: %d", got)
	}
	alter := kmsg.NewPtrIncrementalAlterConfigsRequest()
	alter.Resources = []kmsg.IncrementalAlterConfigsRequestResource{{ResourceType: 4, ResourceName: "0"}}
	if got := request[*kmsg.IncrementalAlterConfigsResponse](t, c, alter).Resources[0].ErrorCode; got != 31 {
		t.Errorf("alter a broker with only the describe grant: %d, want 31", got)
	}
}

// The data-plane list is enough for a granted consumer group: it joins, syncs,
// fetches its offsets and commits them.
func TestAGrantedGroupStillWorks(t *testing.T) {
	t.Parallel()
	addr := authzHarness(t, newPolicy())
	ctx := timeout(t)
	if err := kclient(t, addr).ProduceSync(ctx, &kgo.Record{Topic: "allowed", Value: []byte("x")}).FirstErr(); err != nil {
		t.Fatal(err)
	}
	consumer := kclient(t, addr, kgo.ConsumerGroup("allowed-group"), kgo.ConsumeTopics("allowed"),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()), kgo.DisableAutoCommit())
	fetches := consumer.PollRecords(ctx, 1)
	if errs := fetches.Errors(); len(errs) > 0 {
		t.Fatalf("group consume: %v", errs[0].Err)
	}
	if err := consumer.CommitUncommittedOffsets(ctx); err != nil {
		t.Fatalf("group commit: %v", err)
	}
}
