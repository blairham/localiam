// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"slices"
	"testing"

	"github.com/twmb/franz-go/pkg/kmsg"
)

// The admin APIs' wire format, checked against franz-go's kmsg (another
// implementation's encoding) at every version the proxy holds clients to:
// kmsg encodes each request for the proxy's decoder, and decodes each denial
// the proxy writes, which must then re-encode to the same bytes (so nothing
// is missing or left over).

func ptr[T any](v T) *T { return &v }

// roundTrip decodes the proxy's synthetic frame (correlation id first) as resp
// and checks it re-encodes to the same body.
func roundTrip(t *testing.T, name string, frame []byte, resp kmsg.Response) {
	t.Helper()
	if got := int32(frame[0])<<24 | int32(frame[1])<<16 | int32(frame[2])<<8 | int32(frame[3]); got != 7 {
		t.Fatalf("%s: correlation %d", name, got)
	}
	if err := resp.ReadFrom(frame[4:]); err != nil {
		t.Fatalf("%s: kmsg cannot read the denial: %v", name, err)
	}
	if again := resp.AppendTo(nil); !bytes.Equal(again, frame[4:]) {
		t.Fatalf("%s: re-encoded\n%x\nwant\n%x", name, again, frame[4:])
	}
}

func versions(maxVersion int16) []int16 {
	vs := make([]int16, 0, maxVersion+1)
	for v := range maxVersion + 1 {
		vs = append(vs, v)
	}
	return vs
}

func TestTopicAdminWire(t *testing.T) {
	t.Parallel()
	names := []string{"made-here", "not-granted"}
	for _, v := range versions(adminMaxVersion[apiKeyCreateTopics]) {
		req := kmsg.NewPtrCreateTopicsRequest()
		req.Version = v
		for _, n := range names {
			req.Topics = append(req.Topics, kmsg.CreateTopicsRequestTopic{
				Topic: n, NumPartitions: -1, ReplicationFactor: 3,
				ReplicaAssignment: []kmsg.CreateTopicsRequestTopicReplicaAssignment{{Partition: 0, Replicas: []int32{1, 2}}},
				Configs:           []kmsg.CreateTopicsRequestTopicConfig{{Name: "retention.ms", Value: ptr("1")}, {Name: "x"}},
			})
		}
		got, err := parseTopicNames(req.AppendTo(nil), apiKeyCreateTopics)
		if err != nil || !slices.Equal(got, names) {
			t.Fatalf("CreateTopics v%d: %v %v", v, got, err)
		}
		resp := kmsg.NewPtrCreateTopicsResponse()
		resp.Version = v
		roundTrip(t, "CreateTopics", topicsDenied(7, apiKeyCreateTopics, v, names), resp)
		for i, tp := range resp.Topics {
			if tp.Topic != names[i] || tp.ErrorCode != errTopicAuthorizationFailed {
				t.Errorf("CreateTopics v%d: %+v", v, tp)
			}
		}
	}
	for _, v := range versions(adminMaxVersion[apiKeyDeleteTopics]) {
		req := kmsg.NewPtrDeleteTopicsRequest()
		req.Version, req.TopicNames = v, names
		got, err := parseTopicNames(req.AppendTo(nil), apiKeyDeleteTopics)
		if err != nil || !slices.Equal(got, names) {
			t.Fatalf("DeleteTopics v%d: %v %v", v, got, err)
		}
		resp := kmsg.NewPtrDeleteTopicsResponse()
		resp.Version = v
		roundTrip(t, "DeleteTopics", topicsDenied(7, apiKeyDeleteTopics, v, names), resp)
		for i, tp := range resp.Topics {
			if *tp.Topic != names[i] || tp.ErrorCode != errTopicAuthorizationFailed {
				t.Errorf("DeleteTopics v%d: %+v", v, tp)
			}
		}
	}
	for _, v := range versions(adminMaxVersion[apiKeyCreatePartitions]) {
		req := kmsg.NewPtrCreatePartitionsRequest()
		req.Version = v
		req.Topics = []kmsg.CreatePartitionsRequestTopic{
			{Topic: names[0], Count: 3, Assignment: []kmsg.CreatePartitionsRequestTopicAssignment{{Replicas: []int32{1}}}},
			{Topic: names[1], Count: 2},
		}
		got, err := parseTopicNames(req.AppendTo(nil), apiKeyCreatePartitions)
		if err != nil || !slices.Equal(got, names) {
			t.Fatalf("CreatePartitions v%d: %v %v", v, got, err)
		}
		resp := kmsg.NewPtrCreatePartitionsResponse()
		resp.Version = v
		roundTrip(t, "CreatePartitions", topicsDenied(7, apiKeyCreatePartitions, v, names), resp)
		for i, tp := range resp.Topics {
			if tp.Topic != names[i] || tp.ErrorCode != errTopicAuthorizationFailed {
				t.Errorf("CreatePartitions v%d: %+v", v, tp)
			}
		}
	}
}

func TestDeleteRecordsWire(t *testing.T) {
	t.Parallel()
	for _, v := range versions(adminMaxVersion[apiKeyDeleteRecords]) {
		req := kmsg.NewPtrDeleteRecordsRequest()
		req.Version = v
		req.Topics = []kmsg.DeleteRecordsRequestTopic{
			{Topic: "a", Partitions: []kmsg.DeleteRecordsRequestTopicPartition{{Partition: 0, Offset: 5}, {Partition: 2}}},
			{Topic: "b", Partitions: []kmsg.DeleteRecordsRequestTopicPartition{{Partition: 1, Offset: -1}}},
		}
		topics, err := parseDeleteRecords(req.AppendTo(nil))
		if err != nil || len(topics) != 2 || topics[0].name != "a" || !slices.Equal(topics[0].partitions, []int32{0, 2}) ||
			topics[1].name != "b" || !slices.Equal(topics[1].partitions, []int32{1}) {
			t.Fatalf("DeleteRecords v%d: %+v %v", v, topics, err)
		}
		resp := kmsg.NewPtrDeleteRecordsResponse()
		resp.Version = v
		roundTrip(t, "DeleteRecords", deleteRecordsDenied(7, topics), resp)
		for _, tp := range resp.Topics {
			for _, p := range tp.Partitions {
				if p.ErrorCode != errTopicAuthorizationFailed {
					t.Errorf("DeleteRecords v%d: %+v", v, p)
				}
			}
		}
	}
}

func TestConfigWire(t *testing.T) {
	t.Parallel()
	want := []configResource{{kind: 2, name: "orders"}, {kind: 4, name: "1"}}
	check := func(api string, v int16, got []configResource, err error) {
		t.Helper()
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("%s v%d: %+v %v", api, v, got, err)
		}
	}
	codes := func(api string, v int16, kinds []kmsg.ConfigResourceType, errs []int16) {
		t.Helper()
		for i := range kinds {
			wantCode := int16(errClusterAuthorizationFailed)
			if kinds[i] == 2 {
				wantCode = errTopicAuthorizationFailed
			}
			if errs[i] != wantCode {
				t.Errorf("%s v%d: resource %d code %d, want %d", api, v, i, errs[i], wantCode)
			}
		}
	}
	for _, v := range versions(adminMaxVersion[apiKeyDescribeConfigs]) {
		req := kmsg.NewPtrDescribeConfigsRequest()
		req.Version, req.IncludeSynonyms, req.IncludeDocumentation = v, true, true
		req.Resources = []kmsg.DescribeConfigsRequestResource{
			{ResourceType: 2, ResourceName: "orders", ConfigNames: []string{"retention.ms", "cleanup.policy"}},
			{ResourceType: 4, ResourceName: "1"},
		}
		got, err := parseConfigResources(req.AppendTo(nil), apiKeyDescribeConfigs)
		check("DescribeConfigs", v, got, err)
		resp := kmsg.NewPtrDescribeConfigsResponse()
		resp.Version = v
		roundTrip(t, "DescribeConfigs", configsDenied(7, apiKeyDescribeConfigs, got), resp)
		kinds := make([]kmsg.ConfigResourceType, 0, len(resp.Resources))
		errs := make([]int16, 0, len(resp.Resources))
		for _, r := range resp.Resources {
			kinds, errs = append(kinds, r.ResourceType), append(errs, r.ErrorCode)
		}
		codes("DescribeConfigs", v, kinds, errs)
	}
	for _, v := range versions(adminMaxVersion[apiKeyAlterConfigs]) {
		req := kmsg.NewPtrAlterConfigsRequest()
		req.Version = v
		req.Resources = []kmsg.AlterConfigsRequestResource{
			{ResourceType: 2, ResourceName: "orders", Configs: []kmsg.AlterConfigsRequestResourceConfig{
				{Name: "retention.ms", Value: ptr("1")}, {Name: "x"},
			}},
			{ResourceType: 4, ResourceName: "1"},
		}
		got, err := parseConfigResources(req.AppendTo(nil), apiKeyAlterConfigs)
		check("AlterConfigs", v, got, err)
		resp := kmsg.NewPtrAlterConfigsResponse()
		resp.Version = v
		roundTrip(t, "AlterConfigs", configsDenied(7, apiKeyAlterConfigs, got), resp)
		kinds := make([]kmsg.ConfigResourceType, 0, len(resp.Resources))
		errs := make([]int16, 0, len(resp.Resources))
		for _, r := range resp.Resources {
			kinds, errs = append(kinds, r.ResourceType), append(errs, r.ErrorCode)
		}
		codes("AlterConfigs", v, kinds, errs)
	}
	for _, v := range versions(adminMaxVersion[apiKeyIncrementalAlterConfigs]) {
		req := kmsg.NewPtrIncrementalAlterConfigsRequest()
		req.Version = v
		req.Resources = []kmsg.IncrementalAlterConfigsRequestResource{
			{ResourceType: 2, ResourceName: "orders", Configs: []kmsg.IncrementalAlterConfigsRequestResourceConfig{
				{Name: "retention.ms", Op: 0, Value: ptr("1")}, {Name: "x", Op: 1},
			}},
			{ResourceType: 4, ResourceName: "1"},
		}
		got, err := parseConfigResources(req.AppendTo(nil), apiKeyIncrementalAlterConfigs)
		check("IncrementalAlterConfigs", v, got, err)
		resp := kmsg.NewPtrIncrementalAlterConfigsResponse()
		resp.Version = v
		roundTrip(t, "IncrementalAlterConfigs", configsDenied(7, apiKeyIncrementalAlterConfigs, got), resp)
		kinds := make([]kmsg.ConfigResourceType, 0, len(resp.Resources))
		errs := make([]int16, 0, len(resp.Resources))
		for _, r := range resp.Resources {
			kinds, errs = append(kinds, r.ResourceType), append(errs, r.ErrorCode)
		}
		codes("IncrementalAlterConfigs", v, kinds, errs)
	}
}

// Every max version held to is the last before the API's flexible encoding:
// one higher, kmsg says, is flexible.
func TestAdminVersionsAreTheLastClassic(t *testing.T) {
	t.Parallel()
	for key, maxVersion := range adminMaxVersion {
		req := kmsg.RequestForKey(key)
		req.SetVersion(maxVersion)
		if req.IsFlexible() {
			t.Errorf("api key %d v%d is flexible", key, maxVersion)
		}
		req.SetVersion(maxVersion + 1)
		if !req.IsFlexible() {
			t.Errorf("api key %d v%d is not flexible: the cap could be higher", key, maxVersion+1)
		}
	}
}
