// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"fmt"
)

// Admin APIs after SASL.
//
// The backend serves every request as the proxy's own super user, so an API
// the proxy passes through unchecked is one a service may call whatever its
// spec says. MSK checks these on the topic or the cluster, so a stand-in that
// passed them would be more permissive than MSK, which is the direction that
// hides bugs (localiam#91: a key granted only it-iam-* created a topic named
// not-granted). The proxy therefore decides each API by one of three rules:
//
//   - the data-plane and coordinator APIs pass (dataPlaneAPIs), as before;
//   - the topic and config admin APIs are decided per topic or resource, and a
//     denial is answered in the API's own response, naming the grant;
//   - every other API needs the cluster-level admin grant, and without it the
//     connection is closed: the proxy decodes none of them, so it has no
//     response to answer with. A client reports a broken connection, which is
//     louder than MSK's CLUSTER_AUTHORIZATION_FAILED and never quieter.
//
// MSK's action for each (the issue's table):
//
//	CreateTopics                     CreateTopic     topic
//	DeleteTopics, DeleteRecords      DeleteTopic     topic
//	CreatePartitions                 AlterTopic      topic
//	AlterConfigs, Incremental...     AlterTopic      topic   / AlterCluster cluster
//	DescribeConfigs                  DescribeTopicDynamicConfiguration / DescribeClusterDynamicConfiguration

// Kafka API keys of the admin APIs decided per resource.
const (
	apiKeyCreateTopics            = 19
	apiKeyDeleteTopics            = 20
	apiKeyDeleteRecords           = 21
	apiKeyDescribeConfigs         = 32
	apiKeyAlterConfigs            = 33
	apiKeyCreatePartitions        = 37
	apiKeyIncrementalAlterConfigs = 44
)

// The newest non-flexible version of each, held to in the ApiVersions reply
// as Produce and Fetch are, so the proxy decodes and encodes only the classic
// format. Kafka 4 brokers still accept every one.
var adminMaxVersion = map[int16]int16{
	apiKeyCreateTopics:            4,
	apiKeyDeleteTopics:            3,
	apiKeyDeleteRecords:           1,
	apiKeyDescribeConfigs:         3,
	apiKeyAlterConfigs:            1,
	apiKeyCreatePartitions:        1,
	apiKeyIncrementalAlterConfigs: 0,
}

// dataPlaneAPIs pass unchecked: produce and consume, the group and transaction
// protocols (whose FindCoordinator is checked), metadata and offsets, and client
// telemetry. Not SASL: the proxy answers session_lifetime_ms 0, so a client
// never re-authenticates, and a login after login would reach a backend that
// does not speak IAM. Metadata is not filtered: a service sees topics it
// may not read, which MSK would hide; that is a describe, not a write.
var dataPlaneAPIs = map[int16]bool{
	2:  true, // ListOffsets
	3:  true, // Metadata
	8:  true, // OffsetCommit
	9:  true, // OffsetFetch
	11: true, // JoinGroup
	12: true, // Heartbeat
	13: true, // LeaveGroup
	14: true, // SyncGroup
	15: true, // DescribeGroups
	16: true, // ListGroups
	22: true, // InitProducerId
	23: true, // OffsetForLeaderEpoch
	24: true, // AddPartitionsToTxn
	25: true, // AddOffsetsToTxn
	26: true, // EndTxn
	28: true, // TxnOffsetCommit
	42: true, // DeleteGroups
	47: true, // OffsetDelete
	60: true, // DescribeCluster
	61: true, // DescribeProducers
	65: true, // DescribeTransactions
	66: true, // ListTransactions
	68: true, // ConsumerGroupHeartbeat
	69: true, // ConsumerGroupDescribe
	71: true, // GetTelemetrySubscriptions
	72: true, // PushTelemetry
}

// Policy actions of the admin APIs, as POST /v1/authorize spells them.
const (
	actionCreateTopic           = "CreateTopic"
	actionDeleteTopic           = "DeleteTopic"
	actionAlterTopic            = "AlterTopic"
	actionDescribeTopicConfig   = "DescribeTopicDynamicConfiguration"
	actionAlterCluster          = "AlterCluster"
	actionDescribeClusterConfig = "DescribeClusterDynamicConfiguration"
)

// errClusterAuthorizationFailed is CLUSTER_AUTHORIZATION_FAILED.
const errClusterAuthorizationFailed = 31

// clusterResource is the resource name the cluster-level actions are asked on.
const clusterResource = "cluster"

// resourceTopic is a config resource's type for a topic (2); every other type
// (a broker, a broker logger) is the cluster's.
const resourceTopic = 2

// decideAdmin decides every request the gate has no rule of its own for.
func (g *gate) decideAdmin(ctx context.Context, frame []byte, apiKey, version int16) (decision, error) {
	if dataPlaneAPIs[apiKey] {
		return decision{forward: true, expect: true}, nil
	}
	maxVersion, perResource := adminMaxVersion[apiKey]
	if !perResource {
		if g.allowed(ctx, actionAlterCluster, clusterResource) {
			return decision{forward: true, expect: true}, nil
		}
		return decision{}, fmt.Errorf("api key %d needs the cluster admin grant", apiKey)
	}
	if version > maxVersion {
		return decision{}, fmt.Errorf("api key %d v%d above v%d", apiKey, version, maxVersion)
	}
	hdr, err := parseRequestHeader(frame)
	if err != nil {
		return decision{}, err
	}
	switch apiKey {
	case apiKeyCreateTopics, apiKeyDeleteTopics, apiKeyCreatePartitions:
		names, err := parseTopicNames(hdr.body, apiKey)
		if err != nil {
			return decision{}, err
		}
		if g.allNames(ctx, topicAdminAction[apiKey], names) {
			return decision{forward: true, expect: true}, nil
		}
		return denied(topicsDenied(hdr.correlation, apiKey, version, names)), nil
	case apiKeyDeleteRecords:
		topics, err := parseDeleteRecords(hdr.body)
		if err != nil {
			return decision{}, err
		}
		if g.allTopics(ctx, actionDeleteTopic, topics) {
			return decision{forward: true, expect: true}, nil
		}
		return denied(deleteRecordsDenied(hdr.correlation, topics)), nil
	default: // the three config APIs
		resources, err := parseConfigResources(hdr.body, apiKey)
		if err != nil {
			return decision{}, err
		}
		if g.allResources(ctx, apiKey == apiKeyDescribeConfigs, resources) {
			return decision{forward: true, expect: true}, nil
		}
		return denied(configsDenied(hdr.correlation, apiKey, resources)), nil
	}
}

// topicAdminAction is the action each per-topic admin API needs.
var topicAdminAction = map[int16]string{
	apiKeyCreateTopics:     actionCreateTopic,
	apiKeyDeleteTopics:     actionDeleteTopic,
	apiKeyCreatePartitions: actionAlterTopic,
}

// allNames reports whether action is allowed on every name; one denial
// refuses the request, as allTopics does.
func (g *gate) allNames(ctx context.Context, action string, names []string) bool {
	for _, n := range names {
		if !g.allowed(ctx, action, n) {
			return false
		}
	}
	return true
}

// configResource is one resource of a config request.
type configResource struct {
	name string
	kind int8
}

// allResources reports whether every resource is allowed: a topic by its
// topic action, anything else by the cluster's.
func (g *gate) allResources(ctx context.Context, describe bool, rs []configResource) bool {
	for _, r := range rs {
		action, resource := actionAlterTopic, r.name
		switch {
		case r.kind == resourceTopic && describe:
			action = actionDescribeTopicConfig
		case r.kind != resourceTopic && describe:
			action, resource = actionDescribeClusterConfig, clusterResource
		case r.kind != resourceTopic:
			action, resource = actionAlterCluster, clusterResource
		}
		if !g.allowed(ctx, action, resource) {
			return false
		}
	}
	return true
}

// ── request decoding ───────────────────────────────────────────────────────

// parseTopicNames reads the topic names of CreateTopics v0–v4, DeleteTopics
// v0–v3 or CreatePartitions v0–v1, the rest of each entry skipped.
func parseTopicNames(body []byte, apiKey int16) ([]string, error) {
	d := decoder{b: body}
	var names []string
	switch apiKey {
	case apiKeyDeleteTopics:
		for range d.count(2) {
			names = append(names, d.string())
		}
	case apiKeyCreateTopics:
		for range d.count(2 + 4 + 2 + 4 + 4) {
			names = append(names, d.string())
			d.skip(4 + 2) // num_partitions, replication_factor
			for range d.count(4 + 4) {
				d.skip(4) // partition_index
				d.skip(4 * d.count(4))
			}
			for range d.count(2 + 2) {
				_ = d.string() // name
				_ = d.string() // value, nullable
			}
		}
	case apiKeyCreatePartitions:
		for range d.count(2 + 4 + 4) {
			names = append(names, d.string())
			d.skip(4) // count
			for range d.count(4) {
				d.skip(4 * d.count(4))
			}
		}
	}
	return names, d.err
}

// parseDeleteRecords reads DeleteRecords v0–v1's topics and partitions.
func parseDeleteRecords(body []byte) ([]topicPartitions, error) {
	d := decoder{b: body}
	n := d.count(2 + 4)
	topics := make([]topicPartitions, 0, n)
	for range n {
		t := topicPartitions{name: d.string()}
		for range d.count(4 + 8) {
			t.partitions = append(t.partitions, d.int32())
			d.skip(8) // offset
		}
		topics = append(topics, t)
	}
	return topics, d.err
}

// parseConfigResources reads the resources of DescribeConfigs v0–v3,
// AlterConfigs v0–v1 or IncrementalAlterConfigs v0.
func parseConfigResources(body []byte, apiKey int16) ([]configResource, error) {
	d := decoder{b: body}
	n := d.count(1 + 2 + 4)
	rs := make([]configResource, 0, n)
	for range n {
		r := configResource{kind: d.int8(), name: d.string()}
		switch apiKey {
		case apiKeyDescribeConfigs:
			for range d.count(2) { // configuration_keys, nullable
				_ = d.string()
			}
		case apiKeyAlterConfigs:
			for range d.count(2 + 2) {
				_, _ = d.string(), d.string()
			}
		case apiKeyIncrementalAlterConfigs:
			for range d.count(2 + 1 + 2) {
				_ = d.string()
				_ = d.int8() // config_operation
				_ = d.string()
			}
		}
		rs = append(rs, r)
	}
	return rs, d.err
}

// ── denial encoding ────────────────────────────────────────────────────────

// topicsDenied answers CreateTopics, DeleteTopics or CreatePartitions with
// TOPIC_AUTHORIZATION_FAILED for every topic it named.
func topicsDenied(correlation int32, apiKey, version int16, names []string) []byte {
	b := appendInt32(nil, correlation)
	// CreatePartitions always has throttle_time_ms; the other two from v2 and v1.
	if apiKey == apiKeyCreatePartitions || apiKey == apiKeyCreateTopics && version >= 2 ||
		apiKey == apiKeyDeleteTopics && version >= 1 {
		b = appendInt32(b, 0)
	}
	b = appendInt32(b, int32(len(names)))
	for _, n := range names {
		b = appendString(b, n)
		b = appendInt16(b, errTopicAuthorizationFailed)
		if apiKey == apiKeyCreatePartitions || apiKey == apiKeyCreateTopics && version >= 1 {
			b = appendInt16(b, -1) // error_message: null
		}
	}
	return b
}

// deleteRecordsDenied answers DeleteRecords with TOPIC_AUTHORIZATION_FAILED on
// every partition it named.
func deleteRecordsDenied(correlation int32, topics []topicPartitions) []byte {
	b := appendInt32(nil, correlation)
	b = appendInt32(b, 0) // throttle_time_ms
	b = appendInt32(b, int32(len(topics)))
	for _, t := range topics {
		b = appendString(b, t.name)
		b = appendInt32(b, int32(len(t.partitions)))
		for _, p := range t.partitions {
			b = appendInt32(b, p)
			b = appendInt64(b, -1) // low_watermark
			b = appendInt16(b, errTopicAuthorizationFailed)
		}
	}
	return b
}

// configsDenied answers a config request with each resource's authorization
// error: TOPIC_AUTHORIZATION_FAILED for a topic, CLUSTER_AUTHORIZATION_FAILED
// for anything else. One denied resource refuses them all, as one denied
// topic refuses a Produce.
func configsDenied(correlation int32, apiKey int16, rs []configResource) []byte {
	b := appendInt32(nil, correlation)
	b = appendInt32(b, 0) // throttle_time_ms
	b = appendInt32(b, int32(len(rs)))
	for _, r := range rs {
		code := int16(errClusterAuthorizationFailed)
		if r.kind == resourceTopic {
			code = errTopicAuthorizationFailed
		}
		b = appendInt16(b, code)
		b = appendInt16(b, -1) // error_message: null
		b = append(b, byte(r.kind))
		b = appendString(b, r.name)
		if apiKey == apiKeyDescribeConfigs {
			b = appendInt32(b, 0) // configs: empty
		}
	}
	return b
}
