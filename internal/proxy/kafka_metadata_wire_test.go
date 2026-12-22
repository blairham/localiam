// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"testing"

	"github.com/twmb/franz-go/pkg/kmsg"
)

// Metadata's wire format against kmsg at every version the proxy holds
// clients to: kmsg encodes the request for parseMetadata, and a response for
// filterMetadata, whose output must be byte for byte what kmsg encodes for
// the filtered answer.

func TestMetadataRequestWire(t *testing.T) {
	t.Parallel()
	// v9 is flexible: the proxy never reads it as classic.
	if _, err := parseMetadata([]byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0}, 0, metadataMaxVersion+1); err == nil {
		t.Error("a v9 request was parsed")
	}
	for v := range int16(metadataMaxVersion + 1) {
		for _, tc := range []struct {
			topics []string
			all    bool
			auto   bool
		}{{all: true}, {topics: []string{"a", "b"}, auto: true}, {topics: []string{"a"}}, {topics: []string{}}} {
			req := kmsg.NewPtrMetadataRequest()
			req.Version, req.AllowAutoTopicCreation = v, tc.auto
			if !tc.all {
				req.Topics = []kmsg.MetadataRequestTopic{} // v1+: empty is none, null is all
				for _, n := range tc.topics {
					req.Topics = append(req.Topics, kmsg.MetadataRequestTopic{Topic: kmsg.StringPtr(n)})
				}
			} else if v == 0 {
				req.Topics = []kmsg.MetadataRequestTopic{} // v0: empty is all
			}
			if v == 0 && !tc.all && len(tc.topics) == 0 {
				continue // v0 cannot ask for no topics
			}
			body := req.AppendTo(nil)
			got, err := parseMetadata(body, 0, v)
			if err != nil {
				t.Fatalf("v%d: %v", v, err)
			}
			if tc.all != (got.named == nil) || len(got.named) != len(tc.topics) {
				t.Errorf("v%d %+v: named %v", v, tc, got.named)
			}
			for _, n := range tc.topics {
				if !got.named[n] {
					t.Errorf("v%d: %s not named", v, n)
				}
			}
			switch {
			case v < metadataAutoVersion && got.autoAt != -1:
				t.Errorf("v%d: autoAt %d", v, got.autoAt)
			case v >= metadataAutoVersion && (got.autoAt < 0 || body[got.autoAt] != map[bool]byte{true: 1}[tc.auto] ||
				got.creating != tc.auto):
				t.Errorf("v%d: autoAt %d creating %v", v, got.autoAt, got.creating)
			}
		}
	}
}

func metadataTopic(name string, partitions int32) kmsg.MetadataResponseTopic {
	tp := kmsg.NewMetadataResponseTopic()
	tp.Topic = kmsg.StringPtr(name)
	tp.AuthorizedOperations = 1234
	for i := range partitions {
		p := kmsg.NewMetadataResponseTopicPartition()
		p.Partition, p.Leader, p.LeaderEpoch = i, 1, 5
		p.Replicas, p.ISR, p.OfflineReplicas = []int32{1, 2}, []int32{1}, []int32{2}
		tp.Partitions = append(tp.Partitions, p)
	}
	return tp
}

func TestMetadataResponseWire(t *testing.T) {
	t.Parallel()
	for v := range int16(metadataMaxVersion + 1) {
		in := kmsg.NewPtrMetadataResponse()
		in.Version, in.ThrottleMillis, in.ClusterID, in.ControllerID, in.AuthorizedOperations = v, 3,
			kmsg.StringPtr("c1"), 1, 99
		in.Brokers = []kmsg.MetadataResponseBroker{{NodeID: 1, Host: "b1", Port: 9092, Rack: kmsg.StringPtr("r")}}
		missing := metadataTopic("refused-new", 0)
		missing.ErrorCode = errUnknownTopicOrPartition
		in.Topics = []kmsg.MetadataResponseTopic{
			metadataTopic("keep", 2), metadataTopic("drop", 1), metadataTopic("deny", 3), missing,
		}
		frame := append([]byte{0, 0, 0, 5}, in.AppendTo(nil)...)

		for _, named := range []bool{false, true} {
			got, err := filterMetadata(frame, v, func(name string) (bool, int16) {
				switch name {
				case "drop":
					return named, errTopicAuthorizationFailed
				case "deny":
					return true, errTopicAuthorizationFailed
				}
				return true, 0
			}, map[string]bool{"refused-new": true})
			if err != nil {
				t.Fatalf("v%d: %v", v, err)
			}
			want := *in
			denied := func(name string) kmsg.MetadataResponseTopic {
				tp := kmsg.NewMetadataResponseTopic()
				tp.Topic, tp.ErrorCode, tp.AuthorizedOperations = kmsg.StringPtr(name), 29, -2147483648
				return tp
			}
			want.Topics = []kmsg.MetadataResponseTopic{in.Topics[0]}
			if named {
				want.Topics = append(want.Topics, denied("drop"))
			}
			want.Topics = append(want.Topics, denied("deny"), denied("refused-new"))
			if wantBytes := want.AppendTo(nil); !bytes.Equal(got[4:], wantBytes) || !bytes.Equal(got[:4], frame[:4]) {
				t.Errorf("v%d named=%v:\n got %x\nwant %x", v, named, got[4:], wantBytes)
			}
		}
	}
}
