// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
)

// Metadata after SASL (localiam#99).
//
// MSK answers Metadata with only the topics the caller may DescribeTopic: an
// all-topics request lists those alone, and a topic named but not described
// comes back TOPIC_AUTHORIZATION_FAILED. Creating a topic through Metadata
// (allow_auto_topic_creation) needs CreateTopic on it. The proxy cannot deny a
// Metadata request outright, since the brokers and the allowed topics are in
// the same answer, so it forwards the request and filters the reply:
//
//   - each topic in the reply the service may not describe is dropped (an
//     all-topics request) or answered with error 29 and no partitions (a topic
//     the request named);
//   - allow_auto_topic_creation is cleared unless the service may create every
//     topic named, and a named topic the broker then reports missing is
//     answered with error 29, as MSK refuses the creation.

const (
	apiKeyMetadata = 3
	// metadataMaxVersion is the last classic Metadata version (v9 is
	// flexible); v4 added allow_auto_topic_creation.
	metadataMaxVersion  = 8
	metadataAutoVersion = 4
)

// Kafka errors the filter reads or writes.
const errUnknownTopicOrPartition = 3

// actionDescribeTopic is the policy action Metadata needs per topic.
const actionDescribeTopic = "DescribeTopic"

// metadataRequest is what of a Metadata request the filter needs.
type metadataRequest struct {
	named    map[string]bool // nil: all topics
	autoAt   int             // offset of allow_auto_topic_creation in the frame, or -1
	creating bool            // the client asked for auto-creation
}

// parseMetadata reads a Metadata v0–v8 request body; bodyAt is the body's
// offset in the frame, so autoAt can address the frame.
func parseMetadata(body []byte, bodyAt int, version int16) (metadataRequest, error) {
	if version > metadataMaxVersion {
		return metadataRequest{}, fmt.Errorf("metadata v%d above v%d", version, metadataMaxVersion)
	}
	d := decoder{b: body}
	req := metadataRequest{autoAt: -1}
	n := int(d.int32())
	// v0 has no null: an empty array asks for every topic. From v1, null does.
	if n >= 0 && (n > 0 || version >= 1) {
		req.named = map[string]bool{}
		if d.err == nil && n*2 > len(d.b) {
			return req, errors.New("array length exceeds request")
		}
		for range n {
			req.named[d.string()] = true
		}
	}
	if version >= metadataAutoVersion && d.need(1) {
		req.autoAt = bodyAt + len(body) - len(d.b)
		req.creating = d.b[0] != 0
	}
	return req, d.err
}

// decideMetadata forwards a Metadata request, with auto-creation cleared
// unless every named topic may be created, and owes a filtered reply.
func (g *gate) decideMetadata(ctx context.Context, frame []byte, version int16) (decision, error) {
	hdr, err := parseRequestHeader(frame)
	if err != nil {
		return decision{}, err
	}
	req, err := parseMetadata(hdr.body, len(frame)-len(hdr.body), version)
	if err != nil {
		return decision{}, err
	}
	refused := map[string]bool{} // named topics whose creation is refused
	if req.creating {
		for name := range req.named {
			if !g.allowed(ctx, actionCreateTopic, name) {
				refused[name] = true
			}
		}
		if len(refused) > 0 {
			frame[req.autoAt] = 0
		}
	}
	filter := func(resp []byte) ([]byte, error) {
		return filterMetadata(resp, version, func(name string) (keep bool, code int16) {
			if !g.allowed(ctx, actionDescribeTopic, name) {
				return req.named != nil, errTopicAuthorizationFailed
			}
			return true, 0
		}, refused)
	}
	return decision{forward: true, expect: true, owed: reply{filter: filter}}, nil
}

// filterMetadata rewrites a Metadata v0–v8 response (correlation id first).
// describe says whether a topic is kept, and when kept with a nonzero code,
// that it is answered with that code and no partitions. A topic in refused
// that the broker reports missing is answered with error 29.
func filterMetadata(
	resp []byte, version int16, describe func(string) (bool, int16), refused map[string]bool,
) ([]byte, error) {
	d := decoder{b: resp[4:]}
	if version >= 3 {
		d.skip(4) // throttle_time_ms
	}
	for range d.count(4 + 2 + 4) { // brokers
		d.skip(4) // node_id
		_ = d.string()
		d.skip(4) // port
		if version >= 1 {
			_ = d.string() // rack
		}
	}
	if version >= 2 {
		_ = d.string() // cluster_id
	}
	if version >= 1 {
		d.skip(4) // controller_id
	}
	topicsAt := len(resp) - len(d.b)
	n := d.count(2 + 2)
	out := append([]byte(nil), resp[:topicsAt]...)
	out = append(out, 0, 0, 0, 0) // the count, set below
	kept := int32(0)
	for range n {
		start := len(resp) - len(d.b)
		code, name := skipMetadataTopic(&d, version)
		if d.err != nil {
			return nil, d.err
		}
		end := len(resp) - len(d.b)
		keep, deny := describe(name)
		if deny == 0 && code == errUnknownTopicOrPartition && refused[name] {
			deny = errTopicAuthorizationFailed
		}
		switch {
		case !keep:
			continue
		case deny != 0:
			out = appendDeniedTopic(out, version, name, deny)
		default:
			out = append(out, resp[start:end]...)
		}
		kept++
	}
	if d.err != nil {
		return nil, d.err
	}
	binary.BigEndian.PutUint32(out[topicsAt:], uint32(kept))
	return append(out, d.b...), nil // cluster_authorized_operations (v8)
}

// appendDeniedTopic is a Metadata topic answered with code and nothing else.
func appendDeniedTopic(b []byte, version int16, name string, code int16) []byte {
	b = appendInt16(b, code)
	b = appendString(b, name)
	if version >= 1 {
		b = append(b, 0) // is_internal
	}
	b = appendInt32(b, 0) // partitions: none
	if version >= 8 {
		b = appendInt32(b, -2147483648) // topic_authorized_operations: not given
	}
	return b
}

// skipMetadataTopic reads one Metadata response topic, returning its error
// code and name.
func skipMetadataTopic(d *decoder, version int16) (int16, string) {
	code := d.int16()
	name := d.string()
	if version >= 1 {
		d.skip(1) // is_internal
	}
	for range d.count(2 + 4 + 4 + 4 + 4) {
		d.skip(2 + 4 + 4) // error_code, partition_index, leader_id
		if version >= 7 {
			d.skip(4) // leader_epoch
		}
		d.skip(4 * d.count(4)) // replica_nodes
		d.skip(4 * d.count(4)) // isr_nodes
		if version >= 5 {
			d.skip(4 * d.count(4)) // offline_replicas
		}
	}
	if version >= 8 {
		d.skip(4) // topic_authorized_operations
	}
	return code, name
}
