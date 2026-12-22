// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"log/slog"
	"testing"

	"github.com/twmb/franz-go/pkg/kmsg"
)

// An ApiVersions reply as kmsg encodes it (another implementation's
// encoding), with transaction.version 2 among other features, clamped as the
// proxy clamps it: transaction.version drops to 1 in both lists, and nothing
// else moves (localiam#98).
func TestTransactionVersionIsClampedWithProduce(t *testing.T) {
	t.Parallel()
	for _, v := range []int16{3, 4} {
		resp := kmsg.NewPtrApiVersionsResponse()
		resp.Version = v
		resp.ApiKeys = []kmsg.ApiVersionsResponseApiKey{
			{ApiKey: apiKeyProduce, MaxVersion: 12}, {ApiKey: apiKeyAPIVersions, MaxVersion: 4},
		}
		resp.SupportedFeatures = []kmsg.ApiVersionsResponseSupportedFeature{
			{Name: "metadata.version", MinVersion: 1, MaxVersion: 25},
			{Name: "transaction.version", MinVersion: 0, MaxVersion: 2},
			{Name: "group.version", MinVersion: 0, MaxVersion: 1},
		}
		resp.FinalizedFeaturesEpoch = 7
		resp.FinalizedFeatures = []kmsg.ApiVersionsResponseFinalizedFeature{
			{Name: "transaction.version", MaxVersionLevel: 2, MinVersionLevel: 2},
			{Name: "metadata.version", MaxVersionLevel: 25, MinVersionLevel: 25},
		}
		frame := append([]byte{0, 0, 0, 9}, resp.AppendTo(nil)...)
		clampAPIVersions(frame, true, map[int16]int16{apiKeyProduce: produceMaxVersion}, slog.New(slog.DiscardHandler))

		got := kmsg.NewPtrApiVersionsResponse()
		got.Version = v
		if err := got.ReadFrom(frame[4:]); err != nil {
			t.Fatalf("v%d: %v", v, err)
		}
		if got.ApiKeys[0].MaxVersion != produceMaxVersion || got.ApiKeys[1].MaxVersion != 4 {
			t.Errorf("v%d: api keys %+v", v, got.ApiKeys)
		}
		want := map[string]int16{"metadata.version": 25, "transaction.version": 1, "group.version": 1}
		for _, f := range got.SupportedFeatures {
			if f.MaxVersion != want[f.Name] {
				t.Errorf("v%d supported %s: max %d, want %d", v, f.Name, f.MaxVersion, want[f.Name])
			}
		}
		for _, f := range got.FinalizedFeatures {
			if f.MaxVersionLevel != want[f.Name] {
				t.Errorf("v%d finalized %s: max %d, want %d", v, f.Name, f.MaxVersionLevel, want[f.Name])
			}
		}
		if got.FinalizedFeaturesEpoch != 7 || len(got.SupportedFeatures) != 3 || len(got.FinalizedFeatures) != 2 {
			t.Errorf("v%d: %+v", v, got)
		}

		// Without a Produce cap (no authorizer), nothing changes.
		plain := append([]byte{0, 0, 0, 9}, resp.AppendTo(nil)...)
		before := string(plain)
		clampAPIVersions(plain, true, map[int16]int16{apiKeySaslHandshake: 1}, slog.New(slog.DiscardHandler))
		if string(plain) != before {
			t.Errorf("v%d: a reply with no Produce cap was changed", v)
		}
	}
}
