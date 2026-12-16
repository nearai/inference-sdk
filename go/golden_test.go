package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGoldenBoot(t *testing.T) {
	data, err := os.ReadFile("../test-fixtures/golden-boot.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden GoldenMeasurements
	if err = json.Unmarshal(data, &golden.snapshot); err != nil {
		t.Fatal(err)
	}
	q := QuoteVerificationResult{MRTD: bytes.Repeat([]byte{1}, 48), RTMR0: bytes.Repeat([]byte{2}, 48), RTMR1: bytes.Repeat([]byte{3}, 48), RTMR2: bytes.Repeat([]byte{4}, 48)}
	d := MeasuredDeployment{RuntimeMeasurements: RuntimeMeasurements{AppID: strings.Repeat("11", 20), MRKMS: strings.Repeat("33", 32), OSImageHash: strings.Repeat("55", 32)}}
	const vm = `{"cpu_count":4,"memory_size":8589934592,"qemu_version":"9","num_gpus":1}`
	now := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ digest, config, reason string }{{"ab", vm, ""}, {"cd", vm, "image"}, {"ef", vm, "image"}, {"ab", "{}", "shape"}} {
		d.AppCompose = `{"docker_compose_file":"image: ${IMAGE:-docker.io/library/Demo:tag@sha256:` + strings.Repeat(tc.digest, 32) + `}"}`
		err := golden.check("inference", q, d, tc.config, now)
		if tc.reason == "" {
			if err != nil {
				t.Fatal(err)
			}
			continue
		}
		requireCode(t, err, "policy.golden_measurements")
		if err.(*Error).Details["reason"] != tc.reason {
			t.Fatalf("expected %s, got %v", tc.reason, err)
		}
	}
}

func TestGoldenMismatchBlocksChat(t *testing.T) {
	data, err := os.ReadFile("../test-fixtures/golden-boot.json")
	if err != nil {
		t.Fatal(err)
	}
	var s goldenSnapshot
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	g := &GoldenMeasurements{snapshot: s}
	f := newFakeCloud(t)
	c, _ := fakeClient(t, f, func(o *InferenceOptions) {
		o.GoldenMeasurements = &GoldenOptions{Catalog: g}
	})
	_, err = c.Chat.Completions.New(t.Context(), typedChatRequest())
	requireCode(t, err, "policy.golden_measurements")
	if f.chats.Load() != 0 {
		t.Fatal("sent inference data after failed verification")
	}
}

func TestGoldenRefresh(t *testing.T) {
	data, err := os.ReadFile("../test-fixtures/golden-refresh.json")
	if err != nil {
		t.Fatal(err)
	}
	var steps []struct {
		Name                   string
		Force, ForceGolden     bool
		Attestations, Catalogs int
	}
	if err = json.Unmarshal(data, &steps); err != nil {
		t.Fatal(err)
	}
	var calls int
	ctx := t.Context()
	g := newGoldenCache(GoldenOptions{})
	g.load = func(context.Context) (*GoldenMeasurements, error) { calls++; return &GoldenMeasurements{}, nil }
	f := newFakeCloud(t)
	client, _ := fakeClient(t, f, nil)
	for _, step := range steps {
		o := VerifyOptions{ForceRefresh: step.Force, ForceRefreshGolden: step.ForceGolden}
		if _, err := client.VerifyWithOptions(ctx, "canonical/model", o); err != nil {
			t.Fatal(err)
		}
		if _, _, err := g.get(ctx, ctx, o.ForceRefreshGolden); err != nil {
			t.Fatal(err)
		}
		if calls != step.Catalogs || int(f.attestations.Load()) != step.Attestations {
			t.Fatalf("%s: %d catalogs, %d attestations", step.Name, calls, f.attestations.Load())
		}
	}
	fixed := newGoldenCache(GoldenOptions{Catalog: &GoldenMeasurements{}})
	fixed.load = nil
	if _, hit, err := fixed.get(ctx, ctx, true); err != nil || hit {
		t.Fatal("fixed catalog was refreshable")
	}
}

func TestGoldenMismatchRefreshesOnlyCachedInputs(t *testing.T) {
	f := newFakeCloud(t)
	client, _ := fakeClient(t, f, func(o *InferenceOptions) { o.GoldenMeasurements = &GoldenOptions{} })
	var calls int
	client.golden.load = func(context.Context) (*GoldenMeasurements, error) { calls++; return &GoldenMeasurements{}, nil }
	for i := 1; i <= 2; i++ {
		_, err := client.Verify(t.Context(), "canonical/model")
		requireCode(t, err, "policy.golden_measurements")
		if calls != i || int(f.attestations.Load()) != i {
			t.Fatalf("attempt %d called catalog %d and gateway %d", i, calls, f.attestations.Load())
		}
	}
}
