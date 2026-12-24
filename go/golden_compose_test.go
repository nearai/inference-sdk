package nearai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestGoldenComposeURL(t *testing.T) {
	raw := goldenFixture(t, "compose-repos.json")
	var cases []struct{ Repo, Slug string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		entry := goldenFile{Repo: tc.Repo, Commit: strings.Repeat("a", 40), Path: "prod/test.yaml"}
		got, err := entry.downloadURL()
		if tc.Slug == "" {
			requireGoldenReason(t, err, "compose_file")
			continue
		}
		want := "https://raw.githubusercontent.com/" + tc.Slug + "/" + entry.Commit + "/prod/test.yaml"
		if err != nil || got != want {
			t.Fatalf("%s: got %q, %v, want %q", tc.Repo, got, err, want)
		}
	}
}

func TestGoldenComposeComments(t *testing.T) {
	data := goldenFixture(t, "compose.json")
	var cases []struct {
		Name, Prefix string
		Comment      bool
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	ref := "library/demo@sha256:" + strings.Repeat("ab", 32)
	for _, tc := range cases {
		images := make(goldenImages)
		if !images.add(tc.Prefix+"# "+ref, true) || (len(images) == 0) != tc.Comment {
			t.Fatalf("%s: unexpected images %v", tc.Name, images)
		}
	}
}

func TestGoldenManagedComposePullPolicy(t *testing.T) {
	var cases []struct {
		Name, Compose string
		Accepted      bool
	}
	if err := json.Unmarshal(goldenFixture(t, "managed-pull.json"), &cases); err != nil {
		t.Fatal(err)
	}
	catalog := goldenCatalog(t)
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			images, _ := composeImages(tc.Compose, true)
			err := catalog.checkImages(images, &goldenDecision{now: time.Now()})
			if !tc.Accepted {
				requireGoldenReason(t, err, "image")
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGoldenManagedComposeFiles(t *testing.T) {
	blockGoldenDownloads(t)
	first, second := goldenManagedFiles(t)
	input := bytes.Clone(first)
	catalog := goldenCatalog(t, second, []byte("unused"), input, second)
	clear(input) // A caller can reuse its buffer after constructing a fixed catalog.
	managed := goldenManagedReport(t, first, second)
	models := []VerifiedAttestation{goldenModelReport(t), managed}
	result, err := VerifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), models, catalog)
	if err != nil {
		t.Fatal(err)
	}
	if result.Digest != catalog.Digest() || result.Gateway.MRKMS != "verified" || len(result.Models) != 2 ||
		result.Models[0].Boot != "verified" || result.Models[1].ComposeManager != "verified" {
		t.Fatalf("unexpected Golden result: %+v", result)
	}
	requireGoldenFiles(t, result.Models[1], first, second)
}

func TestGoldenMissingComposeFile(t *testing.T) {
	blockGoldenDownloads(t)
	first, second := goldenManagedFiles(t)
	managed := goldenManagedReport(t, first, second)
	gateway := goldenGatewayReport(t, "ab")
	for _, catalog := range []*GoldenMeasurementsCatalog{
		goldenCatalog(t, second),
		goldenCatalog(t, first, []byte("services: {}\n")),
	} {
		_, err := VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{managed}, catalog)
		requireGoldenReason(t, err, "missing_compose_file")
	}
}

func TestGoldenComposeInstanceBinding(t *testing.T) {
	first, second := goldenManagedFiles(t)
	managed := goldenManagedReport(t, first, second)
	gateway := goldenGatewayReport(t, "ab")
	catalog := goldenCatalog(t, first, second)
	id := managed.Deployment.RuntimeMeasurements.InstanceID
	shortPrefixed := "0x" + id[2:]
	for _, pair := range [][2]string{
		{id, ""}, {id, strings.Repeat("55", 20)}, {id, "0x" + id},
		{"0x" + id, id}, {"0x" + id, "0x" + id}, {shortPrefixed, shortPrefixed},
	} {
		managed.Deployment.RuntimeMeasurements.InstanceID = pair[0]
		managed.Deployment.ComposeManager.RuntimeMeasurements.InstanceID = pair[1]
		_, err := VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{managed}, catalog)
		requireGoldenReason(t, err, "instance_binding")
	}
}

func TestGoldenComposeActionOrderUsesNanoseconds(t *testing.T) {
	first, second := goldenManagedFiles(t)
	managed := goldenManagedReport(t, first, second)
	manager := managed.Deployment.ComposeManager
	up, other := manager.Actions[0], manager.Actions[1]
	up["timestamp"] = "2025-01-31T00:00:00.000000900Z"
	down := ComposeManagerAction{"action": "compose_down", "file": up["file"], "timestamp": "2025-01-31T00:00:00.000000100Z"}
	gateway := goldenGatewayReport(t, "ab")
	catalog := goldenCatalog(t, first, second)
	for _, actions := range [][]ComposeManagerAction{{up, down, other}, {down, up, other}} {
		manager.Actions = actions
		result, err := VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{managed}, catalog)
		if err != nil {
			t.Fatal(err)
		}
		requireGoldenFiles(t, result.Models[0], first, second)
	}
}

func TestGoldenActionTimes(t *testing.T) {
	var cases []struct {
		Timestamp       string
		Active, Invalid bool
	}
	if err := json.Unmarshal(goldenFixture(t, "action-times.json"), &cases); err != nil {
		t.Fatal(err)
	}
	first, second := goldenManagedFiles(t)
	gateway := goldenGatewayReport(t, "ab")
	for _, tc := range cases {
		t.Run(tc.Timestamp, func(t *testing.T) {
			catalog := goldenCatalog(t)
			loads := 0
			v := testGoldenVerifier(t)
			v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) { loads++; return catalog, nil }
			calls := goldenComposeDownloads(t, func(_ int, path string) (int, []byte) {
				if strings.HasSuffix(path, "/prod/0.yaml") {
					return 200, first
				}
				return 200, second
			})
			down := ComposeManagerAction{"action": "compose_down", "file": "prod/0.yaml", "timestamp": tc.Timestamp}
			model := goldenManagedActions(t, goldenComposeUp("prod/0.yaml", first), goldenComposeUp("prod/1.yaml", second), down)
			result, err := VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model}, v)
			if loads != 1 {
				t.Fatalf("expected one catalog, got %d", loads)
			}
			if tc.Invalid {
				requireGoldenReason(t, err, "invalid_evidence")
				if calls.Load() != 0 {
					t.Fatal("downloaded a file before validating the action log")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			files := [][]byte{second}
			if tc.Active {
				files = append(files, first)
			}
			requireGoldenFiles(t, result.Models[0], files...)
			if int(calls.Load()) != len(files) {
				t.Fatalf("unexpected download count %d", calls.Load())
			}
		})
	}
}

func TestGoldenSelectedComposeRequiresUTF8(t *testing.T) {
	blockGoldenDownloads(t)
	first, second := goldenManagedFiles(t)
	raw := append(second, '#', 0xff)
	catalog := goldenCatalog(t, raw)
	catalog.snapshot.Files[goldenFileDigest(raw)] = catalog.snapshot.Files[goldenFileDigest(first)]
	model := goldenManagedActions(t, goldenComposeUp("prod/0.yaml", raw))
	_, err := VerifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{model}, catalog)
	requireGoldenReason(t, err, "image")
}

func TestGoldenManagedComposeRejectsUnpinnedImage(t *testing.T) {
	mixed := goldenFixture(t, "mixed-images.yaml")
	managed := goldenManagedActions(t, goldenComposeUp("prod/mixed.yaml", mixed))
	calls := goldenComposeDownloads(t, func(_ int, _ string) (int, []byte) { return 200, mixed })
	gateway, models := goldenGatewayReport(t, "ab"), []VerifiedAttestation{managed}
	catalog := goldenCatalog(t)
	if err := catalog.fetchComposeFiles(t.Context(), gateway, models); err != nil {
		t.Fatal(err)
	}
	_, err := VerifyGoldenMeasurements(t.Context(), gateway, models, catalog)
	requireGoldenReason(t, err, "image")
	if calls.Load() != 1 {
		t.Fatalf("expected one Compose download, got %d", calls.Load())
	}
}

func TestGoldenComposeDownloadChecksDigestBeforeCaching(t *testing.T) {
	first, _ := goldenManagedFiles(t)
	hash := goldenFileDigest(first)
	entry := goldenCatalog(t).snapshot.Files[hash]
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	calls := 0
	http.DefaultTransport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		want := "https://raw.githubusercontent.com/Example-Org/compose_files.v2/" + strings.Repeat("a", 40) + "/prod/0.yaml"
		if req.URL.String() != want {
			t.Errorf("unexpected Compose URL: %s", req.URL)
		}
		raw := first
		if calls == 1 {
			raw = []byte("changed")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	v := &goldenMatch{online: true}
	_, err := v.compose(t.Context(), t.Context(), hash, entry)
	requireGoldenReason(t, err, "compose_digest")
	for range 2 {
		if _, err := v.compose(t.Context(), t.Context(), hash, entry); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatalf("expected two downloads, got %d", calls)
	}
}

func TestGoldenCachedComposeRechecksImagePolicy(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	file := []byte("image: demo@" + digest)
	sum := sha256.Sum256(file)
	hash := hex.EncodeToString(sum[:])
	end := time.Now()
	catalog := newGoldenMeasurementsCatalog(goldenSnapshot{Images: map[string]map[string]goldenWindow{
		"demo": {digest: {From: goldenTime{end.Add(-time.Hour), true}, Revoked: goldenTime{end, true}}},
	}}, GoldenMeasurementsMaterials{ComposeFiles: [][]byte{file}})
	verifier := &goldenMatch{GoldenMeasurementsCatalog: catalog}
	check := func(now time.Time) error {
		images, err := verifier.compose(t.Context(), t.Context(), hash, goldenFile{})
		if err != nil {
			t.Fatal(err)
		}
		return catalog.checkImages(images, &goldenDecision{now: now})
	}
	before := end.Add(-time.Second)
	if err := check(before); err != nil {
		t.Fatal(err)
	}
	requireGoldenReason(t, check(end), "image")
	delete(catalog.snapshot.Images, "demo")
	requireGoldenReason(t, check(before), "image")
}

func TestGoldenComposeCancellation(t *testing.T) {
	for _, cancelFirst := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			cache := &goldenMatch{online: true}
			raw := "services: {}"
			sum := sha256.Sum256([]byte(raw))
			key := hex.EncodeToString(sum[:])
			file := goldenFile{Repo: "https://github.com/example/repo", Commit: strings.Repeat("a", 40), Path: "app.yaml"}
			release := make(chan struct{})
			old := http.DefaultTransport
			defer func() { http.DefaultTransport = old }()
			var calls atomic.Int32
			http.DefaultTransport = gpuTestTransport(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				select {
				case <-r.Context().Done():
					return nil, r.Context().Err()
				case <-release:
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
				}
			})
			caller, cancel := context.WithCancel(t.Context())
			defer cancel()
			load := func(ctx context.Context) <-chan error {
				done := make(chan error, 1)
				go func() { _, err := cache.compose(ctx, t.Context(), key, file); done <- err }()
				synctest.Wait()
				return done
			}
			first, second := caller, t.Context()
			if !cancelFirst {
				first, second = second, first
			}
			a, b := load(first), load(second)
			if !cancelFirst {
				a, b = b, a
			}
			cancel()
			synctest.Wait()
			select {
			case err := <-a:
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			default:
				close(release)
				t.Fatal("canceled caller still waiting")
			}
			close(release)
			if err := <-b; err != nil || calls.Load() != 1 {
				t.Fatalf("shared download: %v (%d calls)", err, calls.Load())
			}
		})
	}
}

func TestGoldenUnknownFileBlocksAllComposeDownloads(t *testing.T) {
	blockGoldenDownloads(t)
	first, second := goldenManagedFiles(t)
	model := goldenManagedActions(t, goldenComposeUp("prod/0.yaml", first), goldenComposeUp("prod/unknown.yaml", second))
	c := goldenCatalog(t)
	v := testGoldenVerifier(t)
	v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) { return c, nil }
	gateway := goldenGatewayReport(t, "ab")
	valid := goldenManagedReport(t, first, second)
	requireGoldenReason(t, c.fetchComposeFiles(t.Context(), gateway, []VerifiedAttestation{valid, model}), "compose_file")
	_, err := VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model}, v)
	requireGoldenReason(t, err, "compose_file")
}

func TestGoldenDecisionExpiresDuringDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		end := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
		time.Sleep(time.Until(end) - time.Second)
		first, second := goldenManagedFiles(t)
		c := goldenCatalog(t)
		key := goldenFileDigest(first)
		file := c.snapshot.Files[key]
		file.Revoked = goldenTime{end, true}
		c.snapshot.Files[key] = file
		v := testGoldenVerifier(t)
		v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) { return c, nil }
		calls := goldenComposeDownloads(t, func(call int, path string) (int, []byte) {
			if call == 1 && strings.HasSuffix(path, "/prod/0.yaml") {
				return 200, first
			}
			if call != 2 || !strings.HasSuffix(path, "/prod/1.yaml") {
				t.Errorf("unexpected download %d: %s", call, path)
			}
			time.Sleep(time.Second)
			return 200, second
		})
		model := goldenManagedReport(t, first, second)
		_, err := VerifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{model}, v)
		requireGoldenReason(t, err, "compose_file")
		if calls.Load() != 2 {
			t.Fatalf("expected two downloads, got %d", calls.Load())
		}
	})
}
