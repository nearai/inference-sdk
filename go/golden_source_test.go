package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestGoldenURLModes(t *testing.T) {
	for _, source := range []string{"", productionGoldenCatalogURL} {
		doc, bundle, err := goldenURLs(source)
		if err != nil || doc != productionGoldenCatalogURL || bundle != productionGoldenCatalogURL+".sigstore.json" {
			t.Fatalf("default Golden endpoints: %s %s %v", doc, bundle, err)
		}
	}
	_, err := CreateDefaultGoldenMeasurementsVerifier(GoldenMeasurementsOptions{}, GoldenMeasurementsOptions{})
	requireCode(t, err, "api.invalid_input")
	var invalid []string
	if err := json.Unmarshal(goldenFixture(t, "invalid-urls.json"), &invalid); err != nil {
		t.Fatal(err)
	}
	for _, u := range invalid {
		t.Run(u, func(t *testing.T) {
			_, err := CreateDefaultGoldenMeasurementsVerifier(GoldenMeasurementsOptions{URL: u})
			requireCode(t, err, "api.invalid_input")
		})
	}
	const endpoint = "https://example.org/catalog.json"
	for _, config := range []GoldenMeasurementsOptions{
		{URL: endpoint, Catalog: &GoldenMeasurementsCatalog{}},
		{CertificateIdentity: "https://example.org/publish", Catalog: &GoldenMeasurementsCatalog{}},
		{CatalogTTL: new(-time.Second)},
		{CatalogTTL: new(time.Duration), Catalog: &GoldenMeasurementsCatalog{}},
	} {
		_, err := CreateDefaultGoldenMeasurementsVerifier(config)
		requireCode(t, err, "api.invalid_input")
	}
}

func TestGoldenCustomURL(t *testing.T) {
	const path = "/mirror%2Fprod/catalog.json"
	const query = "?v=2&tag=a%2Bb&tag=c+d"
	var requests []string
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Api-Key") != "" {
			t.Error("unexpected credentials on Golden download")
		}
		mu.Lock()
		requests = append(requests, r.RequestURI)
		mu.Unlock()
		w.Write([]byte("{}"))
	}))
	defer func() {
		server.Close()
		want := []string{path + query, path + ".sigstore.json" + query}
		want = append(want, want...) // The verifier and standalone download each request both files.
		slices.Sort(want)
		slices.Sort(requests)
		if !reflect.DeepEqual(requests, want) {
			t.Errorf("Golden downloads: got %v, want %v", requests, want)
		}
	}()
	v := testGoldenVerifier(t, GoldenMeasurementsOptions{URL: server.URL + path + query})
	client, _ := fakeClient(t, goldenGateway(t, "ab"), func(o *InferenceOptions) {
		o.GoldenMeasurements = v
	})
	_, err := client.VerifyDeployment(t.Context(), "canonical/model")
	requireGoldenReason(t, err, "signature")

	_, err = FetchGoldenMeasurementsCatalog(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{goldenModelReport(t)},
		GoldenMeasurementsFetchOptions{URL: server.URL + path + query})
	requireGoldenReason(t, err, "signature")
}

func TestVerifyGoldenMeasurementsOnline(t *testing.T) {
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	var requests []string
	var mu sync.Mutex
	http.DefaultTransport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		requests = append(requests, req.Method+" "+req.URL.String())
		mu.Unlock()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	gateway, models := goldenGatewayReport(t, "ab"), []VerifiedAttestation{goldenModelReport(t)}
	_, err := VerifyGoldenMeasurements(t.Context(), gateway, models, nil)
	requireGoldenReason(t, err, "signature")
	want := []string{"GET " + productionGoldenCatalogURL, "GET " + productionGoldenCatalogURL + ".sigstore.json"}
	slices.Sort(requests)
	if !reflect.DeepEqual(requests, want) {
		t.Fatalf("got %v, want %v", requests, want)
	}
}

func TestGoldenPartialCatalogDownload(t *testing.T) {
	calls := goldenComposeDownloads(t, func(_ int, _ string) (int, []byte) {
		return http.StatusPartialContent, []byte("{}")
	})
	v := testGoldenVerifier(t, GoldenMeasurementsOptions{URL: "https://example.org/catalog.json"})
	_, err := v.Verify(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{goldenModelReport(t)})
	requireGoldenReason(t, err, "unavailable")
	if calls.Load() != 2 {
		t.Fatalf("expected one catalog and bundle, got %d downloads", calls.Load())
	}
}

func TestGoldenReplacesComposeCacheOnlyAfterSuccessfulRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2025, 1, 31, 0, 0, 0, 0, time.UTC)))
		original := http.DefaultTransport
		t.Cleanup(func() { http.DefaultTransport = original })
		first, _ := goldenManagedFiles(t)
		var files, loads int
		http.DefaultTransport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
			files++
			if req.URL.Path == "" || !strings.HasSuffix(req.URL.Path, "/prod/0.yaml") {
				t.Errorf("unexpected request %s", req.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(first))}, nil
		})
		gateway := goldenGatewayReport(t, "ab")
		model := goldenManagedActions(t, goldenComposeUp("prod/0.yaml", first))
		catalog := goldenCatalog(t)
		verifier := testGoldenVerifier(t, GoldenMeasurementsOptions{CatalogTTL: new(time.Minute)})
		verifier.load = func(context.Context) (*GoldenMeasurementsCatalog, error) {
			loads++
			if loads == 2 || loads == 3 {
				return nil, goldenError("signature")
			}
			return catalog, nil
		}
		check := func(force bool) error {
			_, err := VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model, model}, verifier, GoldenVerificationOptions{ForceRefresh: force})
			return err
		}
		if err := check(false); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Second)
		requireGoldenReason(t, check(true), "signature")
		if err := check(false); err != nil || files != 1 || loads != 2 {
			t.Fatalf("failed refresh discarded live inputs: %v, files %d, catalogs %d", err, files, loads)
		}
		time.Sleep(30 * time.Second)
		requireGoldenReason(t, check(false), "signature")
		if files != 1 || loads != 3 {
			t.Fatalf("failed refresh fell back to expired files: %d files, %d loads", files, loads)
		}
		if err := check(false); err != nil || files != 2 || loads != 4 {
			t.Fatalf("expired inputs remained active: %v, files %d, catalogs %d", err, files, loads)
		}
		if err := check(true); err != nil || files != 3 || loads != 5 {
			t.Fatalf("forced refresh reused old files: %v, files %d, catalogs %d", err, files, loads)
		}
	})
}

func TestGoldenManagedFileCache(t *testing.T) {
	first, _ := goldenManagedFiles(t)
	gateway := goldenGatewayReport(t, "ab")
	model := goldenManagedActions(t, goldenComposeUp("prod/0.yaml", first))
	catalog := goldenCatalog(t)
	for _, scenario := range []string{"zero TTL", "mismatch", "unavailable", "compose_digest", "retry"} {
		t.Run(scenario, func(t *testing.T) {
			ttl := time.Hour
			if scenario == "zero TTL" {
				ttl = 0
			}
			var loads int
			v := testGoldenVerifier(t, GoldenMeasurementsOptions{CatalogTTL: &ttl})
			v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) { loads++; return catalog, nil }
			calls := goldenComposeDownloads(t, func(n int, _ string) (int, []byte) {
				if n == 1 && scenario == "retry" {
					return 503, nil
				}
				if n == 2 && scenario == "unavailable" {
					return 404, nil
				}
				if n == 2 && scenario == "compose_digest" {
					return 200, []byte("changed")
				}
				return 200, first
			})
			check := func(force bool, second VerifiedAttestation) error {
				_, err := VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model, second}, v, GoldenVerificationOptions{ForceRefresh: force})
				return err
			}
			if err := check(false, model); err != nil {
				t.Fatal(err)
			}
			wantLoads, wantFiles := 2, 2
			switch scenario {
			case "retry":
				wantLoads = 1
			case "mismatch":
				invalid := model
				invalid.Deployment.RuntimeMeasurements.AppID = strings.Repeat("00", 20)
				requireGoldenReason(t, check(false, invalid), "keys")
				if loads != 2 || calls.Load() != 2 {
					t.Fatalf("after mismatch: %d catalogs, %d files", loads, calls.Load())
				}
			case "unavailable", "compose_digest":
				requireGoldenReason(t, check(true, model), scenario)
				wantFiles = 3
			}
			if err := check(false, model); err != nil {
				t.Fatal(err)
			}
			if loads != wantLoads || int(calls.Load()) != wantFiles {
				t.Fatalf("got %d catalogs and %d files, want %d and %d", loads, calls.Load(), wantLoads, wantFiles)
			}
		})
	}
}

func TestGoldenSharesCatalogAndFileOnlyWithinOneVerifier(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2025, 1, 31, 0, 0, 0, 0, time.UTC)))
		first, _ := goldenManagedFiles(t)
		gateway := goldenGatewayReport(t, "ab")
		models := []VerifiedAttestation{goldenManagedActions(t, goldenComposeUp("prod/0.yaml", first))}
		catalog := goldenCatalog(t)
		var loads atomic.Int32
		startFiles, finishFiles := make(chan struct{}), make(chan struct{})
		load := func(context.Context) (*GoldenMeasurementsCatalog, error) {
			loads.Add(1)
			<-startFiles
			return catalog, nil
		}
		shared, other := testGoldenVerifier(t), testGoldenVerifier(t)
		shared.load, other.load = load, load
		calls := goldenComposeDownloads(t, func(_ int, _ string) (int, []byte) {
			<-finishFiles
			return 200, first
		})
		check := func(v *goldenVerifier) {
			result, err := VerifyGoldenMeasurements(t.Context(), gateway, models, v)
			if err != nil || result.Digest != catalog.Digest() {
				t.Errorf("wrong verified catalog: %v", err)
			}
		}
		go check(shared)
		go check(shared)
		go check(other)
		synctest.Wait()
		close(startFiles)
		synctest.Wait()
		close(finishFiles)
		synctest.Wait()
		check(shared)
		check(other)
		if loads.Load() != 2 || calls.Load() != 2 {
			t.Fatalf("got %d catalogs and %d files, want one of each per verifier", loads.Load(), calls.Load())
		}
	})
}

func TestGoldenLateComposeCannotChangeTheRefreshedCatalog(t *testing.T) {
	for _, failure := range []string{"neither", "old", "new"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				time.Sleep(time.Until(time.Date(2025, 1, 31, 0, 0, 0, 0, time.UTC)))
				first, _ := goldenManagedFiles(t)
				gateway := goldenGatewayReport(t, "ab")
				models := []VerifiedAttestation{goldenManagedActions(t, goldenComposeUp("prod/0.yaml", first))}
				old := goldenCatalog(t)
				materials := GoldenMeasurementsMaterials{CatalogJSON: append(goldenFixture(t, "boot.json"), '\n')}
				fresh, err := goldenMeasurementsCatalogFromVerified(materials, productionGoldenCertificateIdentity)
				if err != nil {
					t.Fatal(err)
				}
				var loads int
				v := testGoldenVerifier(t)
				v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) {
					loads++
					if loads == 1 {
						return old, nil
					}
					return fresh, nil
				}
				started, release := make(chan struct{}), make(chan struct{})
				calls := goldenComposeDownloads(t, func(n int, _ string) (int, []byte) {
					if n == 1 {
						close(started)
						<-release
						if failure == "old" {
							return 404, nil
						}
					} else if n == 2 && failure == "new" {
						return 200, []byte("changed")
					}
					return 200, first
				})
				check := func(force bool) (*GoldenMeasurementsResult, error) {
					return VerifyGoldenMeasurements(t.Context(), gateway, models, v, GoldenVerificationOptions{ForceRefresh: force})
				}
				var previous *GoldenMeasurementsResult
				var previousErr error
				done := make(chan struct{})
				go func() { previous, previousErr = check(false); close(done) }()
				<-started
				result, err := check(true)
				close(release)
				<-done
				wantFiles := 2
				if failure == "new" {
					requireGoldenReason(t, err, "compose_digest")
					wantFiles = 3
				} else if err != nil || result.Digest != fresh.Digest() {
					t.Fatalf("wrong refreshed catalog: %v", err)
				}
				if failure == "old" {
					requireGoldenReason(t, previousErr, "unavailable")
				} else if previousErr != nil || previous.Digest != old.Digest() {
					t.Fatalf("wrong original catalog: %v", previousErr)
				}
				result, err = check(false)
				if err != nil || result.Digest != fresh.Digest() || loads != 2 || int(calls.Load()) != wantFiles {
					t.Fatalf("after late download: %v, %d catalogs, %d files", err, loads, calls.Load())
				}
			})
		})
	}
}

func TestGoldenFetchDefersDeploymentPolicy(t *testing.T) {
	first, _ := goldenManagedFiles(t)
	gateway := goldenGatewayReport(t, "ab")
	model := goldenManagedActions(t, goldenComposeUp("prod/0.yaml", first))
	model.Deployment.RuntimeMeasurements.AppID = strings.Repeat("00", 20)
	models := []VerifiedAttestation{model}
	calls := goldenComposeDownloads(t, func(_ int, _ string) (int, []byte) { return 200, first })
	catalog := goldenCatalog(t)
	if err := catalog.fetchComposeFiles(t.Context(), gateway, models); err != nil {
		t.Fatal(err)
	}
	_, err := VerifyGoldenMeasurements(t.Context(), gateway, models, catalog)
	requireGoldenReason(t, err, "keys")
	if calls.Load() != 1 {
		t.Fatalf("expected one Compose download, got %d", calls.Load())
	}
}

func TestGoldenExportReplaysOnlyActiveFiles(t *testing.T) {
	first, second := goldenManagedFiles(t)
	// Use the same preverified fixture boundary as the online verifier tests.
	original := GoldenMeasurementsMaterials{CatalogJSON: goldenFixture(t, "boot.json"), SignatureBundle: []byte("{}\n")}
	catalog, err := goldenMeasurementsCatalogFromVerified(original, productionGoldenCertificateIdentity)
	if err != nil {
		t.Fatal(err)
	}
	late := goldenComposeUp("prod/0.yaml", first)
	late["timestamp"] = "2025-01-31T01:00:00Z"
	unused := goldenComposeUp("prod/mixed.yaml", goldenFixture(t, "mixed-images.yaml"))
	model := goldenManagedActions(t, late, unused, goldenComposeUp("prod/1.yaml", second), ComposeManagerAction{
		"action": "compose_down", "file": unused["file"], "timestamp": unused["timestamp"],
	})
	gateway := goldenGatewayReport(t, "ab")
	models := []VerifiedAttestation{model, model}
	calls := goldenComposeDownloads(t, func(_ int, path string) (int, []byte) {
		if strings.HasSuffix(path, "/prod/0.yaml") {
			return 200, first
		}
		if strings.HasSuffix(path, "/prod/1.yaml") {
			return 200, second
		}
		t.Errorf("requested inactive file: %s", path)
		return 404, nil
	})
	if err := catalog.fetchComposeFiles(t.Context(), gateway, models); err != nil {
		t.Fatal(err)
	}
	want := original
	want.ComposeFiles = [][]byte{first, second}
	archive := catalog.ExportMaterials()
	if calls.Load() != 2 || !reflect.DeepEqual(archive, want) {
		t.Fatalf("archive mismatch, downloads %d", calls.Load())
	}
	slices.Reverse(archive.ComposeFiles)
	offline, err := goldenMeasurementsCatalogFromVerified(archive, productionGoldenCertificateIdentity)
	if err != nil {
		t.Fatal(err)
	}
	clear(archive.CatalogJSON)
	clear(archive.SignatureBundle)
	clear(archive.ComposeFiles[0])
	if !reflect.DeepEqual(catalog.ExportMaterials(), want) ||
		!bytes.Equal(offline.ExportMaterials().SignatureBundle, original.SignatureBundle) {
		t.Fatal("mutating exported materials changed the catalog")
	}
	result, err := VerifyGoldenMeasurements(t.Context(), gateway, models, catalog)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := VerifyGoldenMeasurements(t.Context(), gateway, models, offline)
	if err != nil || calls.Load() != 2 || !reflect.DeepEqual(result, replayed) {
		t.Fatalf("offline result mismatch: %v, downloads %d", err, calls.Load())
	}
}
