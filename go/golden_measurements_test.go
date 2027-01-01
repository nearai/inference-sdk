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
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func requireGoldenReason(t *testing.T, err error, reason string) {
	t.Helper()
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != "policy.golden_measurements" {
		t.Fatalf("expected a Golden verification error, got %v", err)
	}
	if got := failure.Details["reason"]; got != reason {
		t.Fatalf("expected reason %q, got %v", reason, got)
	}
}

func testGoldenVerifier(t *testing.T, options ...goldenMeasurementsOptions) *goldenVerifier {
	t.Helper()
	v, err := createDefaultGoldenMeasurementsVerifier(options...)
	if err != nil {
		t.Fatal(err)
	}
	return v.(*goldenVerifier)
}

func goldenBootMeasurements() TDXBootMeasurements {
	return TDXBootMeasurements{
		MRTD:  bytes.Repeat([]byte{1}, 48),
		RTMR0: bytes.Repeat([]byte{2}, 48),
		RTMR1: bytes.Repeat([]byte{3}, 48),
		RTMR2: bytes.Repeat([]byte{4}, 48),
	}
}

func goldenGateway(t *testing.T, digest string) *fakeCloud {
	t.Helper()
	return goldenDeployment(t, digest, "22", "66")
}

func goldenClient(t *testing.T, digest string, verifier goldenMeasurementsVerifier) (*InferenceClient, *fakeCloud) {
	t.Helper()
	gateway := goldenGateway(t, digest)
	gateway.tee = true
	model := goldenDeployment(t, "ab", "11", "55")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/attestation/report" && r.URL.Query().Has("model") {
			model.ServeHTTP(w, r)
			return
		}
		gateway.ServeHTTP(w, r)
	})
	client, _ := fakeClient(t, handler, func(o *InferenceOptions) { o.goldenMeasurements = verifier })
	return client, gateway
}

func goldenDeployment(t *testing.T, digest, appID, osHash string) *fakeCloud {
	t.Helper()
	f := newFakeCloud(t)
	f.a.AppCompose = `{"docker_compose_file":"image: demo@sha256:` + strings.Repeat(digest, 32) + `"}`
	f.a.VMConfig = `{"cpu_count":4,"memory_size":8589934592,"qemu_version":"9","num_gpus":1}`
	compose := sha256.Sum256([]byte(f.a.AppCompose))
	copy(f.q.MRConfigID[1:], compose[:])
	f.q.BootMeasurements = goldenBootMeasurements()
	f.a.EventLog, f.q.RTMR3 = runtimeLog(t,
		runtimeEvent{"app-id", strings.Repeat(appID, 20)}, runtimeEvent{"mr-kms", strings.Repeat("33", 32)},
		runtimeEvent{"os-image-hash", strings.Repeat(osHash, 32)}, runtimeEvent{"system-ready", ""},
	)
	return f
}

func goldenFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../test-fixtures/golden-" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func goldenCatalog(t *testing.T, files ...[]byte) *goldenMeasurementsCatalog {
	t.Helper()
	catalog, err := goldenMeasurementsCatalogFromVerified(goldenFixture(t, "boot.json"), files, productionGoldenCertificateIdentity)
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func goldenGatewayReport(t *testing.T, digest string) VerifiedAttestation {
	t.Helper()
	g := goldenGateway(t, digest)
	report, err := VerifyGatewayAttestation(t.Context(), g.a, ClientBinding{Nonce: g.a.Nonce}, VerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(g.q)}})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func goldenModelReport(t *testing.T) VerifiedAttestation {
	t.Helper()
	m := goldenDeployment(t, "ab", "11", "55")
	report, err := VerifyModelAttestation(t.Context(), m.a, ClientBinding{Nonce: m.a.Nonce}, VerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(m.q)}})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func goldenSNPReport(t *testing.T) VerifiedAttestation {
	t.Helper()
	return VerifiedAttestation{
		Report: Attestation{VMConfig: string(goldenFixture(t, "snp-vm.json"))},
		Deployment: MeasuredDeployment{
			RuntimeMeasurements: RuntimeMeasurements{AppID: strings.Repeat("11", 20), SNPLaunchMeasurement: strings.Repeat("01", 48)},
			AppCompose:          string(fixtureJSON(t, map[string]string{"docker_compose_file": "image: demo@sha256:" + strings.Repeat("ab", 32)})),
		},
	}
}

func goldenFileDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func goldenComposeUp(path string, raw []byte) ComposeManagerAction {
	return ComposeManagerAction{
		"action": "compose_up", "timestamp": "2025-01-31T00:00:00Z",
		"file": path, "file_sha256": goldenFileDigest(raw),
	}
}

func goldenManagedReport(t *testing.T, first, second []byte) VerifiedAttestation {
	t.Helper()
	return goldenManagedActions(t, goldenComposeUp("prod/0.yaml", first), goldenComposeUp("prod/1.yaml", second))
}

func goldenManagedActions(t *testing.T, actions ...ComposeManagerAction) VerifiedAttestation {
	t.Helper()
	model := goldenModelReport(t)
	model.Deployment.RuntimeMeasurements.InstanceID = strings.Repeat("44", 20)
	model.Deployment.ComposeManager = &VerifiedComposeManagerAttestation{
		RuntimeMeasurements: model.Deployment.RuntimeMeasurements,
		Actions:             actions,
	}
	return model
}

func goldenManagedFiles(t *testing.T) ([]byte, []byte) {
	t.Helper()
	return goldenFixture(t, "managed-build.yaml"), []byte("services: {}\r\n")
}

func requireGoldenFiles(t *testing.T, report goldenMeasurementsReport, files ...[]byte) {
	t.Helper()
	var expected []string
	for _, raw := range files {
		expected = append(expected, goldenFileDigest(raw))
	}
	slices.Sort(expected)
	if !slices.Equal(report.ComposeFiles, expected) {
		t.Fatalf("expected Compose files %v, got %v", expected, report.ComposeFiles)
	}
}

func blockGoldenDownloads(t *testing.T) {
	t.Helper()
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = gpuTestTransport(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected Golden download")
		return nil, errors.New("unexpected request")
	})
}

func TestGoldenInvalidSignatureBeforeSchemaVersion(t *testing.T) {
	_, err := newGoldenMeasurementsCatalogFromSigned([]byte(`{"schema_version":2}`), []byte("{}"), nil)
	requireGoldenReason(t, err, "signature")
}

func TestGoldenSchemaVersion(t *testing.T) {
	newer := []byte(`{"schema_version":2,"published_at":{}}`)
	_, err := goldenMeasurementsCatalogFromVerified(newer, nil, productionGoldenCertificateIdentity)
	requireGoldenReason(t, err, "unsupported_schema_version")
	details := err.(*Error).Details
	if details["actual"] != 2 || !reflect.DeepEqual(details["supported"], []int{1}) {
		t.Fatalf("unexpected schema details: %v", details)
	}
	for _, doc := range []string{`{}`, `{"schema_version":"2"}`, `{"schema_version":0}`, `{"schema_version":1}`} {
		_, err = goldenMeasurementsCatalogFromVerified([]byte(doc), nil, productionGoldenCertificateIdentity)
		requireGoldenReason(t, err, "snapshot")
	}
}

func TestGoldenCertificateIdentity(t *testing.T) {
	raw := goldenFixture(t, "boot.json")
	const other = "https://example.org/publish"
	doc := bytes.Replace(raw, []byte(productionGoldenCertificateIdentity), []byte(other), 1)
	if _, err := goldenMeasurementsCatalogFromVerified(doc, nil, other); err != nil {
		t.Fatal(err)
	}
	_, err := goldenMeasurementsCatalogFromVerified(doc, nil, productionGoldenCertificateIdentity)
	requireGoldenReason(t, err, "snapshot")
}

func TestGoldenURLModes(t *testing.T) {
	disabled, _ := fakeClient(t, newFakeCloud(t), nil)
	if disabled.options.goldenMeasurements != nil {
		t.Fatal("unexpected Golden verification without options")
	}
	for _, source := range []string{"", productionGoldenCatalogURL + "#ignored"} {
		doc, bundle, err := goldenURLs(source)
		if err != nil || doc != productionGoldenCatalogURL || bundle != productionGoldenCatalogURL+".sigstore.json" {
			t.Fatalf("default Golden endpoints: %s %s %v", doc, bundle, err)
		}
	}
	_, err := createDefaultGoldenMeasurementsVerifier(goldenMeasurementsOptions{}, goldenMeasurementsOptions{})
	requireCode(t, err, "api.invalid_input")
	const endpoint = "https://example.org/catalog.json"
	for _, config := range []goldenMeasurementsOptions{
		{URL: "catalog.json"}, {URL: "https:///catalog.json"}, {URL: "https://:443/catalog.json"},
		{URL: "file:///catalog.json"}, {URL: "ftp://example.org/catalog.json"},
		{URL: "https://user@example.org/catalog.json"},
		{URL: endpoint, Catalog: &goldenMeasurementsCatalog{}},
		{CertificateIdentity: "https://example.org/publish", Catalog: &goldenMeasurementsCatalog{}},
		{CatalogTTL: new(-time.Second)},
		{CatalogTTL: new(time.Duration), Catalog: &goldenMeasurementsCatalog{}},
	} {
		_, err := createDefaultGoldenMeasurementsVerifier(config)
		requireCode(t, err, "api.invalid_input")
	}
}

func TestGoldenCustomURL(t *testing.T) {
	const path = "/mirror%2Fprod/catalog.json"
	const query = "?v=2&tag=a%2Bb&tag=c+d"
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Api-Key") != "" {
			t.Error("unexpected credentials on Golden download")
		}
		requests = append(requests, r.RequestURI)
		w.Write([]byte("{}"))
	}))
	defer func() {
		server.Close()
		want := []string{path + query, path + ".sigstore.json" + query}
		if !reflect.DeepEqual(requests, want) {
			t.Errorf("Golden downloads: got %v, want %v", requests, want)
		}
	}()
	v := testGoldenVerifier(t, goldenMeasurementsOptions{URL: server.URL + path + query + "#ignored"})
	client, _ := goldenClient(t, "ab", v)
	v.current = &goldenMeasurementsCatalog{}
	v.expires = time.Now().Add(time.Hour)
	_, cached, err := v.get(t.Context(), client.ctx, false)
	if err != nil || !cached {
		t.Fatalf("expected a cached catalog, got %v", err)
	}
	_, err = client.VerifyWithOptions(t.Context(), "canonical/model", VerifyOptions{ForceRefresh: true})
	requireGoldenReason(t, err, "signature")
}

func TestAttestationBootMeasurements(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	q.BootMeasurements = goldenBootMeasurements()
	options := VerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}}
	binding := ClientBinding{Nonce: a.Nonce}
	gateway, err := VerifyGatewayAttestation(t.Context(), a, binding, options)
	if err != nil {
		t.Fatal(err)
	}
	model, err := VerifyModelAttestation(t.Context(), a, binding, options)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gateway.BootMeasurements, q.BootMeasurements) || !reflect.DeepEqual(model.BootMeasurements, q.BootMeasurements) {
		t.Fatal("gateway and model must expose the boot measurements from the verified quote")
	}
}

func TestGoldenBoot(t *testing.T) {
	golden := goldenCatalog(t)
	boot := goldenBootMeasurements()
	d := MeasuredDeployment{RuntimeMeasurements: RuntimeMeasurements{AppID: strings.Repeat("11", 20), MRKMS: strings.Repeat("33", 32), OSImageHash: strings.Repeat("55", 32)}}
	const vm = `{"cpu_count":4,"memory_size":8589934592,"qemu_version":"9","num_gpus":1}`
	now := &goldenDecision{now: time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)}
	mixed := goldenFixture(t, "mixed-images.yaml")
	d.AppCompose = string(fixtureJSON(t, map[string]string{"docker_compose_file": string(mixed)}))
	requireGoldenReason(t, golden.check("inference", boot, d, vm, now), "image")
	requireGoldenReason(t, golden.images("library/demo@sha256:"+strings.Repeat("ab", 32), now, false), "image")
	for _, tc := range []struct{ digest, config, reason string }{{"ab", vm, ""}, {"cd", vm, "image"}, {"ef", vm, "image"}, {"ab", "{}", "shape"}} {
		d.AppCompose = `{"docker_compose_file":"image: ${IMAGE:-docker.io/library/Demo:tag@sha256:` + strings.Repeat(tc.digest, 32) + `}"}`
		err := golden.check("inference", boot, d, tc.config, now)
		if tc.reason == "" {
			if err != nil {
				t.Fatal(err)
			}
			continue
		}
		requireGoldenReason(t, err, tc.reason)
	}
	requireGoldenReason(t, golden.check("inference", TDXBootMeasurements{}, d, vm, now), "shape")
	boot.RTMR1[0] ^= 1
	requireGoldenReason(t, golden.check("inference", boot, d, vm, now), "shape")
}

func TestGoldenBootServices(t *testing.T) {
	var cases []struct {
		Name, Compose   string
		RequiresManager bool `json:"requires_manager"`
	}
	if err := json.Unmarshal(goldenFixture(t, "boot-services.json"), &cases); err != nil {
		t.Fatal(err)
	}
	catalog := goldenCatalog(t)
	gateway := goldenGatewayReport(t, "ab")
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			model := goldenModelReport(t)
			model.Deployment.AppCompose = string(fixtureJSON(t, map[string]string{"docker_compose_file": tc.Compose}))
			_, err := verifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model}, catalog)
			if tc.RequiresManager {
				requireGoldenReason(t, err, "missing_manager")
			} else if err != nil {
				t.Fatalf("expected verification without manager evidence, got %#v", err)
			}
		})
	}
}

func goldenAppTableCatalog(t *testing.T, tables map[string]json.RawMessage) (*goldenMeasurementsCatalog, error) {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(goldenFixture(t, "boot.json"), &doc); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"apps", "kms_roots"} {
		if raw, ok := tables[name]; ok {
			doc[name] = raw
		}
	}
	return goldenMeasurementsCatalogFromVerified(fixtureJSON(t, doc), nil, productionGoldenCertificateIdentity)
}

func TestGoldenAppTable(t *testing.T) {
	var tables map[string]json.RawMessage
	if err := json.Unmarshal(goldenFixture(t, "apps.json"), &tables); err != nil {
		t.Fatal(err)
	}
	catalog, err := goldenAppTableCatalog(t, tables)
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Kind, Platform string
		AppID                string `json:"app_id"`
		MRKMS                string `json:"mr_kms"`
		At                   time.Time
		Reason               string
	}
	if err := json.Unmarshal(tables["cases"], &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			model := goldenSNPReport(t)
			if tc.Platform == "tdx" {
				model.Report.VMConfig = `{"cpu_count":4,"memory_size":8589934592,"qemu_version":"9","num_gpus":1}`
				model.BootMeasurements = goldenBootMeasurements()
				os := "55"
				if tc.Kind == "cloud_api" {
					os = "66"
				}
				model.Deployment.RuntimeMeasurements = RuntimeMeasurements{OSImageHash: strings.Repeat(os, 32)}
			}
			model.Deployment.RuntimeMeasurements.AppID = tc.AppID
			model.Deployment.RuntimeMeasurements.MRKMS = tc.MRKMS
			err := catalog.check(tc.Kind, model.BootMeasurements, model.Deployment, model.Report.VMConfig, &goldenDecision{now: tc.At})
			if tc.Reason != "" {
				requireGoldenReason(t, err, tc.Reason)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
	for name, invalid := range map[string]map[string]json.RawMessage{
		"no KMS roots":                     {"apps": json.RawMessage(`{}`)},
		"apps that are not an object":      {"apps": json.RawMessage(`[]`), "kms_roots": json.RawMessage(`{}`)},
		"KMS roots that are not an object": {"apps": json.RawMessage(`{}`), "kms_roots": json.RawMessage(`[]`)},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := goldenAppTableCatalog(t, invalid)
			requireGoldenReason(t, err, "snapshot")
		})
	}
}

func TestGoldenSNPRejectsComposeManager(t *testing.T) {
	model := goldenSNPReport(t)
	model.Deployment.RuntimeMeasurements.InstanceID = strings.Repeat("44", 20)
	model.Deployment.ComposeManager = &VerifiedComposeManagerAttestation{RuntimeMeasurements: model.Deployment.RuntimeMeasurements}
	_, err := verifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{model}, goldenCatalog(t))
	requireGoldenReason(t, err, "unsupported_snp_manager")
}

func TestGoldenSNPMeasurements(t *testing.T) {
	catalog := goldenCatalog(t)
	model := goldenSNPReport(t)
	decision := &goldenDecision{now: time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)}
	check := func(m VerifiedAttestation) error {
		return catalog.check("inference", m.BootMeasurements, m.Deployment, m.Report.VMConfig, decision)
	}
	withTDX := model
	withTDX.BootMeasurements = goldenBootMeasurements()
	requireGoldenReason(t, check(withTDX), "shape")
	missingID := model
	missingID.Deployment.RuntimeMeasurements.AppID = ""
	requireGoldenReason(t, check(missingID), "keys")
	wrongMeasurement := model
	wrongMeasurement.Deployment.RuntimeMeasurements.SNPLaunchMeasurement = strings.Repeat("02", 48)
	requireGoldenReason(t, check(wrongMeasurement), "shape")
	wrongOS := model
	wrongOS.Report.VMConfig = strings.Replace(model.Report.VMConfig, strings.Repeat("55", 32), strings.Repeat("66", 32), 1)
	requireGoldenReason(t, check(wrongOS), "os_image")
	decision.now = time.Date(2025, 1, 14, 23, 59, 59, 0, time.UTC)
	requireGoldenReason(t, check(model), "shape")
}

func TestGoldenSNPRequiresNestedVMFieldsOnlyWhenPinned(t *testing.T) {
	catalog := goldenCatalog(t)
	model := goldenSNPReport(t)
	var vm map[string]any
	if err := json.Unmarshal([]byte(model.Report.VMConfig), &vm); err != nil {
		t.Fatal(err)
	}
	check := func() error {
		return catalog.check("inference", model.BootMeasurements, model.Deployment, string(fixtureJSON(t, vm)), &goldenDecision{now: time.Now()})
	}
	vm["vcpu_type"], vm["guest_features"] = "EPYC-v4", 1
	for _, invalid := range []string{
		`{`,
		`{"guest_features":1}`,
		`{"vcpu_type":"EPYC-v4"}`,
		`{"vcpu_type":"EPYC-v4","guest_features":true}`,
		`{"vcpu_type":"EPYC-v4","guest_features":2}`,
		`{"vcpu_type":"EPYC-v3","guest_features":1}`,
	} {
		vm["sev_snp_measurement"] = invalid
		requireGoldenReason(t, check(), "shape")
	}
	delete(vm, "sev_snp_measurement")
	requireGoldenReason(t, check(), "shape")

	cfg := catalog.snapshot.OS[strings.Repeat("55", 32)].Shapes[0].Config
	delete(cfg, "vcpu_type")
	delete(cfg, "guest_features")
	if err := check(); err != nil {
		t.Fatal(err)
	}
}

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

func TestGoldenFixedComposeFiles(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	first := []byte("image: first@" + digest)
	second := []byte("image: second@" + digest)
	firstHash, secondHash := sha256.Sum256(first), sha256.Sum256(second)
	firstKey, secondKey := hex.EncodeToString(firstHash[:]), hex.EncodeToString(secondHash[:])
	catalog := newGoldenMeasurementsCatalog(goldenSnapshot{}, nil, [][]byte{second, []byte("unused"), first, second})
	clear(first)
	clear(second)
	for range 2 {
		cache := testGoldenVerifier(t, goldenMeasurementsOptions{Catalog: catalog})
		for _, tc := range []struct{ hash, name string }{
			{firstKey, "first"}, {secondKey, "second"},
		} {
			got, err := cache.compose(t.Context(), t.Context(), tc.hash, goldenFile{})
			if _, ok := got[goldenImage{tc.name, digest}]; err != nil || !ok || len(got) != 1 {
				t.Fatalf("expected %s, got %v, %v", tc.name, got, err)
			}
		}
		_, err := cache.compose(t.Context(), t.Context(), strings.Repeat("00", 32), goldenFile{})
		requireGoldenReason(t, err, "missing_compose_file")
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
	catalog := goldenCatalog(t, second, []byte("unused"), first, second)
	managed := goldenManagedReport(t, first, second)
	models := []VerifiedAttestation{goldenModelReport(t), managed}
	result, err := verifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), models, catalog)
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
	for _, catalog := range []*goldenMeasurementsCatalog{
		goldenCatalog(t, second),
		goldenCatalog(t, first, []byte("services: {}\n")),
	} {
		_, err := verifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{managed}, catalog)
		requireGoldenReason(t, err, "missing_compose_file")
	}
}

func TestGoldenComposeInstanceBinding(t *testing.T) {
	first, second := goldenManagedFiles(t)
	managed := goldenManagedReport(t, first, second)
	gateway := goldenGatewayReport(t, "ab")
	catalog := goldenCatalog(t, first, second)
	for _, id := range []string{"", strings.Repeat("55", 20)} {
		managed.Deployment.ComposeManager.RuntimeMeasurements.InstanceID = id
		_, err := verifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{managed}, catalog)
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
		result, err := verifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{managed}, catalog)
		if err != nil {
			t.Fatal(err)
		}
		requireGoldenFiles(t, result.Models[0], first, second)
	}
}

func TestGoldenOnlyActiveComposeFilesCount(t *testing.T) {
	first, second := goldenManagedFiles(t)
	up := goldenComposeUp("prod/0.yaml", first)
	down := ComposeManagerAction{"action": "compose_down", "file": up["file"], "timestamp": "2025-01-31T00:00:01Z"}
	gateway := goldenGatewayReport(t, "ab")
	active := goldenManagedActions(t, up, down, goldenComposeUp("prod/1.yaml", second))
	result, err := verifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{active}, goldenCatalog(t, second))
	if err != nil {
		t.Fatal(err)
	}
	requireGoldenFiles(t, result.Models[0], second)

	stopped := goldenManagedActions(t, up, down)
	_, err = verifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{stopped}, goldenCatalog(t, first))
	requireGoldenReason(t, err, "compose_file")
}

func TestGoldenManagedComposeRejectsUnpinnedImage(t *testing.T) {
	mixed := goldenFixture(t, "mixed-images.yaml")
	managed := goldenManagedActions(t, goldenComposeUp("prod/mixed.yaml", mixed))
	_, err := verifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{managed}, goldenCatalog(t, mixed))
	requireGoldenReason(t, err, "image")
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
	v := testGoldenVerifier(t)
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
		"demo": {digest: {From: end.Add(-time.Hour), Revoked: &end}},
	}}, nil, [][]byte{file})
	verifier := testGoldenVerifier(t, goldenMeasurementsOptions{Catalog: catalog})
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
			cache := &goldenVerifier{}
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

func TestGoldenDecisionExpiresDuringDownload(t *testing.T) {
	end := time.Now()
	d := goldenDecision{now: end.Add(-time.Second)}
	if !d.active(goldenWindow{From: end.Add(-time.Hour), Revoked: &end}, "compose_file") {
		t.Fatal("unexpected rejection before revocation")
	}
	requireGoldenReason(t, d.finish(end), "compose_file")
}

func TestVerifyGoldenMeasurementsOnline(t *testing.T) {
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	var requests []string
	http.DefaultTransport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
		requests = append(requests, req.Method+" "+req.URL.String())
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	_, err := verifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{goldenModelReport(t)}, nil)
	requireGoldenReason(t, err, "signature")
	want := []string{"GET " + productionGoldenCatalogURL, "GET " + productionGoldenCatalogURL + ".sigstore.json"}
	if !reflect.DeepEqual(requests, want) {
		t.Fatalf("got %v, want %v", requests, want)
	}
}

func TestVerifyGoldenMeasurementsRequiresModels(t *testing.T) {
	blockGoldenDownloads(t)
	gateway := goldenGatewayReport(t, "ab")
	custom := goldenMeasurementsVerifierFunc(func(context.Context, VerifiedAttestation, []VerifiedAttestation) (*goldenMeasurementsResult, error) {
		t.Fatal("custom verifier received empty model evidence")
		return nil, nil
	})
	for _, verifier := range []goldenMeasurementsVerifier{nil, testGoldenVerifier(t), goldenCatalog(t), custom} {
		for _, models := range [][]VerifiedAttestation{nil, {}} {
			_, err := verifyGoldenMeasurements(t.Context(), gateway, models, verifier)
			requireCode(t, err, "policy.model_attestation_required")
			if verifier != nil {
				_, err = verifier.Verify(t.Context(), gateway, models)
				requireCode(t, err, "policy.model_attestation_required")
			}
		}
	}
}

func TestVerifyGoldenMeasurementsReportsMRKMSByPlatform(t *testing.T) {
	models := []VerifiedAttestation{goldenModelReport(t), goldenSNPReport(t)}
	result, err := verifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), models, goldenCatalog(t))
	if err != nil {
		t.Fatal(err)
	}
	if result.Gateway.MRKMS != "verified" || len(result.Models) != 2 || result.Models[0].MRKMS != "verified" ||
		result.Models[1].MRKMS != "unavailable" || result.Models[1].Boot != "verified" {
		t.Fatalf("unexpected platform checks: %+v", result)
	}
}

func TestVerifyGoldenMeasurementsRejectsSwappedRoles(t *testing.T) {
	catalog := goldenCatalog(t)
	gateway, model := goldenGatewayReport(t, "ab"), goldenModelReport(t)
	_, err := verifyGoldenMeasurements(t.Context(), model, []VerifiedAttestation{model}, catalog)
	requireGoldenReason(t, err, "keys")
	_, err = verifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model, gateway}, catalog)
	requireGoldenReason(t, err, "keys")
}

func TestVerifyGoldenMeasurementsChecksSecondModelBoot(t *testing.T) {
	model := goldenModelReport(t)
	second := model
	second.BootMeasurements = TDXBootMeasurements{}
	_, err := verifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{model, second}, goldenCatalog(t))
	requireGoldenReason(t, err, "shape")
}

func TestVerifyGoldenMeasurementsChecksSecondModelAppID(t *testing.T) {
	catalog := goldenCatalog(t)
	gateway, model := goldenGatewayReport(t, "ab"), goldenModelReport(t)
	for _, id := range []string{"", strings.Repeat("00", 20)} {
		second := model
		second.Deployment.RuntimeMeasurements.AppID = id
		_, err := verifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model, second}, catalog)
		requireGoldenReason(t, err, "keys")
	}
}

func TestVerifyGoldenMeasurementsChecksGatewayBeforeModels(t *testing.T) {
	blockGoldenDownloads(t)
	first, second := goldenManagedFiles(t)
	managed := goldenManagedReport(t, first, second)
	_, err := verifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "cd"), []VerifiedAttestation{managed}, goldenCatalog(t))
	requireGoldenReason(t, err, "image")
}

func TestVerifyGoldenMeasurementsReusableVerifier(t *testing.T) {
	blockGoldenDownloads(t)
	gateway, model := goldenGatewayReport(t, "ab"), goldenModelReport(t)
	catalog := goldenCatalog(t)
	verify := testGoldenVerifier(t, goldenMeasurementsOptions{Catalog: catalog})
	for range 2 {
		result, err := verifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model}, verify)
		if err != nil || result.Digest != catalog.Digest() || len(result.Models) != 1 {
			t.Fatalf("fixed verifier: %+v, %v", result, err)
		}
	}
}

func TestVerifyGoldenMeasurementsRechecksRevocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		report := goldenGatewayReport(t, "cd")
		models := []VerifiedAttestation{goldenModelReport(t)}
		v := testGoldenVerifier(t, goldenMeasurementsOptions{Catalog: goldenCatalog(t)})
		end := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
		time.Sleep(time.Until(end) - time.Second)
		if _, err := verifyGoldenMeasurements(t.Context(), report, models, v); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		_, err := verifyGoldenMeasurements(t.Context(), report, models, v)
		requireGoldenReason(t, err, "image")
	})
}

func TestVerifyGoldenMeasurementsRefreshesCachedMismatchOnce(t *testing.T) {
	blockGoldenDownloads(t)
	gateway, model := goldenGatewayReport(t, "ab"), goldenModelReport(t)
	catalog := goldenCatalog(t)
	v := testGoldenVerifier(t)
	v.current, v.expires = &goldenMeasurementsCatalog{}, time.Now().Add(time.Hour)
	loads := 0
	v.load = func(context.Context) (*goldenMeasurementsCatalog, error) { loads++; return catalog, nil }
	for range 2 {
		if _, err := verifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model}, v); err != nil {
			t.Fatal(err)
		}
	}
	if loads != 1 {
		t.Fatalf("expected one catalog refresh, got %d", loads)
	}
}

func TestGoldenRejectsTypedNilVerifier(t *testing.T) {
	blockGoldenDownloads(t)
	gateway, models := goldenGatewayReport(t, "ab"), []VerifiedAttestation{goldenModelReport(t)}
	for _, missing := range []goldenMeasurementsVerifier{(*goldenMeasurementsCatalog)(nil), goldenMeasurementsVerifierFunc(nil)} {
		_, err := verifyGoldenMeasurements(t.Context(), gateway, models, missing)
		requireCode(t, err, "api.invalid_input")
	}
}

func TestGoldenCustomVerifier(t *testing.T) {
	blockGoldenDownloads(t)
	gateway := VerifiedAttestation{InstanceID: "gateway"}
	models := []VerifiedAttestation{{InstanceID: "one"}, {InstanceID: "two"}}
	want := &goldenMeasurementsResult{Digest: "custom"}
	verify := goldenMeasurementsVerifierFunc(func(ctx context.Context, g VerifiedAttestation, m []VerifiedAttestation) (*goldenMeasurementsResult, error) {
		if ctx != t.Context() || !reflect.DeepEqual(g, gateway) || !reflect.DeepEqual(m, models) {
			t.Error("custom verifier received different evidence")
		}
		return want, nil
	})
	got, err := verifyGoldenMeasurements(t.Context(), gateway, models, verify)
	if err != nil || got != want {
		t.Fatalf("custom result: %+v, %v", got, err)
	}
}

func TestGoldenCustomVerifierFailure(t *testing.T) {
	gateway, models := goldenGatewayReport(t, "ab"), []VerifiedAttestation{goldenModelReport(t)}
	var rejection error
	verify := goldenMeasurementsVerifierFunc(func(context.Context, VerifiedAttestation, []VerifiedAttestation) (*goldenMeasurementsResult, error) {
		return nil, rejection
	})
	_, err := verifyGoldenMeasurements(t.Context(), gateway, models, verify)
	requireGoldenReason(t, err, "invalid_result")
	rejection = errors.New("rejected")
	_, err = verifyGoldenMeasurements(t.Context(), gateway, models, verify)
	if !errors.Is(err, rejection) {
		t.Fatalf("lost verifier error: %v", err)
	}
}

func TestGoldenClientRequiresModelAttestation(t *testing.T) {
	for _, metadata := range []ModelMetadata{
		{ProviderType: "proxy", AttestationSupported: false},
		{ProviderType: "vllm", AttestationSupported: false},
		{ProviderType: "tinfoil", AttestationSupported: true},
	} {
		t.Run(metadata.ProviderType, func(t *testing.T) {
			custom := goldenMeasurementsVerifierFunc(func(context.Context, VerifiedAttestation, []VerifiedAttestation) (*goldenMeasurementsResult, error) {
				t.Fatal("custom verifier called for a model without attestation")
				return nil, nil
			})
			for _, verifier := range []goldenMeasurementsVerifier{goldenCatalog(t), custom} {
				f := newFakeCloud(t)
				f.modelMetadata = &metadata
				client, _ := fakeClient(t, f, func(o *InferenceOptions) { o.goldenMeasurements = verifier })
				_, err := client.Verify(t.Context(), "canonical/model")
				requireCode(t, err, "policy.model_attestation_required")
				_, err = client.Chat.Completions.New(t.Context(), typedChatRequest())
				requireCode(t, err, "policy.model_attestation_required")
				if f.modelReports.Load() != 0 || f.chats.Load() != 0 {
					t.Fatal("unsupported model reached model attestation or inference")
				}
			}
		})
	}
}

func TestGoldenMismatchBlocksChat(t *testing.T) {
	c, f := goldenClient(t, "cd", goldenCatalog(t))
	_, err := c.Verify(t.Context(), "canonical/model")
	requireGoldenReason(t, err, "image")
	_, err = c.Chat.Completions.New(t.Context(), typedChatRequest())
	requireGoldenReason(t, err, "image")
	if f.attestations.Load() != 2 || f.chats.Load() != 0 {
		t.Fatalf("revoked image: %v, %d attestations, %d chats", err, f.attestations.Load(), f.chats.Load())
	}
}

func TestGoldenClientRunsCustomVerifierOnEveryRequestWithCachedAttestation(t *testing.T) {
	calls := 0
	verify := func(_ context.Context, gateway VerifiedAttestation, models []VerifiedAttestation) (*goldenMeasurementsResult, error) {
		calls++
		if !reflect.DeepEqual(gateway.BootMeasurements, goldenBootMeasurements()) || len(models) != 1 || models[0].SigningPublicKey == "" {
			t.Fatal("expected unchanged Gateway and model evidence")
		}
		gateway.BootMeasurements.MRTD[0] = 0
		models[0].SigningPublicKey = ""
		if calls == 1 {
			return &goldenMeasurementsResult{Digest: "custom"}, nil
		}
		return nil, goldenError("keys")
	}
	client, f := goldenClient(t, "ab", goldenMeasurementsVerifierFunc(verify))
	result, err := client.Verify(t.Context(), "canonical/model")
	if err != nil || result.goldenMeasurements == nil || result.goldenMeasurements.Digest != "custom" {
		t.Fatalf("custom client verification: %+v, %v", result.goldenMeasurements, err)
	}
	before := f.attestations.Load()
	for range 2 {
		_, err = client.Chat.Completions.New(t.Context(), typedChatRequest())
		requireGoldenReason(t, err, "keys")
	}
	if calls != 3 || f.attestations.Load() != before || f.chats.Load() != 0 {
		t.Fatalf("got %d checks, %d new attestations, %d chats", calls, f.attestations.Load()-before, f.chats.Load())
	}
}

func TestGoldenRefresh(t *testing.T) {
	data := goldenFixture(t, "refresh.json")
	var steps []struct {
		Name                   string
		Force                  bool
		Attestations, Catalogs int
	}
	if err := json.Unmarshal(data, &steps); err != nil {
		t.Fatal(err)
	}
	var calls int
	ctx := t.Context()
	catalog := goldenCatalog(t)
	v := testGoldenVerifier(t)
	client, f := goldenClient(t, "ab", v)
	v.load = func(context.Context) (*goldenMeasurementsCatalog, error) { calls++; return catalog, nil }
	for _, step := range steps {
		o := VerifyOptions{ForceRefresh: step.Force}
		result, err := client.VerifyWithOptions(ctx, "canonical/model", o)
		if err != nil {
			t.Fatalf("%s: %v", step.Name, err)
		}
		if result.goldenMeasurements == nil || result.goldenMeasurements.Digest != catalog.Digest() {
			t.Fatalf("%s: wrong Golden digest", step.Name)
		}
		if result.goldenMeasurements.Gateway.MRKMS != "verified" || len(result.goldenMeasurements.Models) != 1 || result.goldenMeasurements.Models[0].MRKMS != "verified" {
			t.Fatalf("%s: missing TDX KMS check", step.Name)
		}
		standalone, err := verifyGoldenMeasurements(ctx, *result.Gateway, result.Models, v)
		if err != nil || !reflect.DeepEqual(standalone, result.goldenMeasurements) {
			t.Fatalf("%s: standalone and client checks differ: %v", step.Name, err)
		}
		if calls != step.Catalogs || int(f.attestations.Load()) != step.Attestations {
			t.Fatalf("%s: %d catalogs, %d attestations", step.Name, calls, f.attestations.Load())
		}
		// A returned result must not change the next match against the same session.
		result.Gateway.BootMeasurements.MRTD[0] ^= 1
	}
}

func TestGoldenRefreshKeepsFixedCatalog(t *testing.T) {
	catalog := goldenCatalog(t)
	ctx := t.Context()
	fixed, f := goldenClient(t, "ab", catalog)
	if _, err := fixed.Verify(ctx, "canonical/model"); err != nil {
		t.Fatal(err)
	}
	before := f.attestations.Load()
	result, err := fixed.VerifyWithOptions(ctx, "canonical/model", VerifyOptions{ForceRefresh: true})
	if f.attestations.Load() != before+1 {
		t.Fatal("expected fresh attestation with the fixed catalog")
	}
	if err != nil || result.goldenMeasurements == nil || result.goldenMeasurements.Digest != catalog.Digest() {
		t.Fatalf("forced refresh changed the fixed catalog: %v", err)
	}
}

func TestGoldenMismatchRefreshesOnlyCachedInputs(t *testing.T) {
	v := testGoldenVerifier(t)
	client, f := goldenClient(t, "ab", v)
	var calls int
	v.load = func(context.Context) (*goldenMeasurementsCatalog, error) {
		calls++
		return &goldenMeasurementsCatalog{}, nil
	}
	for i := 1; i <= 2; i++ {
		_, err := client.Verify(t.Context(), "canonical/model")
		requireCode(t, err, "policy.golden_measurements")
		if calls != i || int(f.attestations.Load()) != i {
			t.Fatalf("attempt %d called catalog %d and gateway %d", i, calls, f.attestations.Load())
		}
	}
}
