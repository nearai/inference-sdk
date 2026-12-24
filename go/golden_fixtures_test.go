package nearai

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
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

func testGoldenVerifier(t *testing.T, options ...GoldenMeasurementsOptions) *goldenVerifier {
	t.Helper()
	v, err := CreateDefaultGoldenMeasurementsVerifier(options...)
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
	f := goldenDeployment(t, digest, "22", "66")
	f.tee = true
	f.modelCloud = goldenDeployment(t, "ab", "11", "55")
	return f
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

func goldenCatalog(t *testing.T, files ...[]byte) *GoldenMeasurementsCatalog {
	t.Helper()
	materials := GoldenMeasurementsMaterials{CatalogJSON: goldenFixture(t, "boot.json"), ComposeFiles: files}
	catalog, err := goldenMeasurementsCatalogFromVerified(materials, productionGoldenCertificateIdentity)
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func goldenGatewayReport(t *testing.T, digest string) VerifiedAttestation {
	t.Helper()
	g := goldenGateway(t, digest)
	report, err := VerifyGatewayAttestation(t.Context(), g.a, ClientBinding{Nonce: g.a.Nonce}, GatewayVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(g.q)}})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func goldenModelReport(t *testing.T) VerifiedAttestation {
	t.Helper()
	m := goldenDeployment(t, "ab", "11", "55")
	report, err := VerifyModelAttestation(t.Context(), m.a, ClientBinding{Nonce: m.a.Nonce}, ModelVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(m.q)}})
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

func requireGoldenFiles(t *testing.T, report GoldenMeasurementsReport, files ...[]byte) {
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

// The counter is at the HTTP boundary so that retries and unnecessary downloads are visible.
func goldenComposeDownloads(t *testing.T, respond func(int, string) (int, []byte)) *atomic.Int32 {
	t.Helper()
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	var calls atomic.Int32
	http.DefaultTransport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
		status, raw := respond(int(calls.Add(1)), req.URL.Path)
		return &http.Response{StatusCode: status, Header: http.Header{"Retry-After": {"0"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	return &calls
}
