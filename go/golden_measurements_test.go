package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestGoldenInvalidSignatureBeforeSchemaVersion(t *testing.T) {
	_, err := NewGoldenMeasurementsCatalogFromSigned([]byte(`{"schema_version":2}`), []byte("{}"), nil)
	requireGoldenReason(t, err, "signature")
}

func TestGoldenSchemaVersion(t *testing.T) {
	for _, version := range []string{"2", "2.0"} {
		newer := []byte(`{"schema_version":` + version + `,"published_at":{}}`)
		_, err := goldenMeasurementsCatalogFromVerified(GoldenMeasurementsMaterials{CatalogJSON: newer}, productionGoldenCertificateIdentity)
		requireGoldenReason(t, err, "unsupported_schema_version")
		details := err.(*Error).Details
		if details["actual"] != 2 || !reflect.DeepEqual(details["supported"], []int{1}) {
			t.Fatalf("unexpected schema details: %v", details)
		}
	}
	for _, doc := range []string{`{}`, `{"schema_version":"2"}`, `{"schema_version":0}`, `{"schema_version":1.5}`, `{"schema_version":9007199254740992}`, `{"schema_version":1}`} {
		_, err := goldenMeasurementsCatalogFromVerified(GoldenMeasurementsMaterials{CatalogJSON: []byte(doc)}, productionGoldenCertificateIdentity)
		requireGoldenReason(t, err, "snapshot")
	}
}

func TestGoldenInvalidSignedFields(t *testing.T) {
	raw := goldenFixture(t, "boot.json")
	var cases []struct {
		Field   string
		Replace json.RawMessage
	}
	if err := json.Unmarshal(goldenFixture(t, "invalid-snapshots.json"), &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Field, func(t *testing.T) {
			field := regexp.MustCompile(`"` + regexp.QuoteMeta(tc.Field) + `"\s*:\s*(?:"[^"]*"|\[[^\]]*\])`)
			doc := field.ReplaceAllLiteral(raw, []byte(`"`+tc.Field+`":`+string(tc.Replace)))
			if bytes.Equal(doc, raw) {
				t.Fatal("snapshot field was not replaced")
			}
			_, err := goldenMeasurementsCatalogFromVerified(GoldenMeasurementsMaterials{CatalogJSON: doc}, productionGoldenCertificateIdentity)
			requireGoldenReason(t, err, "snapshot")
		})
	}
}

func TestGoldenCertificateIdentity(t *testing.T) {
	raw := goldenFixture(t, "boot.json")
	const other = "https://example.org/publish"
	doc := bytes.Replace(raw, []byte(productionGoldenCertificateIdentity), []byte(other), 1)
	if _, err := goldenMeasurementsCatalogFromVerified(GoldenMeasurementsMaterials{CatalogJSON: doc}, other); err != nil {
		t.Fatal(err)
	}
	_, err := goldenMeasurementsCatalogFromVerified(GoldenMeasurementsMaterials{CatalogJSON: doc}, productionGoldenCertificateIdentity)
	requireGoldenReason(t, err, "snapshot")
}

func TestAttestationBootMeasurements(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	q.BootMeasurements = goldenBootMeasurements()
	cpu := CPUVerifiers{Intel: fixedQuote(q)}
	binding := ClientBinding{Nonce: a.Nonce}
	gateway, err := VerifyGatewayAttestation(t.Context(), a, binding, GatewayVerificationOptions{CPU: cpu})
	if err != nil {
		t.Fatal(err)
	}
	model, err := VerifyModelAttestation(t.Context(), a, binding, ModelVerificationOptions{CPU: cpu})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gateway.BootMeasurements, q.BootMeasurements) || !reflect.DeepEqual(model.BootMeasurements, q.BootMeasurements) {
		t.Fatal("gateway and model must expose the boot measurements from the verified quote")
	}
	q.BootMeasurements.MRTD[0] ^= 1
	gateway.BootMeasurements.RTMR0[0] ^= 1
	if !reflect.DeepEqual(model.BootMeasurements, goldenBootMeasurements()) {
		t.Fatal("verified boot measurements share a verifier's mutable buffers")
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
	if err := golden.check("inference", boot, d, strings.Replace(vm, "4,", "4.0,", 1), now); err != nil {
		t.Fatal(err)
	}
	invalid := d
	invalid.RuntimeMeasurements.MRKMS = strings.Repeat("00", 32)
	requireGoldenReason(t, golden.check("inference", boot, invalid, "{}", now), "keys")
	invalid = d
	invalid.RuntimeMeasurements.OSImageHash = ""
	short := boot
	short.RTMR1 = short.RTMR1[:47]
	requireGoldenReason(t, golden.check("inference", short, invalid, vm, now), "os_image")
	requireGoldenReason(t, golden.check("inference", short, d, vm, now), "shape")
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
			_, err := VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model}, catalog)
			if tc.RequiresManager {
				requireGoldenReason(t, err, "missing_manager")
			} else if err != nil {
				t.Fatalf("expected verification without manager evidence, got %#v", err)
			}
		})
	}
}

func TestGoldenSNPRejectsComposeManager(t *testing.T) {
	model := goldenSNPReport(t)
	model.Deployment.RuntimeMeasurements.InstanceID = strings.Repeat("44", 20)
	model.Deployment.ComposeManager = &VerifiedComposeManagerAttestation{RuntimeMeasurements: model.Deployment.RuntimeMeasurements}
	_, err := VerifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{model}, goldenCatalog(t))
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

func TestVerifyGoldenMeasurementsGatewayOnly(t *testing.T) {
	blockGoldenDownloads(t)
	gateway := goldenGatewayReport(t, "ab")
	custom := GoldenMeasurementsVerifierFunc(func(context.Context, VerifiedAttestation, []VerifiedAttestation) (*GoldenMeasurementsResult, error) {
		t.Fatal("empty models reached custom verifier")
		return nil, nil
	})
	for _, v := range []GoldenMeasurementsVerifier{nil, goldenCatalog(t), testGoldenVerifier(t), custom} {
		_, err := VerifyGoldenMeasurements(t.Context(), gateway, nil, v)
		requireCode(t, err, "policy.model_attestation_required")
		_, err = VerifyGoldenMeasurements(t.Context(), VerifiedAttestation{}, []VerifiedAttestation{goldenModelReport(t)}, v)
		requireGoldenReason(t, err, "invalid_evidence")
	}
	_, err := FetchGoldenMeasurementsCatalog(t.Context(), gateway, nil)
	requireCode(t, err, "policy.model_attestation_required")
	_, err = FetchGoldenMeasurementsCatalog(t.Context(), VerifiedAttestation{}, []VerifiedAttestation{goldenModelReport(t)})
	requireGoldenReason(t, err, "invalid_evidence")
}

func TestVerifyGoldenMeasurementsReportsMRKMSByPlatform(t *testing.T) {
	models := []VerifiedAttestation{goldenModelReport(t), goldenSNPReport(t)}
	result, err := VerifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), models, goldenCatalog(t))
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
	_, err := VerifyGoldenMeasurements(t.Context(), model, []VerifiedAttestation{gateway}, catalog)
	requireGoldenReason(t, err, "keys")
	_, err = VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model, gateway}, catalog)
	requireGoldenReason(t, err, "keys")
}

func TestVerifyGoldenMeasurementsChecksSecondModelAppID(t *testing.T) {
	catalog := goldenCatalog(t)
	gateway, model := goldenGatewayReport(t, "ab"), goldenModelReport(t)
	for _, id := range []string{"", strings.Repeat("00", 20)} {
		second := model
		second.Deployment.RuntimeMeasurements.AppID = id
		_, err := VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model, second}, catalog)
		requireGoldenReason(t, err, "keys")
	}
}

func TestVerifyGoldenMeasurementsChecksGatewayBeforeModels(t *testing.T) {
	blockGoldenDownloads(t)
	first, second := goldenManagedFiles(t)
	managed := goldenManagedReport(t, first, second)
	_, err := VerifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "cd"), []VerifiedAttestation{managed}, goldenCatalog(t))
	requireGoldenReason(t, err, "image")
}

func TestVerifyGoldenMeasurementsRechecksRevocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		report := goldenGatewayReport(t, "cd")
		v := testGoldenVerifier(t, GoldenMeasurementsOptions{Catalog: goldenCatalog(t)})
		end := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
		time.Sleep(time.Until(end) - time.Second)
		if _, err := VerifyGoldenMeasurements(t.Context(), report, []VerifiedAttestation{goldenModelReport(t)}, v); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		_, err := VerifyGoldenMeasurements(t.Context(), report, []VerifiedAttestation{goldenModelReport(t)}, v)
		requireGoldenReason(t, err, "image")
	})
}

func TestGoldenParsesOnlyCompleteSinglePlatformShapes(t *testing.T) {
	raw := goldenFixture(t, "boot.json")
	var cases []struct {
		Name  string
		Shape json.RawMessage
	}
	if err := json.Unmarshal(goldenFixture(t, "invalid-shapes.json"), &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			const prefix = `"shapes": [`
			doc := bytes.Replace(raw, []byte(prefix), []byte(prefix+string(tc.Shape)+","), 1)
			_, err := goldenMeasurementsCatalogFromVerified(GoldenMeasurementsMaterials{CatalogJSON: doc}, productionGoldenCertificateIdentity)
			requireGoldenReason(t, err, "snapshot")
		})
	}
}

func TestGoldenShapeMetadataAndConstraints(t *testing.T) {
	raw := goldenFixture(t, "boot.json")
	doc := bytes.ReplaceAll(raw, []byte(`"vm_config":`), []byte(`"metadata":{"revision":2},"vm_config":`))
	catalog, err := goldenMeasurementsCatalogFromVerified(GoldenMeasurementsMaterials{CatalogJSON: doc}, productionGoldenCertificateIdentity)
	if err != nil {
		t.Fatal(err)
	}
	gateway := goldenGatewayReport(t, "ab")
	reports := []VerifiedAttestation{goldenModelReport(t), goldenSNPReport(t)}
	result, err := VerifyGoldenMeasurements(t.Context(), gateway, reports, catalog)
	if err != nil || len(result.Models) != 2 || result.Models[0].MRKMS != "verified" || result.Models[1].MRKMS != "unavailable" {
		t.Fatalf("metadata changed reports: %+v %v", result, err)
	}
	const prefix = `"vm_config": {`
	modified := bytes.Replace(doc, []byte(prefix), []byte(prefix+`"revision":2,`), 2)
	updated, err := goldenMeasurementsCatalogFromVerified(GoldenMeasurementsMaterials{CatalogJSON: modified}, productionGoldenCertificateIdentity)
	if err != nil {
		t.Fatal(err)
	}
	models := slices.Clone(reports)
	for i, m := range models {
		_, err := VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{m}, updated)
		requireGoldenReason(t, err, "shape")
		models[i].Report.VMConfig = strings.Replace(m.Report.VMConfig, "{", `{"revision":2,`, 1)
	}
	got, err := VerifyGoldenMeasurements(t.Context(), gateway, models, updated)
	if err != nil || !reflect.DeepEqual(got.Models, result.Models) {
		t.Fatalf("constraints did not match: %+v %v", got, err)
	}
}
