package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestVerifyGoldenMeasurementsRefreshesCachedMismatchOnce(t *testing.T) {
	blockGoldenDownloads(t)
	gateway, model := goldenGatewayReport(t, "ab"), goldenModelReport(t)
	catalog := goldenCatalog(t)
	v := testGoldenVerifier(t)
	v.current, v.expires = &goldenMatch{GoldenMeasurementsCatalog: &GoldenMeasurementsCatalog{}, online: true}, time.Now().Add(time.Hour)
	loads := 0
	v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) { loads++; return catalog, nil }
	for range 2 {
		if _, err := VerifyGoldenMeasurements(t.Context(), gateway, []VerifiedAttestation{model}, v); err != nil {
			t.Fatal(err)
		}
	}
	if loads != 1 {
		t.Fatalf("expected one catalog refresh, got %d", loads)
	}
}

func TestGoldenRejectsTypedNilVerifier(t *testing.T) {
	blockGoldenDownloads(t)
	for _, missing := range []GoldenMeasurementsVerifier{(*GoldenMeasurementsCatalog)(nil), GoldenMeasurementsVerifierFunc(nil)} {
		_, err := VerifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{goldenModelReport(t)}, missing)
		requireCode(t, err, "api.invalid_input")
	}
}

func TestGoldenCustomVerifier(t *testing.T) {
	blockGoldenDownloads(t)
	gateway := goldenGatewayReport(t, "ab")
	models := []VerifiedAttestation{{InstanceID: "one"}, {InstanceID: "two"}}
	verify := GoldenMeasurementsVerifierFunc(func(_ context.Context, g VerifiedAttestation, m []VerifiedAttestation) (*GoldenMeasurementsResult, error) {
		if !reflect.DeepEqual(g, gateway) || !reflect.DeepEqual(m, models) {
			t.Error("custom verifier received different evidence")
		}
		return &GoldenMeasurementsResult{Digest: "custom"}, nil
	})
	got, err := VerifyGoldenMeasurements(t.Context(), gateway, models, verify)
	if err != nil || got == nil || got.Digest != "custom" {
		t.Fatalf("custom result: %+v, %v", got, err)
	}
}

func TestGoldenCustomVerifierFailure(t *testing.T) {
	var rejection error
	verify := GoldenMeasurementsVerifierFunc(func(context.Context, VerifiedAttestation, []VerifiedAttestation) (*GoldenMeasurementsResult, error) {
		return nil, rejection
	})
	_, err := VerifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{goldenModelReport(t)}, verify)
	requireGoldenReason(t, err, "invalid_result")
	rejection = errors.New("rejected")
	_, err = VerifyGoldenMeasurements(t.Context(), goldenGatewayReport(t, "ab"), []VerifiedAttestation{goldenModelReport(t)}, verify)
	if !errors.Is(err, rejection) {
		t.Fatalf("lost verifier error: %v", err)
	}
}

func TestGoldenRejectsSecondVerifiedModelBeforeChat(t *testing.T) {
	catalog := goldenCatalog(t)
	f := goldenGateway(t, "ab")
	f.extraModel = true
	checks := 0
	otherRTMR1 := bytes.Repeat([]byte{9}, 48)
	client, _ := fakeClient(t, f, func(o *InferenceOptions) {
		o.E2EE = true
		o.GoldenMeasurements = catalog
		o.ModelVerification.CPU.Intel = func(ctx context.Context, raw string) (QuoteVerificationResult, error) {
			checks++
			quote, err := fakeQuote(ctx, raw)
			if checks == 2 {
				quote.BootMeasurements.RTMR1 = otherRTMR1
			}
			return quote, err
		}
	})
	_, err := client.Chat.Completions.New(t.Context(), typedChatRequest())
	requireGoldenReason(t, err, "shape")
	var sdk *Error
	if !errors.As(err, &sdk) || sdk.PartialResult == nil {
		t.Fatal("missing verified evidence")
	}
	partial := sdk.PartialResult
	if partial.Gateway == nil || len(partial.Models) != 2 || partial.GoldenMeasurements != nil {
		t.Fatal("expected Gateway and both verified models without a Golden result")
	}
	if !bytes.Equal(partial.Models[1].BootMeasurements.RTMR1, otherRTMR1) {
		t.Fatal("missing the second model's boot measurement")
	}
	if _, err := VerifyGoldenMeasurements(t.Context(), *partial.Gateway, partial.Models[:1], catalog); err != nil {
		t.Fatalf("first model should match the catalog: %v", err)
	}
	if checks != 2 || f.attestations.Load() != 2 || f.modelReports.Load() != 1 || f.chats.Load() != 0 || f.signatureCalls.Load() != 0 {
		t.Fatalf("got %d model checks, %d attestations and %d chats", checks, f.attestations.Load(), f.chats.Load())
	}
}

func TestGoldenMismatchBlocksChat(t *testing.T) {
	g := goldenCatalog(t)
	f := goldenGateway(t, "cd")
	c, _ := fakeClient(t, f, func(o *InferenceOptions) {
		o.GoldenMeasurements = g
	})
	_, err := c.VerifyDeployment(t.Context(), "canonical/model")
	requireGoldenReason(t, err, "image")
	_, err = c.Chat.Completions.New(t.Context(), typedChatRequest())
	requireGoldenReason(t, err, "image")
	if f.attestations.Load() != 4 || f.modelReports.Load() != 2 || f.chats.Load() != 0 {
		t.Fatalf("revoked image: %v, %d attestations, %d chats", err, f.attestations.Load(), f.chats.Load())
	}
}

func TestGoldenCustomVerifierCannotChangeCachedEvidence(t *testing.T) {
	f := goldenGateway(t, "ab")
	calls := 0
	verify := func(_ context.Context, gateway VerifiedAttestation, models []VerifiedAttestation) (*GoldenMeasurementsResult, error) {
		calls++
		if !reflect.DeepEqual(gateway.BootMeasurements, goldenBootMeasurements()) || len(models) != 1 || models[0].SigningPublicKey == "" {
			t.Fatal("expected unchanged Gateway and model evidence")
		}
		gateway.BootMeasurements.MRTD[0] = 0
		models[0].SigningPublicKey = ""
		return &GoldenMeasurementsResult{Digest: "custom"}, nil
	}
	client, _ := fakeClient(t, f, func(o *InferenceOptions) {
		o.GoldenMeasurements = GoldenMeasurementsVerifierFunc(verify)
	})
	for range 2 {
		result, err := client.VerifyDeployment(t.Context(), "canonical/model")
		if err != nil || result.GoldenMeasurements == nil || result.GoldenMeasurements.Digest != "custom" {
			t.Fatalf("custom client verification: %+v, %v", result.GoldenMeasurements, err)
		}
	}
	if calls != 2 || f.attestations.Load() != 2 {
		t.Fatalf("got %d checks and %d attestations", calls, f.attestations.Load())
	}
}

type goldenRefreshStep struct {
	Name                   string
	Force                  bool
	Attestations, Catalogs int
}

func goldenRefreshSteps(t *testing.T) []goldenRefreshStep {
	t.Helper()
	var steps []goldenRefreshStep
	if err := json.Unmarshal(goldenFixture(t, "refresh.json"), &steps); err != nil {
		t.Fatal(err)
	}
	return steps
}

func TestGoldenClientsAndStandaloneShareOnlyCatalogAndFiles(t *testing.T) {
	first, _ := goldenManagedFiles(t)
	models := []VerifiedAttestation{goldenManagedActions(t, goldenComposeUp("prod/0.yaml", first))}
	files := goldenComposeDownloads(t, func(_ int, _ string) (int, []byte) { return 200, first })
	catalog := goldenCatalog(t)
	var loads, checks int
	v := testGoldenVerifier(t)
	v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) { loads++; return catalog, nil }
	wrapped := GoldenMeasurementsVerifierWithOptionsFunc(func(ctx context.Context, gateway VerifiedAttestation, _ []VerifiedAttestation, o GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
		checks++
		return v.Verify(ctx, gateway, models, o)
	})
	f := goldenGateway(t, "ab")
	options := func(o *InferenceOptions) {
		o.GoldenMeasurements = wrapped
		o.HTTPClient = &http.Client{Transport: f}
	}
	client, _ := fakeClient(t, f, options)
	ctx := t.Context()
	const model = "canonical/model"
	initial, err := client.VerifyDeployment(ctx, model)
	if err != nil || initial.GoldenMeasurements == nil {
		t.Fatalf("first deployment: %v", err)
	}
	summary := initial.GoldenMeasurements
	requireGoldenFiles(t, summary.Models[0], first)
	for _, name := range []string{"other/model", model} {
		if result, err := client.VerifyDeployment(ctx, name); err != nil || !reflect.DeepEqual(result.GoldenMeasurements, summary) {
			t.Fatalf("different report for %s: %v", name, err)
		}
	}
	if checks != 3 || f.attestations.Load() != 4 || f.modelReports.Load() != 2 {
		t.Fatalf("A, B, A: %d checks, %d attestations, %d model reports", checks, f.attestations.Load(), f.modelReports.Load())
	}
	standalone, err := VerifyGoldenMeasurements(ctx, *initial.Gateway, models, v)
	if err != nil || !reflect.DeepEqual(standalone, summary) {
		t.Fatalf("standalone report differs: %v", err)
	}
	second, _ := fakeClient(t, f, options)
	if result, err := second.VerifyDeployment(ctx, model); err != nil || !reflect.DeepEqual(result.GoldenMeasurements, summary) {
		t.Fatalf("second client report differs: %v", err)
	}
	if checks != 4 || f.attestations.Load() != 6 || f.modelReports.Load() != 3 || loads != 1 || files.Load() != 1 {
		t.Fatalf("second client: %d checks, %d attestations, %d model reports, %d catalogs, %d files", checks, f.attestations.Load(), f.modelReports.Load(), loads, files.Load())
	}
	if _, err := second.VerifyDeployment(ctx, model, VerifyOptions{ForceRefresh: true}); err != nil || loads != 2 || files.Load() != 2 {
		t.Fatalf("forced refresh: %v, %d catalogs, %d files", err, loads, files.Load())
	}
	fresh := testGoldenVerifier(t)
	fresh.load = v.load
	result, err := VerifyGoldenMeasurements(ctx, *initial.Gateway, models, fresh)
	if err != nil || !reflect.DeepEqual(result, summary) || loads != 3 || files.Load() != 3 || f.chats.Load() != 0 {
		t.Fatalf("fresh verifier: %v, %d catalogs, %d files, %d chats", err, loads, files.Load(), f.chats.Load())
	}
}

func TestGoldenManagedRefresh(t *testing.T) {
	first, _ := goldenManagedFiles(t)
	model := goldenManagedActions(t, goldenComposeUp("prod/0.yaml", first))
	for _, source := range []string{"online", "fixed"} {
		t.Run(source, func(t *testing.T) {
			calls := goldenComposeDownloads(t, func(_ int, path string) (int, []byte) {
				if !strings.HasSuffix(path, "/prod/0.yaml") {
					t.Errorf("unexpected download %s", path)
				}
				return 200, first
			})
			var loads int
			c := goldenCatalog(t)
			v := testGoldenVerifier(t)
			v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) { loads++; return c, nil }
			if source == "fixed" {
				v = testGoldenVerifier(t, GoldenMeasurementsOptions{Catalog: goldenCatalog(t, first)})
			}
			wrapped := GoldenMeasurementsVerifierWithOptionsFunc(func(ctx context.Context, gateway VerifiedAttestation, _ []VerifiedAttestation, o GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
				return v.Verify(ctx, gateway, []VerifiedAttestation{model}, o)
			})
			f := goldenGateway(t, "ab")
			client, _ := fakeClient(t, f, func(o *InferenceOptions) { o.GoldenMeasurements = wrapped; o.HTTPClient = &http.Client{Transport: f} })
			for _, step := range goldenRefreshSteps(t) {
				result, err := client.VerifyDeployment(t.Context(), "canonical/model", VerifyOptions{ForceRefresh: step.Force})
				if err != nil || result.GoldenMeasurements == nil || result.GoldenMeasurements.Digest != c.Digest() {
					t.Fatalf("%s: incorrect Golden report: %v", step.Name, err)
				}
				requireGoldenFiles(t, result.GoldenMeasurements.Models[0], first)
				want := step.Catalogs
				if source == "fixed" {
					want = 0
				}
				if loads != want || int(calls.Load()) != want || int(f.attestations.Load()) != 2*step.Attestations || int(f.modelReports.Load()) != step.Attestations {
					t.Fatalf("%s: %d catalogs, %d files, %d attestations", step.Name, loads, calls.Load(), f.attestations.Load())
				}
			}
		})
	}
}

func TestGoldenRefresh(t *testing.T) {
	steps := goldenRefreshSteps(t)
	var calls int
	ctx := t.Context()
	catalog := goldenCatalog(t)
	f := goldenGateway(t, "ab")
	v := testGoldenVerifier(t)
	client, _ := fakeClient(t, f, func(o *InferenceOptions) { o.GoldenMeasurements = v })
	v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) { calls++; return catalog, nil }
	for _, step := range steps {
		o := VerifyOptions{ForceRefresh: step.Force}
		result, err := client.VerifyDeployment(ctx, "canonical/model", o)
		if err != nil {
			t.Fatalf("%s: %v", step.Name, err)
		}
		if result.GoldenMeasurements == nil || result.GoldenMeasurements.Digest != catalog.Digest() {
			t.Fatalf("%s: wrong Golden digest", step.Name)
		}
		if result.GoldenMeasurements.Gateway.MRKMS != "verified" {
			t.Fatalf("%s: missing TDX KMS check", step.Name)
		}
		standalone, err := VerifyGoldenMeasurements(ctx, *result.Gateway, result.Models, v)
		if err != nil || !reflect.DeepEqual(standalone, result.GoldenMeasurements) {
			t.Fatalf("%s: standalone and client checks differ: %v", step.Name, err)
		}
		if calls != step.Catalogs || int(f.attestations.Load()) != 2*step.Attestations || int(f.modelReports.Load()) != step.Attestations {
			t.Fatalf("%s: %d catalogs, %d attestations", step.Name, calls, f.attestations.Load())
		}
		// A returned result must not change the next match against the same session.
		result.Gateway.BootMeasurements.MRTD[0] ^= 1
	}
}

func TestGoldenRefreshKeepsFixedCatalog(t *testing.T) {
	f := goldenGateway(t, "ab")
	catalog := goldenCatalog(t)
	ctx := t.Context()
	fixed, _ := fakeClient(t, f, func(o *InferenceOptions) { o.GoldenMeasurements = catalog })
	if _, err := fixed.VerifyDeployment(ctx, "canonical/model"); err != nil {
		t.Fatal(err)
	}
	before := f.attestations.Load()
	result, err := fixed.VerifyDeployment(ctx, "canonical/model", VerifyOptions{ForceRefresh: true})
	if f.attestations.Load() != before+2 {
		t.Fatal("expected fresh attestation with the fixed catalog")
	}
	if err != nil || result.GoldenMeasurements == nil || result.GoldenMeasurements.Digest != catalog.Digest() {
		t.Fatalf("forced refresh changed the fixed catalog: %v", err)
	}
}

func TestGoldenMismatchRefreshesOnlyCachedInputs(t *testing.T) {
	f := goldenGateway(t, "ab")
	v := testGoldenVerifier(t)
	client, _ := fakeClient(t, f, func(o *InferenceOptions) { o.GoldenMeasurements = v })
	var calls int
	v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) {
		calls++
		return &GoldenMeasurementsCatalog{}, nil
	}
	for i := 1; i <= 2; i++ {
		_, err := client.VerifyDeployment(t.Context(), "canonical/model")
		requireCode(t, err, "policy.golden_measurements")
		if calls != i || int(f.attestations.Load()) != 2*i || int(f.modelReports.Load()) != i {
			t.Fatalf("attempt %d called catalog %d and gateway %d", i, calls, f.attestations.Load())
		}
	}
}

func TestFailedAttestationRefreshOmitsCachedGoldenEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		boundary := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
		time.Sleep(time.Until(boundary) - time.Second)
		f := goldenGateway(t, "cd")
		catalog := goldenCatalog(t)
		v := testGoldenVerifier(t)
		loads := 0
		v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) { loads++; return catalog, nil }
		options := f.options()
		options.GoldenMeasurements = v
		client, err := NewInferenceClient(options)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if _, err := client.VerifyDeployment(t.Context(), "canonical/model"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		f.q.DebugEnabled = true
		_, err = client.VerifyDeployment(t.Context(), "canonical/model")
		requireCode(t, err, "policy.debug_enabled")
		if err.(*Error).PartialResult != nil {
			t.Fatal("failed Gateway refresh retained previous evidence")
		}
		if loads != 2 || f.attestations.Load() != 3 || f.modelReports.Load() != 1 {
			t.Fatalf("got %d catalogs, %d attestations, %d model reports", loads, f.attestations.Load(), f.modelReports.Load())
		}
	})
}

func TestGoldenZeroTTLAndWrappedRefresh(t *testing.T) {
	blockGoldenDownloads(t)
	catalog := goldenCatalog(t)
	for _, ttl := range []time.Duration{time.Hour, 0} {
		loads := 0
		builtin := testGoldenVerifier(t, GoldenMeasurementsOptions{CatalogTTL: &ttl})
		builtin.load = func(context.Context) (*GoldenMeasurementsCatalog, error) { loads++; return catalog, nil }
		var calls []GoldenVerificationOptions
		wrap := GoldenMeasurementsVerifierWithOptionsFunc(func(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation, options GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
			calls = append(calls, options)
			return builtin.Verify(ctx, gateway, models, options)
		})
		f := goldenGateway(t, "ab")
		client, _ := fakeClient(t, f, func(o *InferenceOptions) { o.GoldenMeasurements = wrap; o.HTTPClient = &http.Client{Transport: f} })
		for _, force := range []bool{false, false, true} {
			if _, err := client.VerifyDeployment(t.Context(), "canonical/model", VerifyOptions{ForceRefresh: force}); err != nil {
				t.Fatal(err)
			}
		}
		want := 2
		if ttl == 0 {
			want = 3
		}
		if loads != want || !slices.Equal(calls, []GoldenVerificationOptions{{}, {}, {ForceRefresh: true}}) {
			t.Fatalf("TTL %s got %d loads and calls %+v", ttl, loads, calls)
		}
	}
}

func TestGoldenRequiresModelBeforeDownloadingOrCallingVerifier(t *testing.T) {
	blockGoldenDownloads(t)
	f := newFakeCloud(t)
	if result, err := VerifyDeployment(t.Context(), "canonical/model", testDeploymentOptions(f.options())); err != nil || result.GoldenMeasurements != nil {
		t.Fatalf("expected Gateway-only deployment without Golden verification: %v", err)
	}
	for _, v := range []GoldenMeasurementsVerifier{testGoldenVerifier(t), goldenCatalog(t), GoldenMeasurementsVerifierFunc(func(context.Context, VerifiedAttestation, []VerifiedAttestation) (*GoldenMeasurementsResult, error) {
		t.Fatal("unsupported model reached verifier")
		return nil, nil
	})} {
		f := newFakeCloud(t)
		options := f.options()
		options.GoldenMeasurements = v
		client, err := NewInferenceClient(options)
		if err != nil {
			t.Fatal(err)
		}
		_, standaloneErr := VerifyDeployment(t.Context(), "canonical/model", testDeploymentOptions(options))
		_, clientErr := client.Chat.Completions.New(t.Context(), typedChatRequest())
		client.Close()
		for _, err := range []error{standaloneErr, clientErr} {
			partial := requireCode(t, err, "policy.model_attestation_required").PartialResult
			if partial == nil || partial.Gateway == nil || len(partial.Models) != 0 {
				t.Fatal("expected verified Gateway evidence only")
			}
		}
		if f.modelReports.Load() != 0 || f.chats.Load() != 0 {
			t.Fatal("unsupported model triggered a report or inference request")
		}
	}
}

func TestGoldenMismatchClassification(t *testing.T) {
	var cases []struct {
		Reason                string
		Catalog, Attestations bool
	}
	if err := json.Unmarshal(goldenFixture(t, "retries.json"), &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		if got := goldenRefreshFor(goldenError(tc.Reason)); got.catalog != tc.Catalog || got.attestations != tc.Attestations {
			t.Errorf("%s: refresh = %+v, want %+v", tc.Reason, got, tc)
		}
	}
}

func TestGoldenOnlyMismatchesRefreshCachedEvidence(t *testing.T) {
	for _, tc := range []struct {
		reason string
		retry  bool
	}{{"keys", true}, {"signature", false}, {"instance_binding", true}, {"unsupported_snp_manager", false}} {
		t.Run(tc.reason, func(t *testing.T) {
			var flags []GoldenVerificationOptions
			f := goldenGateway(t, "ab")
			verifier := GoldenMeasurementsVerifierWithOptionsFunc(func(_ context.Context, gateway VerifiedAttestation, models []VerifiedAttestation, o GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
				flags = append(flags, o)
				if len(flags) == 1 {
					return &GoldenMeasurementsResult{}, nil
				}
				return nil, goldenError(tc.reason)
			})
			c, _ := fakeClient(t, f, func(o *InferenceOptions) { o.GoldenMeasurements = verifier })
			if _, err := c.VerifyDeployment(t.Context(), "canonical/model"); err != nil {
				t.Fatal(err)
			}
			_, err := c.Chat.Completions.New(t.Context(), typedChatRequest())
			requireGoldenReason(t, err, tc.reason)
			want := []GoldenVerificationOptions{{}, {}}
			if tc.retry {
				want = append(want, GoldenVerificationOptions{IsRetry: true})
			}
			if !slices.Equal(want, flags) || int(f.modelReports.Load()) != len(want)-1 || int(f.attestations.Load()) != 2*(len(want)-1) || f.chats.Load() != 0 || f.signatureCalls.Load() != 0 {
				t.Fatalf("checks %+v, model requests %d", flags, f.modelReports.Load())
			}
			var e *Error
			if !errors.As(err, &e) || e.PartialResult == nil || e.PartialResult.Gateway == nil || len(e.PartialResult.Models) != 1 || e.PartialResult.GoldenMeasurements != nil {
				t.Fatal("missing verified evidence on rejection")
			}
		})
	}
}

func TestGoldenEvidenceErrorSurvivesUnavailableCatalog(t *testing.T) {
	blockGoldenDownloads(t)
	v := testGoldenVerifier(t)
	catalog := goldenCatalog(t)
	loads := 0
	v.load = func(context.Context) (*GoldenMeasurementsCatalog, error) {
		loads++
		if loads > 1 {
			return nil, goldenError("unavailable")
		}
		return catalog, nil
	}
	gateway, model := goldenGatewayReport(t, "ab"), goldenSNPReport(t)
	if _, err := v.Verify(t.Context(), gateway, []VerifiedAttestation{model}); err != nil {
		t.Fatal(err)
	}
	model.Deployment.ComposeManager = &VerifiedComposeManagerAttestation{}
	_, err := v.Verify(t.Context(), gateway, []VerifiedAttestation{model})
	requireGoldenReason(t, err, "unsupported_snp_manager")
	if loads != 1 {
		t.Fatalf("downloaded catalog %d times", loads)
	}
}
