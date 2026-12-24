package nearai

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sync/singleflight"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// Production Sigstore trust data for local verification.
//
//go:embed sigstore-trusted-root.json
var sigstoreTrustedRoot []byte

const goldenSchemaVersion = 1
const productionGoldenCatalogURL = "https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json"
const productionGoldenCertificateIdentity = "https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main"
const goldenIssuer = "https://token.actions.githubusercontent.com"

type goldenWindow struct {
	From    time.Time  `json:"valid_from"`
	Revoked *time.Time `json:"revoked_at"`
}

// One decision covers the gateway, every model and all downloaded files.
type goldenDecision struct {
	now     time.Time
	revoked *time.Time
	reason  string
}

func (d *goldenDecision) active(w goldenWindow, reason string) bool {
	if w.Revoked != nil && (d.revoked == nil || w.Revoked.Before(*d.revoked)) {
		d.revoked, d.reason = w.Revoked, reason
	}
	return !w.From.IsZero() && !d.now.Before(w.From) && (w.Revoked == nil || d.now.Before(*w.Revoked))
}
func (d *goldenDecision) finish(now time.Time) error {
	if d.revoked != nil && !now.Before(*d.revoked) {
		return goldenError(d.reason)
	}
	return nil
}

type goldenShape struct {
	Measurement               *string `json:"measurement"`
	MRTD, RTMR0, RTMR1, RTMR2 string
	Config                    map[string]any `json:"vm_config"`
	From                      time.Time      `json:"valid_from"`
}
type goldenOS struct {
	goldenWindow
	Kind   string
	Shapes []goldenShape
}
type goldenFile struct {
	goldenWindow
	Repo, Commit, Path string
}
type goldenSnapshot struct {
	Published   time.Time             `json:"published_at"`
	Files       map[string]goldenFile `json:"compose_files"`
	Environment string
	Signing     struct {
		CertificateIdentity string `json:"certificate_identity"`
		Issuer              string `json:"oidc_issuer"`
	}
	Keys struct {
		AppIDs   map[string]string `json:"app_ids"`
		Accepted []string          `json:"accepted_mr_kms"`
	}
	Images map[string]map[string]goldenWindow
	OS     map[string]goldenOS `json:"os_images"`
}

// goldenMeasurementsCatalog holds a verified production snapshot shared by Gateway and model policies.
type goldenMeasurementsCatalog struct {
	snapshot goldenSnapshot
	digest   string
	files    map[string]func() goldenImages
}

// Digest returns the SHA-256 of the original signed bytes as lowercase hex.
func (g *goldenMeasurementsCatalog) Digest() string { return g.digest }

func goldenError(reason string) error { return detail("policy.golden_measurements", "reason", reason) }

// newGoldenMeasurementsCatalogFromSigned verifies the release and indexes the supplied Compose files by SHA-256.
func newGoldenMeasurementsCatalogFromSigned(catalogJSON, signatureBundle []byte, composeFiles [][]byte) (*goldenMeasurementsCatalog, error) {
	return newGoldenMeasurementsCatalogFromSignedWithIdentity(catalogJSON, signatureBundle, composeFiles, productionGoldenCertificateIdentity)
}

// newGoldenMeasurementsCatalogFromSignedWithIdentity requires the given certificate identity in both the signature and the catalog.
func newGoldenMeasurementsCatalogFromSignedWithIdentity(catalogJSON, signatureBundle []byte, composeFiles [][]byte, certificateIdentity string) (*goldenMeasurementsCatalog, error) {
	var b bundle.Bundle
	if json.Unmarshal(signatureBundle, &b) != nil || b.GetMessageSignature() == nil {
		return nil, goldenError("signature")
	}
	trusted, err := root.NewTrustedRootFromJSON(sigstoreTrustedRoot)
	if err != nil {
		return nil, goldenError("signature")
	}
	verifier, err := verify.NewVerifier(trusted, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1), verify.WithSignedCertificateTimestamps(1))
	if err != nil {
		return nil, goldenError("signature")
	}
	identity, err := verify.NewShortCertificateIdentity(goldenIssuer, "", certificateIdentity, "")
	if err != nil {
		return nil, goldenError("signature")
	}
	if _, err = verifier.Verify(&b, verify.NewPolicy(verify.WithArtifact(bytes.NewReader(catalogJSON)), verify.WithCertificateIdentity(identity))); err != nil {
		return nil, goldenError("signature")
	}
	return goldenMeasurementsCatalogFromVerified(catalogJSON, composeFiles, certificateIdentity)
}

func goldenMeasurementsCatalogFromVerified(catalogJSON []byte, composeFiles [][]byte, certificateIdentity string) (*goldenMeasurementsCatalog, error) {
	var header struct {
		Version int `json:"schema_version"`
	}
	if json.Unmarshal(catalogJSON, &header) != nil || header.Version < 1 {
		return nil, goldenError("snapshot")
	}
	if header.Version != goldenSchemaVersion {
		return nil, &Error{Code: "policy.golden_measurements", Details: map[string]any{
			"reason": "unsupported_schema_version", "actual": header.Version, "supported": []int{goldenSchemaVersion},
		}}
	}
	var s goldenSnapshot
	if json.Unmarshal(catalogJSON, &s) != nil || s.Published.IsZero() || s.Environment != "prod" || s.Signing.CertificateIdentity != certificateIdentity || s.Signing.Issuer != goldenIssuer || s.Files == nil || s.OS == nil || s.Images == nil || s.Keys.AppIDs == nil {
		return nil, goldenError("snapshot")
	}
	return newGoldenMeasurementsCatalog(s, catalogJSON, composeFiles), nil
}

func newGoldenMeasurementsCatalog(s goldenSnapshot, catalogJSON []byte, composeFiles [][]byte) *goldenMeasurementsCatalog {
	files := make(map[string]func() goldenImages, len(composeFiles))
	for _, raw := range composeFiles {
		hash := sha256.Sum256(raw)
		text := string(raw)
		files[hex.EncodeToString(hash[:])] = sync.OnceValue(func() goldenImages {
			images, _ := composeImages(text, true)
			return images
		})
	}
	digest := sha256.Sum256(catalogJSON)
	return &goldenMeasurementsCatalog{snapshot: s, digest: hex.EncodeToString(digest[:]), files: files}
}

var goldenAliases = map[string]string{"vcpus": "cpu_count", "memory_bytes": "memory_size", "qemu": "qemu_version", "gpus": "num_gpus", "nvswitches": "num_nvswitches"}

func (s goldenShape) matches(vm map[string]any, boot TDXBootMeasurements, snp string, now time.Time) bool {
	if s.From.After(now) {
		return false
	}
	if snp != "" {
		if s.Measurement == nil || *s.Measurement != snp || s.MRTD != "" || s.RTMR0 != "" || s.RTMR1 != "" || s.RTMR2 != "" {
			return false
		}
	} else {
		if s.Measurement != nil {
			return false
		}
		for i, r := range [][]byte{boot.MRTD, boot.RTMR0, boot.RTMR1, boot.RTMR2} {
			if len(r) != 48 || hex.EncodeToString(r) != [4]string{s.MRTD, s.RTMR0, s.RTMR1, s.RTMR2}[i] {
				return false
			}
		}
	}
	for _, k := range []string{"vcpus", "memory_bytes", "qemu", "gpus"} {
		if s.Config[k] == nil {
			return false
		}
	}
	for k, v := range s.Config {
		if alias := goldenAliases[k]; alias != "" {
			k = alias
		}
		switch v.(type) {
		case float64, string, bool:
			if vm[k] != v {
				return false
			}
		default:
			return false
		}
	}
	return true
}

var goldenDigest = regexp.MustCompile(`@sha256:[0-9a-f]{64}`)
var goldenRef = regexp.MustCompile(`(?i)(?:\$\{[a-z_][a-z0-9_]*:?-)?([a-z0-9][a-z0-9._:/-]*)@(sha256:[0-9a-f]{64})\b`)
var goldenHub = regexp.MustCompile(`^(?:index\.|registry-1\.)?docker\.io/(?:library/)?`)

func (g *goldenMeasurementsCatalog) check(kind string, boot TDXBootMeasurements, d MeasuredDeployment, config string, decision *goldenDecision) error {
	s := &g.snapshot
	m := d.RuntimeMeasurements
	snp := m.SNPLaunchMeasurement
	if m.AppID == "" || m.AppID != s.Keys.AppIDs[kind] ||
		(snp == "" && (m.MRKMS == "" || !slices.Contains(s.Keys.Accepted, m.MRKMS))) {
		return goldenError("keys")
	}
	var vm map[string]any
	if json.Unmarshal([]byte(config), &vm) != nil || vm == nil {
		return goldenError("shape")
	}
	hash := m.OSImageHash
	if snp != "" {
		if kind != "inference" || boot.MRTD != nil || boot.RTMR0 != nil || boot.RTMR1 != nil || boot.RTMR2 != nil {
			return goldenError("shape")
		}
		if _, err := hexSize(snp, 48); err != nil {
			return goldenError("shape")
		}
		hash, _ = vm["os_image_hash"].(string)
		// dstack encodes the SNP launch inputs as JSON inside vm_config.
		raw, _ := vm["sev_snp_measurement"].(string)
		var inputs map[string]any
		if json.Unmarshal([]byte(raw), &inputs) != nil {
			inputs = nil
		}
		vm["vcpu_type"] = inputs["vcpu_type"]
		vm["guest_features"] = inputs["guest_features"]
	}
	os := s.OS[hash]
	if hash == "" || os.Kind != kind || !decision.active(os.goldenWindow, "os_image") {
		return goldenError("os_image")
	}
	if !slices.ContainsFunc(os.Shapes, func(sh goldenShape) bool { return sh.matches(vm, boot, snp, decision.now) }) {
		return goldenError("shape")
	}
	var app struct {
		Compose string `json:"docker_compose_file"`
	}
	if json.Unmarshal([]byte(d.AppCompose), &app) != nil {
		return goldenError("image")
	}
	images, requiresManager := composeImages(app.Compose, false)
	if err := g.checkImages(images, decision); err != nil {
		return err
	}
	if kind == "inference" && requiresManager && d.ComposeManager == nil {
		return goldenError("missing_manager")
	}
	return nil
}

// Compose bytes determine image references. Approval depends on the current
// catalog and decision time, so cache only these references by file digest.
type goldenImage struct{ name, digest string }
type goldenImages map[goldenImage]struct{}

func composeImages(text string, managed bool) (images goldenImages, requiresManager bool) {
	type service struct {
		Image      *string
		Build      any
		PullPolicy string `yaml:"pull_policy"`
	}
	var compose struct {
		service  `yaml:",inline"`
		Services map[string]service
	}
	if yaml.Unmarshal([]byte(text), &compose) != nil {
		return nil, false
	}
	images = make(goldenImages)
	if compose.Services == nil {
		compose.Services = map[string]service{"main": compose.service}
	}
	for _, svc := range compose.Services {
		if svc.Image == nil {
			continue
		}
		if managed && svc.Build != nil && svc.PullPolicy == "build" && !strings.Contains(*svc.Image, "@") {
			continue
		}
		if !goldenPinnedImage.MatchString(*svc.Image) || !images.add(*svc.Image, false) {
			return nil, false
		}
	}
	// Only boot service images require manager evidence. Still check every pinned reference below.
	if !managed {
		for image := range images {
			if image.name == "nearaidev/compose-manager" || image.name == "nearaidev/compose-manager-launcher" {
				requiresManager = true
				break
			}
		}
	}
	if !images.add(text, managed) {
		return nil, false
	}
	return images, requiresManager
}

var goldenPinnedImage = regexp.MustCompile("(?i)^(?:\\$\\{[a-z_][a-z0-9_]*:?-)?[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\\}?$")

func (images goldenImages) add(input string, managed bool) bool {
	if managed {
		input = goldenComment.ReplaceAllString(input, " ")
	}
	text := strings.ToLower(input)
	refs := goldenRef.FindAllStringSubmatch(text, -1)
	markers := strings.Count(text, "@sha256:")
	if managed {
		markers = len(goldenDigest.FindAllStringIndex(text, -1))
	}
	if (!managed && len(refs) == 0) || len(refs) != markers {
		return false
	}
	for _, ref := range refs {
		name := goldenHub.ReplaceAllString(ref[1], "")
		if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
			name = name[:i]
		}
		images[goldenImage{name, strings.Clone(ref[2])}] = struct{}{}
	}
	return true
}

func (g *goldenMeasurementsCatalog) images(input string, decision *goldenDecision, managed bool) error {
	images := make(goldenImages)
	if !images.add(input, managed) {
		return goldenError("image")
	}
	return g.checkImages(images, decision)
}

func (g *goldenMeasurementsCatalog) checkImages(images goldenImages, decision *goldenDecision) error {
	if images == nil {
		return goldenError("image")
	}
	for image := range images {
		if !decision.active(g.snapshot.Images[image.name][image.digest], "image") {
			return goldenError("image")
		}
	}
	return nil
}

// goldenMeasurementsVerifier checks a verified Gateway and one or more verified model reports.
// Return a non-nil result on success or an error to reject the deployment.
type goldenMeasurementsVerifier interface {
	Verify(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation) (*goldenMeasurementsResult, error)
}

// goldenMeasurementsVerifierFunc adapts a function to a goldenMeasurementsVerifier.
type goldenMeasurementsVerifierFunc func(context.Context, VerifiedAttestation, []VerifiedAttestation) (*goldenMeasurementsResult, error)

func (f goldenMeasurementsVerifierFunc) Verify(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation) (*goldenMeasurementsResult, error) {
	if f == nil {
		return nil, detail("api.invalid_input", "field", "goldenMeasurements")
	}
	if err := validateGoldenModels(ctx, models); err != nil {
		return nil, err
	}
	return f(ctx, gateway, models)
}

// goldenMeasurementsOptions configures the built-in verifier.
// The zero value uses the latest production release.
type goldenMeasurementsOptions struct {
	URL                 string
	CertificateIdentity string
	Catalog             *goldenMeasurementsCatalog
	// CatalogTTL controls how long the online catalog is cached. Nil means one hour.
	CatalogTTL *time.Duration
}

// goldenMeasurementsReport summarizes the checks for one deployment.
type goldenMeasurementsReport struct {
	Boot           string
	MRKMS          string
	ComposeManager string
	ComposeFiles   []string
}

// goldenMeasurementsResult identifies the catalog and the deployments checked against it.
type goldenMeasurementsResult struct {
	SchemaVersion int
	Digest        string
	PublishedAt   time.Time
	Gateway       goldenMeasurementsReport
	Models        []goldenMeasurementsReport
}

func validateGoldenModels(ctx context.Context, models []VerifiedAttestation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(models) == 0 {
		return failure("policy.model_attestation_required", nil)
	}
	return nil
}

// verifyGoldenMeasurements checks the result of VerifyGatewayAttestation and
// at least one result of VerifyModelAttestation. Pass nil for the latest production catalog, a
// *goldenMeasurementsCatalog for offline matching or a reusable verifier.
func verifyGoldenMeasurements(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation, verifier goldenMeasurementsVerifier) (*goldenMeasurementsResult, error) {
	if err := validateGoldenModels(ctx, models); err != nil {
		return nil, err
	}
	if verifier == nil {
		v, err := newGoldenVerifier()
		if err != nil {
			return nil, err
		}
		return v.verify(ctx, ctx, gateway, models)
	}
	result, err := verifier.Verify(ctx, gateway, models)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, goldenError("invalid_result")
	}
	return result, nil
}

// Verify checks the supplied reports using only the signed catalog and local Compose files.
func (g *goldenMeasurementsCatalog) Verify(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation) (*goldenMeasurementsResult, error) {
	return (&goldenVerifier{fixed: g}).verify(ctx, ctx, gateway, models)
}

// createDefaultGoldenMeasurementsVerifier returns a reusable verifier for the
// latest production release. Pass one options value to configure it.
// Calls share the catalog cache and downloaded Compose files.
func createDefaultGoldenMeasurementsVerifier(options ...goldenMeasurementsOptions) (goldenMeasurementsVerifier, error) {
	v, err := newGoldenVerifier(options...)
	if err != nil {
		return nil, err
	}
	return v, nil
}

type goldenVerifier struct {
	fixed      *goldenMeasurementsCatalog
	catalogTTL time.Duration
	mu         sync.Mutex
	current    *goldenMeasurementsCatalog
	expires    time.Time
	files      sync.Map
	requests   singleflight.Group
	load       func(context.Context) (*goldenMeasurementsCatalog, error)
}

func newGoldenVerifier(options ...goldenMeasurementsOptions) (*goldenVerifier, error) {
	var config goldenMeasurementsOptions
	if len(options) > 1 {
		return nil, detail("api.invalid_input", "field", "goldenMeasurements")
	}
	if len(options) == 1 {
		config = options[0]
	}
	if config.URL != "" && config.Catalog != nil {
		return nil, detail("api.invalid_input", "field", "GoldenMeasurements.URL")
	}
	catalogTTL := time.Hour
	if config.CatalogTTL != nil {
		catalogTTL = *config.CatalogTTL
		if config.Catalog != nil || catalogTTL < 0 {
			return nil, detail("api.invalid_input", "field", "GoldenMeasurements.CatalogTTL")
		}
	}
	g := &goldenVerifier{fixed: config.Catalog, catalogTTL: catalogTTL}
	if g.fixed != nil {
		if config.CertificateIdentity != "" {
			return nil, detail("api.invalid_input", "field", "GoldenMeasurements.CertificateIdentity")
		}
		return g, nil
	}
	identity := config.CertificateIdentity
	if identity == "" {
		identity = productionGoldenCertificateIdentity
	}
	documentURL, bundleURL, err := goldenURLs(config.URL)
	if err != nil {
		return nil, err
	}
	g.load = func(ctx context.Context) (*goldenMeasurementsCatalog, error) {
		documentURL, bundleURL := documentURL, bundleURL
		if documentURL == productionGoldenCatalogURL {
			tag, err := latestGoldenTag(ctx)
			if err != nil {
				return nil, err
			}
			documentURL = strings.Replace(documentURL, "/latest/download/", "/download/"+tag+"/", 1)
			bundleURL = documentURL + ".sigstore.json"
		}
		catalogJSON, err := goldenDownload(ctx, documentURL)
		if err != nil {
			return nil, err
		}
		signatureBundle, err := goldenDownload(ctx, bundleURL)
		if err != nil {
			return nil, err
		}
		return newGoldenMeasurementsCatalogFromSignedWithIdentity(catalogJSON, signatureBundle, nil, identity)
	}
	return g, nil
}

func goldenURLs(document string) (string, string, error) {
	if document == "" {
		document = productionGoldenCatalogURL
	}
	u, err := url.Parse(document)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return "", "", detail("api.invalid_input", "field", "GoldenMeasurements.URL")
	}
	u.Fragment, u.RawFragment = "", ""
	document = u.String()
	const suffix = ".sigstore.json"
	u.RawPath = u.EscapedPath() + suffix
	u.Path += suffix
	return document, u.String(), nil
}

func goldenDownload(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, goldenError("unavailable")
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, goldenError("unavailable")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil || resp.StatusCode != 200 || len(raw) >= 16<<20 {
		return nil, goldenError("unavailable")
	}
	return raw, nil
}

func (g *goldenVerifier) get(ctx, client context.Context, force bool) (*goldenMeasurementsCatalog, bool, error) {
	if g.fixed != nil {
		return g.fixed, false, nil
	}
	if g.load == nil {
		// A typed nil *goldenMeasurementsCatalog must not trigger an online check.
		return nil, false, detail("api.invalid_input", "field", "GoldenMeasurements.Catalog")
	}
	g.mu.Lock()
	if !force && g.current != nil && time.Now().Before(g.expires) {
		v := g.current
		g.mu.Unlock()
		return v, true, nil
	}
	flight := g.requests.DoChan("catalog", func() (any, error) {
		value, err := g.load(client)
		if err == nil && g.catalogTTL > 0 {
			g.mu.Lock()
			g.current = value
			g.expires = time.Now().Add(g.catalogTTL)
			g.mu.Unlock()
		}
		return value, err
	})
	g.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case r := <-flight:
		if r.Err != nil {
			return nil, false, r.Err
		}
		return r.Val.(*goldenMeasurementsCatalog), false, nil
	}
}

var goldenTag = regexp.MustCompile(`^https://github\.com/nearai/golden-measurements/releases/tag/(prod-\d{4}-\d{2}-\d{2}(?:\.\d+)?)$`)

func latestGoldenTag(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://github.com/nearai/golden-measurements/releases/latest", nil)
	if err != nil {
		return "", goldenError("unavailable")
	}
	client := http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "", goldenError("unavailable")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 301, 302, 303, 307, 308:
		if match := goldenTag.FindStringSubmatch(resp.Header.Get("Location")); match != nil {
			return match[1], nil
		}
	}
	return "", goldenError("unavailable")
}

var goldenRepo = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)$`)
var goldenPath = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
var goldenCommit = regexp.MustCompile(`^[a-f0-9]{40}$`)
var goldenComment = regexp.MustCompile(`(^|[ \t\r\n])#[^\r\n]*`)

func (entry goldenFile) downloadURL() (string, error) {
	match := goldenRepo.FindStringSubmatch(entry.Repo)
	if match == nil ||
		slices.ContainsFunc(strings.Split(match[1], "/"), func(s string) bool { return s == "." || s == ".." }) ||
		!goldenCommit.MatchString(entry.Commit) || !goldenPath.MatchString(entry.Path) ||
		slices.Contains(strings.Split(entry.Path, "/"), "..") {
		return "", goldenError("compose_file")
	}
	return "https://raw.githubusercontent.com/" + match[1] + "/" + entry.Commit + "/" + entry.Path, nil
}

func (g *goldenVerifier) compose(ctx, client context.Context, h string, entry goldenFile) (goldenImages, error) {
	if g.fixed != nil {
		parse, ok := g.fixed.files[h]
		if !ok {
			return nil, goldenError("missing_compose_file")
		}
		return parse(), nil
	}
	if images, ok := g.files.Load(h); ok {
		return images.(goldenImages), nil
	}
	flight := g.requests.DoChan("compose:"+h, func() (any, error) {
		if images, ok := g.files.Load(h); ok {
			return images, nil
		}
		shared, cancel := context.WithTimeout(client, 20*time.Second)
		defer cancel()
		url, err := entry.downloadURL()
		if err != nil {
			return nil, err
		}
		raw, err := goldenDownload(shared, url)
		if err != nil {
			return nil, err
		}
		hash := sha256.Sum256(raw)
		if hex.EncodeToString(hash[:]) != h {
			return nil, goldenError("compose_digest")
		}
		images, _ := composeImages(string(raw), true)
		g.files.Store(h, images)
		return images, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-flight:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(goldenImages), nil
	}
}

func (g *goldenVerifier) report(ctx, client context.Context, decision *goldenDecision, catalog *goldenMeasurementsCatalog, v VerifiedAttestation, kind string) (goldenMeasurementsReport, error) {
	var out goldenMeasurementsReport
	if err := catalog.check(kind, v.BootMeasurements, v.Deployment, v.Report.VMConfig, decision); err != nil {
		return out, err
	}
	out.Boot = "verified"
	out.MRKMS = "verified"
	if v.Deployment.RuntimeMeasurements.SNPLaunchMeasurement != "" {
		out.MRKMS = "unavailable"
	}
	manager := v.Deployment.ComposeManager
	if manager == nil {
		return out, nil
	}
	if v.Deployment.RuntimeMeasurements.SNPLaunchMeasurement != "" {
		return out, goldenError("unsupported_snp_manager")
	}
	id := v.Deployment.RuntimeMeasurements.InstanceID
	if _, err := hexSize(id, 20); err != nil || !sameHex(id, manager.RuntimeMeasurements.InstanceID) {
		return out, goldenError("instance_binding")
	}
	type action struct {
		when time.Time
		up   bool
		hash string
	}
	current := map[string]action{}
	for _, a := range manager.Actions {
		timestamp, _ := a["timestamp"].(string)
		when, err := time.Parse(time.RFC3339Nano, timestamp)
		if err != nil {
			return out, goldenError("invalid_evidence")
		}
		switch a["action"] {
		case "compose_manager_started":
			image, _ := a["image"].(string)
			if err := catalog.images(image, decision, false); err != nil {
				return out, err
			}
		case "compose_up", "compose_down":
			file, _ := a["file"].(string)
			if file == "" {
				return out, goldenError("invalid_evidence")
			}
			if !when.Before(current[file].when) {
				digest, _ := a["file_sha256"].(string)
				current[file] = action{when, a["action"] == "compose_up", digest}
			}
		}
	}
	for path, a := range current {
		if !a.up {
			continue
		}
		entry := catalog.snapshot.Files[a.hash]
		if entry.Path != path || !decision.active(entry.goldenWindow, "compose_file") {
			return out, goldenError("compose_file")
		}
		images, err := g.compose(ctx, client, a.hash, entry)
		if err != nil {
			return out, err
		}
		if err := catalog.checkImages(images, decision); err != nil {
			return out, err
		}
		out.ComposeFiles = append(out.ComposeFiles, a.hash)
	}
	if len(out.ComposeFiles) == 0 {
		return out, goldenError("compose_file")
	}
	sort.Strings(out.ComposeFiles)
	out.ComposeManager = "verified"
	return out, nil
}

func (g *goldenVerifier) Verify(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation) (*goldenMeasurementsResult, error) {
	// A canceled caller must not abort another caller's shared download.
	return g.verify(ctx, context.WithoutCancel(ctx), gateway, models)
}

func (g *goldenVerifier) verify(ctx, shared context.Context, gateway VerifiedAttestation, models []VerifiedAttestation) (*goldenMeasurementsResult, error) {
	if err := validateGoldenModels(ctx, models); err != nil {
		return nil, err
	}
	for force := false; ; force = true {
		catalog, cached, err := g.get(ctx, shared, force)
		if err != nil {
			return nil, err
		}
		result, err := g.match(ctx, shared, catalog, gateway, models)
		if !cached || !shouldRefreshGoldenInputs(err) {
			return result, err
		}
	}
}

func (g *goldenVerifier) match(ctx, client context.Context, catalog *goldenMeasurementsCatalog, gateway VerifiedAttestation, models []VerifiedAttestation) (*goldenMeasurementsResult, error) {
	out := &goldenMeasurementsResult{SchemaVersion: goldenSchemaVersion, Digest: catalog.digest, PublishedAt: catalog.snapshot.Published}
	var err error
	decision := &goldenDecision{now: time.Now()}
	out.Gateway, err = g.report(ctx, client, decision, catalog, gateway, "cloud_api")
	if err != nil {
		return nil, err
	}
	for _, v := range models {
		r, e := g.report(ctx, client, decision, catalog, v, "inference")
		if e != nil {
			return nil, e
		}
		out.Models = append(out.Models, r)
	}
	if err := decision.finish(time.Now()); err != nil {
		return nil, err
	}
	return out, nil
}

func shouldRefreshGoldenInputs(err error) bool {
	e, ok := err.(*Error)
	if !ok || e.Code != "policy.golden_measurements" {
		return false
	}
	switch e.Details["reason"] {
	case "unavailable", "missing_compose_file", "compose_digest":
		return false
	}
	return true
}

func (c *inferenceClient) preflight(ctx context.Context, model string, o VerifyOptions) (*session, *goldenMeasurementsResult, error) {
	var builtIn *goldenVerifier
	switch verifier := c.options.goldenMeasurements.(type) {
	case nil:
		s, err := c.getSessionWithOptions(ctx, model, o)
		return s, nil, err
	case *goldenVerifier:
		builtIn = verifier
	case *goldenMeasurementsCatalog:
		builtIn = &goldenVerifier{fixed: verifier}
	default:
		s, err := c.getSessionWithOptions(ctx, model, o)
		if err != nil {
			return nil, nil, err
		}
		// Keep callback mutations out of cached attestations and request keys.
		evidence := cloneResult(s.result)
		result, err := verifyGoldenMeasurements(ctx, *evidence.Gateway, evidence.Models, verifier)
		return s, result, err
	}
	// Closing one client should stop its wait without canceling a shared download.
	shared := context.WithoutCancel(ctx)
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	defer cancel()
	c.mu.Lock()
	cached := c.sessions[model]
	c.mu.Unlock()
	var s *session
	var catalog *goldenMeasurementsCatalog
	var attestationHit, catalogHit bool
	for attempt := 0; ; attempt++ {
		var attErr, catErr error
		var wg sync.WaitGroup
		if attempt == 0 || catalogHit {
			wg.Add(1)
			go func() {
				defer wg.Done()
				catalog, catalogHit, catErr = builtIn.get(ctx, shared, o.ForceRefresh)
			}()
		}
		if attempt == 0 || attestationHit {
			s, attErr = c.getSessionWithOptions(ctx, model, o)
		}
		wg.Wait()
		if attErr != nil {
			return nil, nil, attErr
		}
		if catErr != nil {
			return nil, nil, catErr
		}
		if s.result.Gateway == nil {
			return nil, nil, goldenError("invalid_evidence")
		}
		result, err := builtIn.match(ctx, shared, catalog, *s.result.Gateway, s.result.Models)
		attestationHit = !o.ForceRefresh && s == cached
		if (!attestationHit && !catalogHit) || attempt != 0 || !shouldRefreshGoldenInputs(err) {
			return s, result, err
		}
		o.ForceRefresh = true
	}
}
