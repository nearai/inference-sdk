package nearai

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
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
//go:embed golden-trusted-root.json
var trustedGoldenRoot []byte

const goldenSigner = "https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main"
const goldenIssuer = "https://token.actions.githubusercontent.com"

type goldenWindow struct {
	From    time.Time  `json:"valid_from"`
	Revoked *time.Time `json:"revoked_at"`
}

func (w goldenWindow) active(now time.Time) bool {
	return !w.From.IsZero() && !now.Before(w.From) && (w.Revoked == nil || now.Before(*w.Revoked))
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
	Version     int                   `json:"schema_version"`
	Environment string
	Signing     struct {
		Signer string `json:"certificate_identity"`
		Issuer string `json:"oidc_issuer"`
	}
	Keys struct {
		AppIDs   map[string]string `json:"app_ids"`
		Accepted []string          `json:"accepted_mr_kms"`
	}
	Images map[string]map[string]goldenWindow
	OS     map[string]goldenOS `json:"os_images"`
}

// GoldenCatalog holds a verified production snapshot shared by Gateway and model policies.
type GoldenCatalog struct {
	snapshot goldenSnapshot
	digest   string
	files    map[string]string
}

// Digest returns the SHA-256 of the original signed bytes as lowercase hex.
func (g *GoldenCatalog) Digest() string { return g.digest }

func goldenError(reason string) error { return detail("policy.golden_measurements", "reason", reason) }

// NewGoldenCatalog verifies the release and indexes the supplied Compose files by SHA-256.
func NewGoldenCatalog(document, signature []byte, composeFiles [][]byte) (*GoldenCatalog, error) {
	return NewGoldenCatalogWithIdentity(document, signature, composeFiles, goldenSigner)
}

// NewGoldenCatalogWithIdentity requires the given certificate identity in both the signature and the catalog.
func NewGoldenCatalogWithIdentity(document, signature []byte, composeFiles [][]byte, certificateIdentity string) (*GoldenCatalog, error) {
	var b bundle.Bundle
	if json.Unmarshal(signature, &b) != nil {
		return nil, goldenError("signature")
	}
	trusted, err := root.NewTrustedRootFromJSON(trustedGoldenRoot)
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
	if _, err = verifier.Verify(&b, verify.NewPolicy(verify.WithArtifact(bytes.NewReader(document)), verify.WithCertificateIdentity(identity))); err != nil {
		return nil, goldenError("signature")
	}
	return goldenCatalogFromVerified(document, composeFiles, certificateIdentity)
}

func goldenCatalogFromVerified(document []byte, composeFiles [][]byte, certificateIdentity string) (*GoldenCatalog, error) {
	var s goldenSnapshot
	if json.Unmarshal(document, &s) != nil || s.Published.IsZero() || s.Version != 1 || s.Environment != "prod" || s.Signing.Signer != certificateIdentity || s.Signing.Issuer != goldenIssuer || s.Files == nil || s.OS == nil || s.Images == nil || s.Keys.AppIDs == nil {
		return nil, goldenError("snapshot")
	}
	return newGoldenCatalog(s, document, composeFiles), nil
}

func newGoldenCatalog(s goldenSnapshot, document []byte, composeFiles [][]byte) *GoldenCatalog {
	files := make(map[string]string, len(composeFiles))
	for _, raw := range composeFiles {
		hash := sha256.Sum256(raw)
		files[hex.EncodeToString(hash[:])] = goldenComposeText(raw)
	}
	digest := sha256.Sum256(document)
	return &GoldenCatalog{snapshot: s, digest: hex.EncodeToString(digest[:]), files: files}
}

var goldenAliases = map[string]string{"vcpus": "cpu_count", "memory_bytes": "memory_size", "qemu": "qemu_version", "gpus": "num_gpus", "nvswitches": "num_nvswitches"}

func (s goldenShape) matches(vm map[string]any, boot TDXBootMeasurements, now time.Time) bool {
	if s.Measurement != nil || s.From.After(now) {
		return false
	}
	for i, r := range [][]byte{boot.MRTD, boot.RTMR0, boot.RTMR1, boot.RTMR2} {
		if len(r) != 48 || hex.EncodeToString(r) != [4]string{s.MRTD, s.RTMR0, s.RTMR1, s.RTMR2}[i] {
			return false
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

var goldenRef = regexp.MustCompile(`(?i)(?:\$\{[a-z_][a-z0-9_]*:?-)?([a-z0-9][a-z0-9._:/-]*)@(sha256:[0-9a-f]{64})\b`)
var goldenHub = regexp.MustCompile(`^(?:index\.|registry-1\.)?docker\.io/(?:library/)?`)

func (g *GoldenCatalog) check(kind string, boot TDXBootMeasurements, d MeasuredDeployment, config string, now time.Time) error {
	s := &g.snapshot
	m := d.RuntimeMeasurements
	if m.AppID == "" || m.AppID != s.Keys.AppIDs[kind] || m.MRKMS == "" || !slices.Contains(s.Keys.Accepted, m.MRKMS) {
		return goldenError("keys")
	}
	os := s.OS[m.OSImageHash]
	if os.Kind != kind || !os.active(now) {
		return goldenError("os_image")
	}
	var vm map[string]any
	if json.Unmarshal([]byte(config), &vm) != nil || !slices.ContainsFunc(os.Shapes, func(sh goldenShape) bool { return sh.matches(vm, boot, now) }) {
		return goldenError("shape")
	}
	var app struct {
		Compose string `json:"docker_compose_file"`
	}
	if json.Unmarshal([]byte(d.AppCompose), &app) != nil {
		return goldenError("image")
	}
	return g.images(app.Compose, now, false)
}
func (g *GoldenCatalog) images(input string, now time.Time, allowEmpty bool) error {
	s := &g.snapshot
	text := strings.ToLower(input)
	refs := goldenRef.FindAllStringSubmatch(text, -1)
	if (!allowEmpty && len(refs) == 0) || len(refs) != strings.Count(text, "@sha256:") {
		return goldenError("image")
	}
	for _, ref := range refs {
		name := goldenHub.ReplaceAllString(ref[1], "")
		if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
			name = name[:i]
		}
		if !s.Images[name][ref[2]].active(now) {
			return goldenError("image")
		}
	}
	return nil
}

// GoldenMeasurementsOptions configures verification against an online or fixed catalog.
type GoldenMeasurementsOptions struct {
	URL                 string
	CertificateIdentity string
	Catalog             *GoldenCatalog
	TTL                 *time.Duration
}

// GoldenMeasurementsReport summarizes the checks for one deployment.
type GoldenMeasurementsReport struct {
	Boot           string
	ComposeManager string
	ComposeFiles   []string
}

// GoldenMeasurementsResult identifies the catalog and the deployments checked against it.
type GoldenMeasurementsResult struct {
	SchemaVersion int
	Digest        string
	PublishedAt   time.Time
	Gateway       GoldenMeasurementsReport
	Models        []GoldenMeasurementsReport
}

type goldenCache struct {
	fixed    *GoldenCatalog
	ttl      time.Duration
	mu       sync.Mutex
	current  *GoldenCatalog
	expires  time.Time
	files    sync.Map
	requests singleflight.Group
	load     func(context.Context) (*GoldenCatalog, error)
}

func newGoldenCache(config GoldenMeasurementsOptions) (*goldenCache, error) {
	if config.URL != "" && config.Catalog != nil {
		return nil, detail("api.invalid_input", "field", "GoldenMeasurements.URL")
	}
	ttl := time.Hour
	if config.TTL != nil {
		ttl = *config.TTL
	}
	g := &goldenCache{fixed: config.Catalog, ttl: ttl}
	if g.fixed != nil {
		if config.CertificateIdentity != "" {
			return nil, detail("api.invalid_input", "field", "GoldenMeasurements.CertificateIdentity")
		}
		return g, nil
	}
	identity := config.CertificateIdentity
	if identity == "" {
		identity = goldenSigner
	}
	documentURL, bundleURL, err := goldenURLs(config.URL)
	if err != nil {
		return nil, err
	}
	g.load = func(ctx context.Context) (*GoldenCatalog, error) {
		doc, err := goldenDownload(ctx, documentURL)
		if err != nil {
			return nil, err
		}
		bundle, err := goldenDownload(ctx, bundleURL)
		if err != nil {
			return nil, err
		}
		return NewGoldenCatalogWithIdentity(doc, bundle, nil, identity)
	}
	return g, nil
}

const defaultGoldenURL = "https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json"

func goldenURLs(document string) (string, string, error) {
	if document == "" {
		document = defaultGoldenURL
	}
	u, err := url.Parse(document)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return "", "", detail("api.invalid_input", "field", "GoldenMeasurements.URL")
	}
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

func (g *goldenCache) get(ctx, client context.Context, force bool) (*GoldenCatalog, bool, error) {
	if g.fixed != nil {
		return g.fixed, false, nil
	}
	g.mu.Lock()
	if !force && g.current != nil && time.Now().Before(g.expires) {
		v := g.current
		g.mu.Unlock()
		return v, true, nil
	}
	flight := g.requests.DoChan("catalog", func() (any, error) {
		value, err := g.load(client)
		if err == nil && g.ttl > 0 {
			g.mu.Lock()
			g.current = value
			g.expires = time.Now().Add(g.ttl)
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
		return r.Val.(*GoldenCatalog), false, nil
	}
}

var goldenRepo = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)$`)
var goldenPath = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
var goldenCommit = regexp.MustCompile(`^[a-f0-9]{40}$`)
var goldenComment = regexp.MustCompile(`(^|[ \t\r\n])#[^\r\n]*`)

func goldenComposeText(raw []byte) string {
	return goldenComment.ReplaceAllString(string(raw), " ")
}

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

func (g *goldenCache) compose(ctx context.Context, h string, entry goldenFile) (string, error) {
	if g.fixed != nil {
		text, ok := g.fixed.files[h]
		if !ok {
			return "", goldenError("missing_compose_file")
		}
		return text, nil
	}
	if text, ok := g.files.Load(h); ok {
		return text.(string), nil
	}
	value, err, _ := g.requests.Do("compose:"+h, func() (any, error) {
		url, err := entry.downloadURL()
		if err != nil {
			return nil, err
		}
		raw, err := goldenDownload(ctx, url)
		if err != nil {
			return nil, err
		}
		hash := sha256.Sum256(raw)
		if hex.EncodeToString(hash[:]) != h {
			return nil, goldenError("compose_digest")
		}
		text := goldenComposeText(raw)
		g.files.Store(h, text)
		return text, nil
	})
	if err != nil {
		return "", err
	}
	return value.(string), nil
}

func (g *goldenCache) report(ctx context.Context, catalog *GoldenCatalog, v VerifiedAttestation, kind string) (GoldenMeasurementsReport, error) {
	var out GoldenMeasurementsReport
	now := time.Now()
	if err := catalog.check(kind, v.BootMeasurements, v.Deployment, v.Report.VMConfig, now); err != nil {
		return out, err
	}
	out.Boot = "verified"
	manager := v.Deployment.ComposeManager
	if manager == nil {
		if kind == "inference" && strings.Contains(strings.ToLower(v.Deployment.AppCompose), "nearaidev/compose-manager") {
			return out, goldenError("missing_manager")
		}
		return out, nil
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
			if err := catalog.images(image, now, false); err != nil {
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
		if entry.Path != path || !entry.active(now) {
			return out, goldenError("compose_file")
		}
		text, err := g.compose(ctx, a.hash, entry)
		if err != nil {
			return out, err
		}
		if err := catalog.images(text, time.Now(), true); err != nil {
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
func (g *goldenCache) match(ctx context.Context, catalog *GoldenCatalog, s *session) (*GoldenMeasurementsResult, error) {
	out := &GoldenMeasurementsResult{SchemaVersion: 1, Digest: catalog.digest, PublishedAt: catalog.snapshot.Published}
	var err error
	if s.result.Gateway == nil {
		return nil, goldenError("invalid_evidence")
	}
	out.Gateway, err = g.report(ctx, catalog, *s.result.Gateway, "cloud_api")
	if err != nil {
		return nil, err
	}
	for _, v := range s.result.Models {
		r, e := g.report(ctx, catalog, v, "inference")
		if e != nil {
			return nil, e
		}
		out.Models = append(out.Models, r)
	}
	return out, nil
}
func (c *inferenceClient) preflight(ctx context.Context, model string, o VerifyOptions) (*session, *GoldenMeasurementsResult, error) {
	if c.golden == nil {
		s, e := c.getSessionWithOptions(ctx, model, o)
		return s, nil, e
	}
	c.mu.Lock()
	cached := c.sessions[model]
	c.mu.Unlock()
	var s *session
	var catalog *GoldenCatalog
	var attestationHit, catalogHit bool
	for attempt := 0; ; attempt++ {
		var attErr, catErr error
		var wg sync.WaitGroup
		if attempt == 0 || catalogHit {
			wg.Add(1)
			go func() {
				defer wg.Done()
				catalog, catalogHit, catErr = c.golden.get(ctx, c.ctx, o.ForceRefresh)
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
		result, err := c.golden.match(ctx, catalog, s)
		attestationHit = !o.ForceRefresh && s == cached
		e, ok := err.(*Error)
		if !ok || (!attestationHit && !catalogHit) || attempt != 0 || e.Code != "policy.golden_measurements" || e.Details["reason"] == "unavailable" || e.Details["reason"] == "missing_compose_file" || e.Details["reason"] == "compose_digest" {
			return s, result, err
		}
		o.ForceRefresh = true
	}
}
