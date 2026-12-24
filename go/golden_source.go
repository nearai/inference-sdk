package nearai

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
)

const productionGoldenCatalogURL = "https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json"

// GoldenMeasurementsOptions configures the built-in verifier.
// The zero value uses the latest production release.
type GoldenMeasurementsOptions struct {
	URL                 string
	CertificateIdentity string
	Catalog             *GoldenMeasurementsCatalog
	// CatalogTTL applies to the online catalog and its Compose files.
	// Nil means one hour. Zero disables reuse across completed checks.
	CatalogTTL *time.Duration
}

// GoldenMeasurementsFetchOptions selects the online catalog and its trusted signer.
type GoldenMeasurementsFetchOptions struct {
	URL                 string
	CertificateIdentity string
}

// GoldenMeasurementsMaterials holds the signed bytes and active Compose files
// needed to reconstruct a fixed catalog using NewGoldenMeasurementsCatalogFromSigned.
type GoldenMeasurementsMaterials struct {
	CatalogJSON     []byte
	SignatureBundle []byte
	ComposeFiles    [][]byte
}

type goldenVerifier struct {
	fixed      *GoldenMeasurementsCatalog
	catalogTTL time.Duration
	mu         sync.Mutex
	current    *goldenMatch
	expires    time.Time
	requests   singleflight.Group
	load       func(context.Context) (*GoldenMeasurementsCatalog, error)
}

func newGoldenVerifier(options ...GoldenMeasurementsOptions) (*goldenVerifier, error) {
	config, err := verifierOption(options, "GoldenMeasurements")
	if err != nil {
		return nil, err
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
	documentURL, bundleURL, err := goldenURLs(config.URL)
	if err != nil {
		return nil, err
	}
	g.load = func(ctx context.Context) (*GoldenMeasurementsCatalog, error) {
		return downloadGoldenCatalog(ctx, documentURL, bundleURL, config.CertificateIdentity)
	}
	return g, nil
}

// FetchGoldenMeasurementsCatalog authenticates the signed catalog and downloads
// the active Compose files selected by the reports. Call VerifyGoldenMeasurements
// with the returned catalog to check the deployment offline.
func FetchGoldenMeasurementsCatalog(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation, options ...GoldenMeasurementsFetchOptions) (*GoldenMeasurementsCatalog, error) {
	if err := requireGoldenEvidence(gateway, models); err != nil {
		return nil, err
	}
	o, err := verifierOption(options, "GoldenMeasurements")
	if err != nil {
		return nil, err
	}
	documentURL, bundleURL, err := goldenURLs(o.URL)
	if err != nil {
		return nil, err
	}
	catalog, err := downloadGoldenCatalog(ctx, documentURL, bundleURL, o.CertificateIdentity)
	if err != nil {
		return nil, err
	}
	if err := catalog.fetchComposeFiles(ctx, gateway, models); err != nil {
		return nil, err
	}
	return catalog, nil
}

func (g *GoldenMeasurementsCatalog) fetchComposeFiles(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation) error {
	managers := []*VerifiedComposeManagerAttestation{gateway.Deployment.ComposeManager}
	for i := range models {
		managers = append(managers, models[i].Deployment.ComposeManager)
	}
	// Validate all selections against the signed catalog before downloading files.
	var hashes []string
	for _, manager := range managers {
		if manager == nil {
			continue
		}
		selected, err := g.activeComposeFiles(manager.Actions)
		if err != nil {
			return err
		}
		hashes = append(hashes, selected...)
	}
	for _, hash := range hashes {
		if _, ok := g.files[hash]; ok {
			continue
		}
		raw, err := downloadGoldenCompose(ctx, hash, g.snapshot.Files[hash])
		if err != nil {
			return err
		}
		g.addComposeFile(hash, raw)
	}
	return nil
}

func (g *goldenVerifier) get(ctx, client context.Context, force bool) (*goldenMatch, bool, error) {
	if g.fixed != nil {
		return &goldenMatch{GoldenMeasurementsCatalog: g.fixed}, false, nil
	}
	if g.load == nil {
		// A typed nil *GoldenMeasurementsCatalog must not trigger an online check.
		return nil, false, detail("api.invalid_input", "field", "GoldenMeasurements.Catalog")
	}
	g.mu.Lock()
	if !force && g.current != nil && time.Now().Before(g.expires) {
		v := g.current
		g.mu.Unlock()
		return v, true, nil
	}
	flight := g.requests.DoChan("catalog", func() (any, error) {
		catalog, err := g.load(client)
		if err != nil {
			return nil, err
		}
		value := &goldenMatch{GoldenMeasurementsCatalog: catalog, online: true}
		if g.catalogTTL > 0 {
			g.mu.Lock()
			g.current = value
			g.expires = time.Now().Add(g.catalogTTL)
			g.mu.Unlock()
		}
		return value, nil
	})
	g.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case r := <-flight:
		if r.Err != nil {
			return nil, false, r.Err
		}
		return r.Val.(*goldenMatch), false, nil
	}
}

func downloadGoldenCatalog(ctx context.Context, documentURL, bundleURL, identity string) (*GoldenMeasurementsCatalog, error) {
	if identity == "" {
		identity = productionGoldenCertificateIdentity
	}
	var raw, signature []byte
	var downloads errgroup.Group
	downloads.Go(func() error {
		var err error
		raw, err = goldenDownload(ctx, documentURL)
		return err
	})
	downloads.Go(func() error {
		var err error
		signature, err = goldenDownload(ctx, bundleURL)
		return err
	})
	if err := downloads.Wait(); err != nil {
		return nil, err
	}
	return NewGoldenMeasurementsCatalogFromSignedWithIdentity(raw, signature, nil, identity)
}

func goldenURLs(document string) (string, string, error) {
	if document == "" {
		document = productionGoldenCatalogURL
	}
	u, err := url.Parse(document)
	if err != nil || strings.ContainsAny(document, "#\\\ufeff") || strings.ContainsFunc(document, unicode.IsSpace) || strings.ContainsFunc(document, unicode.IsControl) ||
		u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return "", "", detail("api.invalid_input", "field", "GoldenMeasurements.URL")
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return "", "", detail("api.invalid_input", "field", "GoldenMeasurements.URL")
		}
	}
	if _, err := url.QueryUnescape(u.RawQuery); err != nil {
		return "", "", detail("api.invalid_input", "field", "GoldenMeasurements.URL")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	document = u.String()
	const suffix = ".sigstore.json"
	u.RawPath = u.EscapedPath() + suffix
	u.Path += suffix
	return document, u.String(), nil
}

func goldenDownload(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, materialTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, goldenError("unavailable")
	}
	resp, raw, err := fetchVerificationMaterial(&http.Client{}, req, 16<<20)
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, goldenError("unavailable")
	}
	return raw, nil
}

var goldenRepo = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)$`)
var goldenPath = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
var goldenCommit = regexp.MustCompile(`^[a-f0-9]{40}$`)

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

func downloadGoldenCompose(ctx context.Context, hash string, entry goldenFile) ([]byte, error) {
	url, err := entry.downloadURL()
	if err != nil {
		return nil, err
	}
	raw, err := goldenDownload(ctx, url)
	if err != nil {
		return nil, err
	}
	if hashText(raw) != hash {
		return nil, goldenError("compose_digest")
	}
	return raw, nil
}

func (g *goldenMatch) compose(ctx, client context.Context, h string, entry goldenFile) (goldenImages, error) {
	if !g.online {
		parse, ok := g.GoldenMeasurementsCatalog.files[h]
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
		raw, err := downloadGoldenCompose(client, h, entry)
		if err != nil {
			return nil, err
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
