package nearai

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"sync"
	"unicode/utf8"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// Production Sigstore trust data for local verification.
//
//go:embed sigstore-trusted-root.json
var sigstoreTrustedRoot []byte

const goldenSchemaVersion = 1

const productionGoldenCertificateIdentity = "https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main"
const goldenIssuer = "https://token.actions.githubusercontent.com"

// NewGoldenMeasurementsCatalogFromSigned verifies the release and indexes the supplied Compose files by SHA-256.
func NewGoldenMeasurementsCatalogFromSigned(catalogJSON, signatureBundle []byte, composeFiles [][]byte) (*GoldenMeasurementsCatalog, error) {
	return NewGoldenMeasurementsCatalogFromSignedWithIdentity(catalogJSON, signatureBundle, composeFiles, productionGoldenCertificateIdentity)
}

// NewGoldenMeasurementsCatalogFromSignedWithIdentity requires the given certificate identity in both the signature and the catalog.
func NewGoldenMeasurementsCatalogFromSignedWithIdentity(catalogJSON, signatureBundle []byte, composeFiles [][]byte, certificateIdentity string) (*GoldenMeasurementsCatalog, error) {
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

func goldenMeasurementsCatalogFromVerified(catalogJSON []byte, composeFiles [][]byte, certificateIdentity string) (*GoldenMeasurementsCatalog, error) {
	var header struct {
		Version float64 `json:"schema_version"`
	}
	if !utf8.Valid(catalogJSON) || json.Unmarshal(catalogJSON, &header) != nil || header.Version < 1 || header.Version >= 1<<53 || math.Trunc(header.Version) != header.Version {
		return nil, goldenError("snapshot")
	}
	if header.Version != goldenSchemaVersion {
		return nil, &Error{Code: "policy.golden_measurements", Details: map[string]any{
			"reason": "unsupported_schema_version", "actual": int(header.Version), "supported": []int{goldenSchemaVersion},
		}}
	}
	var s goldenSnapshot
	if json.Unmarshal(catalogJSON, &s) != nil || !s.Published.present || s.Environment != "prod" || s.Signing.CertificateIdentity != certificateIdentity || s.Signing.Issuer != goldenIssuer || s.Files == nil || s.OS == nil || s.Images == nil || s.Keys.AppIDs == nil {
		return nil, goldenError("snapshot")
	}
	if s.Keys.AppIDs["cloud_api"] == "" || s.Keys.AppIDs["inference"] == "" || s.Keys.Accepted == nil || slices.Contains(s.Keys.Accepted, nil) {
		return nil, goldenError("snapshot")
	}
	for _, os := range s.OS {
		if os.Kind == "" || os.Shapes == nil || !os.From.present {
			return nil, goldenError("snapshot")
		}
	}
	for _, images := range s.Images {
		if images == nil {
			return nil, goldenError("snapshot")
		}
		for _, image := range images {
			if !image.From.present {
				return nil, goldenError("snapshot")
			}
		}
	}
	for _, file := range s.Files {
		if !file.From.present || file.Repo == "" || file.Commit == "" || file.Path == "" {
			return nil, goldenError("snapshot")
		}
	}
	return newGoldenMeasurementsCatalog(s, catalogJSON, composeFiles), nil
}

func newGoldenMeasurementsCatalog(s goldenSnapshot, catalogJSON []byte, composeFiles [][]byte) *GoldenMeasurementsCatalog {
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
	return &GoldenMeasurementsCatalog{snapshot: s, digest: hex.EncodeToString(digest[:]), files: files}
}

type goldenShape struct {
	Measurement               *string `json:"measurement"`
	MRTD, RTMR0, RTMR1, RTMR2 string
	Config                    map[string]any `json:"vm_config"`
	From                      goldenTime     `json:"valid_from"`
}

var goldenMeasurement = regexp.MustCompile(`^[0-9a-f]{96}$`)
var goldenInstanceID = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// Unknown metadata is allowed. Measurements must describe exactly one platform.
func (s *goldenShape) UnmarshalJSON(raw []byte) error {
	type shape goldenShape
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, (*shape)(s)) != nil || json.Unmarshal(raw, &fields) != nil {
		return goldenError("snapshot")
	}
	if _, snp := fields["measurement"]; snp {
		if s.Measurement == nil || !goldenMeasurement.MatchString(*s.Measurement) {
			return goldenError("snapshot")
		}
		for _, key := range []string{"mrtd", "rtmr0", "rtmr1", "rtmr2"} {
			if _, mixed := fields[key]; mixed {
				return goldenError("snapshot")
			}
		}
	} else {
		for key, reg := range map[string]string{"mrtd": s.MRTD, "rtmr0": s.RTMR0, "rtmr1": s.RTMR1, "rtmr2": s.RTMR2} {
			if fields[key] == nil || !goldenMeasurement.MatchString(reg) {
				return goldenError("snapshot")
			}
		}
	}
	if fields["vm_config"] != nil && s.Config == nil {
		return goldenError("snapshot")
	}
	for _, constraint := range s.Config {
		switch constraint.(type) {
		case string, float64, bool:
		default:
			return goldenError("snapshot")
		}
	}
	return nil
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
	Published   goldenTime            `json:"published_at"`
	Files       map[string]goldenFile `json:"compose_files"`
	Environment string
	Signing     struct {
		CertificateIdentity string `json:"certificate_identity"`
		Issuer              string `json:"oidc_issuer"`
	}
	Keys struct {
		AppIDs   map[string]string `json:"app_ids"`
		Accepted []*string         `json:"accepted_mr_kms"`
	}
	Images map[string]map[string]goldenWindow
	OS     map[string]goldenOS `json:"os_images"`
}
