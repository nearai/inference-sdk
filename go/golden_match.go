package nearai

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// GoldenMeasurementsCatalog holds a verified production snapshot shared by Gateway and model policies.
type GoldenMeasurementsCatalog struct {
	snapshot  goldenSnapshot
	materials GoldenMeasurementsMaterials
	digest    string
	files     map[string]func() goldenImages
}

// Digest returns the SHA-256 of the original signed bytes as lowercase hex.
func (g *GoldenMeasurementsCatalog) Digest() string { return g.digest }

// GoldenMeasurementsReport summarizes the checks for one deployment.
type GoldenMeasurementsReport struct {
	Boot           string
	MRKMS          string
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

// Each catalog generation owns the Compose downloads it selected.
type goldenMatch struct {
	*GoldenMeasurementsCatalog
	online   bool
	files    sync.Map
	requests singleflight.Group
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

func (g *GoldenMeasurementsCatalog) check(kind string, boot TDXBootMeasurements, d MeasuredDeployment, config string, decision *goldenDecision) error {
	s := &g.snapshot
	m := d.RuntimeMeasurements
	snp := m.SNPLaunchMeasurement
	if m.AppID == "" || m.AppID != s.Keys.AppIDs[kind] ||
		(snp == "" && (m.MRKMS == "" || !slices.ContainsFunc(s.Keys.Accepted, func(key *string) bool { return *key == m.MRKMS }))) {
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
		if !goldenMeasurement.MatchString(snp) {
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
	var app map[string]json.RawMessage
	var compose string
	if json.Unmarshal([]byte(d.AppCompose), &app) != nil || json.Unmarshal(app["docker_compose_file"], &compose) != nil {
		return goldenError("image")
	}
	images, requiresManager := composeImages(compose, false)
	if err := g.checkImages(images, decision); err != nil {
		return err
	}
	if kind == "inference" && requiresManager && d.ComposeManager == nil {
		return goldenError("missing_manager")
	}
	return nil
}

func (catalog *goldenMatch) report(ctx, client context.Context, decision *goldenDecision, v VerifiedAttestation, kind string) (GoldenMeasurementsReport, error) {
	var out GoldenMeasurementsReport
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
	if !goldenInstanceID.MatchString(id) || !strings.EqualFold(id, manager.RuntimeMeasurements.InstanceID) {
		return out, goldenError("instance_binding")
	}
	hashes, err := catalog.checkComposeFiles(manager.Actions, decision)
	if err != nil {
		return out, err
	}
	for _, hash := range hashes {
		images, err := catalog.compose(ctx, client, hash, catalog.snapshot.Files[hash])
		if err != nil {
			return out, err
		}
		if err := catalog.checkImages(images, decision); err != nil {
			return out, err
		}
	}
	sort.Strings(hashes)
	out.ComposeFiles = hashes
	out.ComposeManager = "verified"
	return out, nil
}

func (catalog *goldenMatch) match(ctx, client context.Context, gateway VerifiedAttestation, models []VerifiedAttestation) (*GoldenMeasurementsResult, error) {
	out := &GoldenMeasurementsResult{SchemaVersion: goldenSchemaVersion, Digest: catalog.digest, PublishedAt: catalog.snapshot.Published.Time}
	var err error
	decision := &goldenDecision{now: time.Now()}
	out.Gateway, err = catalog.report(ctx, client, decision, gateway, "cloud_api")
	if err != nil {
		return nil, err
	}
	for _, v := range models {
		r, e := catalog.report(ctx, client, decision, v, "inference")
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
