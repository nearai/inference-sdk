package nearai

import (
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

var goldenComment = regexp.MustCompile(`(^|[ \t\r\n])#[^\r\n]*`)

var goldenComposeDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var goldenDigest = regexp.MustCompile(`@sha256:[0-9a-f]{64}`)
var goldenRef = regexp.MustCompile(`(?i)(?:\$\{[a-z_][a-z0-9_]*:?-)?([a-z0-9][a-z0-9._:/-]*)@(sha256:[0-9a-f]{64})\b`)
var goldenHub = regexp.MustCompile(`^(?:index\.|registry-1\.)?docker\.io/(?:library/)?`)

// Compose bytes determine image references. Approval depends on the current
// catalog and decision time, so cache only these references by file digest.
type goldenImage struct{ name, digest string }
type goldenImages map[goldenImage]struct{}

func composeImages(text string, managed bool) (images goldenImages, requiresManager bool) {
	if !utf8.ValidString(text) {
		return nil, false
	}
	var compose map[string]any
	decoder := yaml.NewDecoder(strings.NewReader(text))
	if decoder.Decode(&compose) != nil || compose == nil || decoder.Decode(new(any)) != io.EOF {
		return nil, false
	}
	services := map[string]any{"main": compose}
	if value, exists := compose["services"]; exists {
		var ok bool
		if services, ok = value.(map[string]any); !ok {
			return nil, false
		}
	}
	images = make(goldenImages)
	for _, value := range services {
		svc, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		raw, present := svc["image"]
		if !present {
			continue
		}
		image, ok := raw.(string)
		if !ok {
			return nil, false
		}
		if managed && svc["build"] != nil && svc["pull_policy"] == "build" && !strings.Contains(image, "@") {
			continue
		}
		if strings.HasPrefix(image, "$") != strings.HasSuffix(image, "}") || !goldenPinnedImage.MatchString(image) || !images.add(image, false) {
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

func (g *GoldenMeasurementsCatalog) images(input string, decision *goldenDecision, managed bool) error {
	images := make(goldenImages)
	if !images.add(input, managed) {
		return goldenError("image")
	}
	return g.checkImages(images, decision)
}

func (g *GoldenMeasurementsCatalog) checkImages(images goldenImages, decision *goldenDecision) error {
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

// Resolve the latest action for each path against the signed catalog.
func (catalog *GoldenMeasurementsCatalog) activeComposeFiles(actions []ComposeManagerAction) ([]string, error) {
	type action struct {
		when time.Time
		up   bool
		hash string
	}
	// Download and archive in first-seen order. Only the report sorts by digest.
	var paths []string
	current := map[string]action{}
	for _, a := range actions {
		when, ok := parseGoldenTime(actionString(a, "timestamp"))
		if !ok {
			return nil, goldenError("invalid_evidence")
		}
		kind := actionString(a, "action")
		if kind != "compose_up" && kind != "compose_down" {
			continue
		}
		file := actionString(a, "file")
		if file == "" {
			return nil, goldenError("invalid_evidence")
		}
		last, seen := current[file]
		if !seen {
			paths = append(paths, file)
		}
		if !seen || !when.Before(last.when) {
			current[file] = action{when, kind == "compose_up", actionString(a, "file_sha256")}
		}
	}
	var hashes []string
	for _, path := range paths {
		a := current[path]
		if !a.up {
			continue
		}
		entry := catalog.snapshot.Files[a.hash]
		if entry.Path != path || !goldenComposeDigest.MatchString(a.hash) {
			return nil, goldenError("compose_file")
		}
		hashes = append(hashes, a.hash)
	}
	return hashes, nil
}

func (catalog *GoldenMeasurementsCatalog) checkComposeFiles(actions []ComposeManagerAction, decision *goldenDecision) ([]string, error) {
	for _, a := range actions {
		if a["action"] == "compose_manager_started" {
			if err := catalog.images(actionString(a, "image"), decision, false); err != nil {
				return nil, err
			}
		}
	}
	hashes, err := catalog.activeComposeFiles(actions)
	if err != nil {
		return nil, err
	}
	if len(hashes) == 0 {
		return nil, goldenError("compose_file")
	}
	for _, hash := range hashes {
		if !decision.active(catalog.snapshot.Files[hash].goldenWindow, "compose_file") {
			return nil, goldenError("compose_file")
		}
	}
	return hashes, nil
}
