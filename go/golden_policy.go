package nearai

import (
	"encoding/json"
	"regexp"
	"time"
)

func goldenError(reason string) error { return detail("policy.golden_measurements", "reason", reason) }

func requireGoldenEvidence(gateway VerifiedAttestation, models []VerifiedAttestation) error {
	if len(models) == 0 {
		return failure("policy.model_attestation_required", nil)
	}
	if gateway.Signer.SigningAddress == "" {
		return goldenError("invalid_evidence")
	}
	return nil
}

var goldenTimestamp = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$`)

// Optional timestamps may be omitted, but explicit null is not a timestamp.
type goldenTime struct {
	time.Time
	present bool
}

func parseGoldenTime(value string) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339Nano, value)
	return at, err == nil && at.Year() > 0 && goldenTimestamp.MatchString(value)
}

func (t *goldenTime) UnmarshalJSON(raw []byte) error {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return goldenError("snapshot")
	}
	at, ok := parseGoldenTime(value)
	if !ok {
		return goldenError("snapshot")
	}
	t.Time, t.present = at, true
	return nil
}

type goldenWindow struct {
	From    goldenTime `json:"valid_from"`
	Revoked goldenTime `json:"revoked_at"`
}

// One decision covers the gateway, every model and all downloaded files.
type goldenDecision struct {
	now     time.Time
	revoked time.Time
	reason  string
}

func (d *goldenDecision) active(w goldenWindow, reason string) bool {
	if !w.From.present || d.now.Before(w.From.Time) {
		return false
	}
	if !w.Revoked.present {
		return true
	}
	if !d.now.Before(w.Revoked.Time) {
		return false
	}
	if d.revoked.IsZero() || w.Revoked.Before(d.revoked) {
		d.revoked, d.reason = w.Revoked.Time, reason
	}
	return true
}

func (d *goldenDecision) finish(now time.Time) error {
	if !d.revoked.IsZero() && !now.Before(d.revoked) {
		return goldenError(d.reason)
	}
	return nil
}
