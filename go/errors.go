package nearai

import "fmt"

// Error is a structured API or verification failure. Retryable never authorizes
// replaying an inference request. Unwrap preserves cancellation and causes.
type Error struct {
	// PartialResult contains only evidence verified before a deployment failure.
	PartialResult *AttestationVerificationResult `json:"-"`
	Code          string
	Details       map[string]any
	Retryable     bool
	Cause         error `json:"-"`
}

func (e *Error) Error() string               { return fmt.Sprintf("nearai: %s", e.Code) }
func (e *Error) Unwrap() error               { return e.Cause }
func failure(code string, cause error) error { return &Error{Code: code, Cause: cause} }
func detail(code, key string, value any) error {
	return &Error{Code: code, Details: map[string]any{key: value}}
}

func invalidOption(field, reason string) *Error {
	return &Error{Code: "api.invalid_input", Details: map[string]any{"field": field, "reason": reason}}
}
