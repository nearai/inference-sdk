package nearai

import (
	"errors"
	"strings"
)

// Event ownership varies by protocol. Item IDs are never response IDs.
type streamIdentity struct {
	endpoint    inferenceEndpoint
	id          string
	terminal    bool
	encryptedPQ bool
}

func (s *streamIdentity) observe(fields sseFields) error {
	data, event := fields.data, fields.event
	if s.endpoint == messagesEndpoint && (!fields.complete || data == "[DONE]") {
		return failure("api.invalid_response", nil)
	}
	if data == "[DONE]" && s.id == "" {
		return failure("api.invalid_response", nil)
	}
	if event != "error" && (data == "" || data == "[DONE]") {
		return nil
	}
	obj, err := decodeObject([]byte(data))
	if err != nil {
		return err
	}
	if _, hasError := obj["error"]; event == "error" || obj["type"] == "error" || (s.endpoint != messagesEndpoint && hasError) {
		return errProviderEvent
	}
	return s.track(obj, event, fields.hasEvent)
}

var errProviderEvent = errors.New("provider error event")

func (s *streamIdentity) track(obj map[string]any, event string, hasEvent bool) error {
	kind, _ := obj["type"].(string)
	switch s.endpoint {
	case messagesEndpoint:
		if kind == "" || hasEvent && event != kind {
			return failure("api.invalid_response", nil)
		}
		s.terminal = kind == "message_stop"
		if s.terminal && s.id == "" {
			return failure("api.invalid_response", nil)
		}
		if kind != "message_start" {
			return nil
		}
		if s.id != "" {
			return failure("api.invalid_response", nil)
		}
		obj, _ = obj["message"].(map[string]any)
	case responsesEndpoint:
		switch kind {
		case "response.completed", "response.incomplete", "response.failed":
			s.terminal = true
		}
		if _, ok := obj["response"]; !ok && !s.terminal {
			return nil
		}
		obj, _ = obj["response"].(map[string]any)
	default:
		if _, ok := obj["id"]; !ok {
			return nil
		}
	}
	id, _ := obj["id"].(string)
	if s.encryptedPQ {
		if _, ok := obj["id"].(string); ok && strings.TrimSpace(id) == "" {
			return nil
		}
		if !validPQLookupID(id) {
			return invalidCiphertext()
		}
	}
	if id == "" || s.id != "" && s.id != id {
		return failure("api.invalid_response", nil)
	}
	s.id = id
	return nil
}
