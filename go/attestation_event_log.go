package nearai

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

const dstackRuntimeEventType = 0x08000001

type dstackEvent struct {
	imr, eventType        uint32
	digest, name, payload string
	path                  string
}

func eventError(path, reason string) *Error {
	return &Error{Code: "measurement.event_log_invalid", Details: map[string]any{
		"path": path, "reason": reason,
	}}
}

func eventTypeError(path, expected string) error {
	err := eventError(path, "invalid_type")
	err.Details["expected"] = expected
	return err
}

func parseEventLog(raw json.RawMessage) ([]dstackEvent, error) {
	var encoded string
	if json.Unmarshal(raw, &encoded) == nil && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		raw = []byte(encoded)
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		if !json.Valid(raw) {
			return nil, eventError("eventLog", "invalid_json")
		}
		return nil, eventTypeError("eventLog", "array")
	}
	entries := make([]dstackEvent, len(rows))
	for i, row := range rows {
		entry := &entries[i]
		entry.path = fmt.Sprintf("eventLog[%d]", i)
		var fields map[string]json.RawMessage
		if json.Unmarshal(row, &fields) != nil || fields == nil {
			return nil, eventTypeError(entry.path, "object")
		}
		for _, field := range []struct {
			key      string
			dest     any
			expected string
			required bool
		}{
			{"digest", &entry.digest, "string", true},
			{"imr", &entry.imr, "unsigned 32-bit integer", true},
			{"event_type", &entry.eventType, "unsigned 32-bit integer", false},
			{"event", &entry.name, "string", false},
			{"event_payload", &entry.payload, "string", false},
		} {
			value, present := fields[field.key]
			if !present && !field.required {
				continue
			}
			if bytes.Equal(value, []byte("null")) || json.Unmarshal(value, field.dest) != nil {
				return nil, eventTypeError(entry.path+"."+field.key, field.expected)
			}
		}
	}
	return entries, nil
}

func (e dstackEvent) storedDigest() ([]byte, error) {
	digest, err := unhex(e.digest)
	if err != nil {
		return nil, eventError(e.path+".digest", "invalid_hex")
	}
	if len(digest) != 48 {
		err := eventError(e.path+".digest", "wrong_length")
		err.Details["expectedBytes"] = 48
		err.Details["actualBytes"] = len(digest)
		return nil, err
	}
	return digest, nil
}

func (e dstackEvent) eventDigest() ([]byte, error) {
	if e.eventType != dstackRuntimeEventType {
		return nil, eventError(e.path+".event_type", "invalid_event_type")
	}
	if strings.Contains(e.name, ":") {
		return nil, eventError(e.path+".event", "invalid_event_name")
	}
	payload, err := hex.DecodeString(trimHexPrefix(e.payload))
	if err != nil {
		return nil, eventError(e.path+".event_payload", "invalid_hex")
	}
	data := binary.LittleEndian.AppendUint32(nil, e.eventType)
	data = append(data, []byte(":"+e.name+":")...)
	computed := sha512.Sum384(append(data, payload...))
	if e.digest != "" {
		stored, err := e.storedDigest()
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(stored, computed[:]) {
			return nil, eventError(e.path+".digest", "digest_mismatch")
		}
	}
	return computed[:], nil
}

func replayEvents(raw json.RawMessage, expected []byte) (runtimeEvidence, error) {
	var result runtimeEvidence
	entries, err := parseEventLog(raw)
	if err != nil {
		return result, err
	}
	replay := make([]byte, 48)
	var seenEvent, ready bool
	seen := make(map[string]bool)
	for _, entry := range entries {
		if entry.imr != 3 {
			continue
		}
		digest, err := entry.eventDigest()
		if err != nil {
			return result, err
		}
		seenEvent = true
		h := sha512.Sum384(append(replay, digest...))
		replay = h[:]

		if ready {
			continue
		}
		if seen[entry.name] {
			return result, eventError(entry.path+".event", "duplicate_boot_measurement")
		}
		switch entry.name {
		case "system-ready":
			ready = true
		case "instance-id":
			result.InstanceID = entry.payload
		case "mr-kms":
			result.MRKMS = &entry.payload
		case "app-id":
			result.AppID = &entry.payload
		case "os-image-hash":
			result.OSImageHash = &entry.payload
		case "compose-hash":
			result.ComposeHash = &entry.payload
		default:
			continue
		}
		seen[entry.name] = true
	}
	if !seenEvent {
		return result, detail("measurement.rtmr3_mismatch", "reason", "no_events")
	}
	if !ready {
		return result, detail("measurement.rtmr3_mismatch", "reason", "missing_system_ready")
	}
	if !bytes.Equal(replay, expected) {
		return result, detail("measurement.rtmr3_mismatch", "reason", "replay_mismatch")
	}
	return result, nil
}
