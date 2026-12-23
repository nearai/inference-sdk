package nearai

import (
	"encoding/json"
	"strings"
)

func objects(v any) []map[string]any {
	var out []map[string]any
	if list, ok := v.([]any); ok {
		for _, item := range list {
			if obj, ok := item.(map[string]any); ok {
				out = append(out, obj)
			}
		}
	}
	return out
}

func object(v any) map[string]any { o, _ := v.(map[string]any); return o }

func transformFields(target map[string]any, transform func(string) (string, error), fields ...string) error {
	for _, field := range fields {
		if text, ok := target[field].(string); ok {
			v, e := transform(text)
			if e != nil {
				return e
			}
			target[field] = v
		} else if target[field] != nil {
			return failure("e2ee.decryption_failed", nil)
		}
	}
	return nil
}

func encryptFields(target map[string]any, key E2EEModelKey, aad []byte, path string, fields ...string) error {
	for _, field := range fields {
		if target[field] == nil {
			continue
		}
		label := path + "." + field
		text, ok := target[field].(string)
		if !ok {
			return invalidOption(label, "unsupported_value")
		}
		ciphertext, err := encryptTextWithAAD(text, key, fieldAAD(aad, label))
		if err != nil {
			return err
		}
		target[field] = ciphertext
	}
	return nil
}

func encryptChat(body map[string]any, key E2EEModelKey, aad []byte) error {
	for _, m := range objects(body["messages"]) {
		if list, ok := m["content"].([]any); ok {
			encoded, e := json.Marshal(list)
			if e != nil {
				return e
			}
			m["content"] = string(encoded)
		}
		if e := encryptFields(m, key, aad, "messages[]", "content", "reasoning_content", "reasoning", "name", "refusal"); e != nil {
			return e
		}
		if e := encryptFields(object(m["audio"]), key, aad, "messages[].audio", "data"); e != nil {
			return e
		}
		for _, call := range objects(m["tool_calls"]) {
			if e := encryptFields(object(call["function"]), key, aad, "messages[].tool_calls[].function", "name", "arguments"); e != nil {
				return e
			}
		}
		if e := encryptFields(object(m["function_call"]), key, aad, "messages[].function_call", "name", "arguments"); e != nil {
			return e
		}
	}
	for _, tool := range objects(body["tools"]) {
		fn := object(tool["function"])
		if e := encryptFields(fn, key, aad, "tools[].function", "name", "description"); e != nil {
			return e
		}
		if p, ok := fn["parameters"]; ok {
			b, e := json.Marshal(p)
			if e != nil {
				return e
			}
			fn["parameters"], e = encryptTextWithAAD(string(b), key, fieldAAD(aad, "tools[].function.parameters"))
			if e != nil {
				return e
			}
		}
	}
	if e := encryptFields(object(object(body["tool_choice"])["function"]), key, aad, "tool_choice.function", "name"); e != nil {
		return e
	}
	return encryptFields(object(body["function_call"]), key, aad, "function_call", "name")
}

func responseObject(value any) (map[string]any, error) {
	if value == nil {
		return nil, nil
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	return obj, nil
}

func responseObjects(value any) ([]map[string]any, error) {
	if value == nil {
		return nil, nil
	}
	items, ok := value.([]any)
	if !ok {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	result := make([]map[string]any, 0, len(items))
	for _, item := range items {
		obj, err := responseObject(item)
		if err != nil || obj == nil {
			return nil, failure("e2ee.decryption_failed", nil)
		}
		result = append(result, obj)
	}
	return result, nil
}

func decryptChat(body map[string]any, key e2eeKey, stream bool) error {
	f := func(s string) (string, error) { return decryptText(s, key) }
	decryptObject := func(value any, fields ...string) error {
		obj, err := responseObject(value)
		if err != nil {
			return err
		}
		return transformFields(obj, f, fields...)
	}
	field := "message"
	if stream {
		field = "delta"
	}
	choices, err := responseObjects(body["choices"])
	if err != nil {
		return err
	}
	for _, choice := range choices {
		m, err := responseObject(choice[field])
		if err != nil {
			return err
		}
		if e := transformFields(m, f, "reasoning_content", "reasoning", "refusal"); e != nil {
			return e
		}
		if parts, ok := m["content"].([]any); ok {
			for _, part := range parts {
				obj, ok := part.(map[string]any)
				if !ok {
					return failure("e2ee.decryption_failed", nil)
				}
				if e := transformFields(obj, f, "text"); e != nil {
					return e
				}
			}
		} else {
			if e := transformFields(m, f, "content"); e != nil {
				return e
			}
		}
		if e := decryptObject(m["audio"], "data"); e != nil {
			return e
		}
		calls, err := responseObjects(m["tool_calls"])
		if err != nil {
			return err
		}
		for _, call := range calls {
			if e := decryptObject(call["function"], "name", "arguments"); e != nil {
				return e
			}
		}
		if e := decryptObject(m["function_call"], "name", "arguments"); e != nil {
			return e
		}
		if stream {
			if e := decryptObject(m["nearai_tool_result"], "output"); e != nil {
				return e
			}
		}
		logprobs, err := responseObject(choice["logprobs"])
		if err != nil {
			return err
		}
		for _, field := range []string{"content", "refusal"} {
			if e := decryptLogprobs(logprobs[field], f); e != nil {
				return e
			}
		}
	}
	return nil
}

func decryptLogprobs(value any, f func(string) (string, error)) error {
	entries, err := responseObjects(value)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if e := transformFields(entry, f, "token"); e != nil {
			return e
		}
		if text, ok := entry["bytes"].(string); ok {
			s, e := f(text)
			if e != nil {
				return e
			}
			var v any
			if e = json.Unmarshal([]byte(s), &v); e != nil {
				return failure("e2ee.decryption_failed", e)
			}
			entry["bytes"] = v
		} else if entry["bytes"] != nil {
			return failure("e2ee.decryption_failed", nil)
		}
		if e := decryptLogprobs(entry["top_logprobs"], f); e != nil {
			return e
		}
	}
	return nil
}

func (p *PreparedE2EEChatRequest) transformSSE(record []byte) ([]byte, error) {
	fields := parseSSEFields(record)
	if fields.data == "" || fields.data == "[DONE]" || fields.event == "error" {
		return record, nil
	}
	body, e := decodeObject([]byte(fields.data))
	if e != nil {
		return nil, e
	}
	if _, ok := body["choices"]; !ok {
		return record, nil
	}
	if e = decryptChat(body, p.key, true); e != nil {
		return nil, e
	}
	encoded, e := json.Marshal(body)
	if e != nil {
		return nil, e
	}
	return replaceSSEData(record, encoded), nil
}

func replaceSSEData(record, encoded []byte) []byte {
	// Preserve controls and each original line ending. Place the transformed JSON
	// in the final data line so mixed CR/LF cannot consume the record boundary.
	type line struct{ text, ending string }
	var lines []line
	raw := string(record)
	last := -1
	for len(raw) > 0 {
		idx := strings.IndexAny(raw, "\r\n")
		if idx < 0 {
			lines = append(lines, line{raw, ""})
			raw = ""
		} else {
			end := idx + 1
			if raw[idx] == '\r' && end < len(raw) && raw[end] == '\n' {
				end++
			}
			lines = append(lines, line{raw[:idx], raw[idx:end]})
			raw = raw[end:]
		}
		t := lines[len(lines)-1].text
		if t == "data" || strings.HasPrefix(t, "data:") {
			last = len(lines) - 1
		}
	}
	var out strings.Builder
	for i, l := range lines {
		if l.text == "data" || strings.HasPrefix(l.text, "data:") {
			if i == last {
				out.WriteString("data: ")
				out.Write(encoded)
				out.WriteString(l.ending)
			}
		} else {
			out.WriteString(l.text)
			out.WriteString(l.ending)
		}
	}
	return []byte(out.String())
}
