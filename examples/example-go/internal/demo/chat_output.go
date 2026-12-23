package demo

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/openai/openai-go/v3"
)

// EventDecoder retains partial records and UTF-8 across network chunks.
type EventDecoder struct {
	pending []byte
	started bool
	Done    bool
}

func (d *EventDecoder) Push(chunk []byte, eof bool) ([]map[string]any, error) {
	if d.Done {
		return nil, nil
	}
	d.pending = append(d.pending, chunk...)
	if eof {
		d.pending = append(d.pending, '\n', '\n')
	}
	if !d.started {
		if len(d.pending) < 3 && !eof {
			return nil, nil
		}
		d.pending = bytes.TrimPrefix(d.pending, []byte("\ufeff"))
		d.started = true
	}
	var events []map[string]any
	start, line := 0, 0
	for index := 0; index < len(d.pending); {
		ch := d.pending[index]
		if ch != '\r' && ch != '\n' {
			index++
			continue
		}
		if ch == '\r' && index+1 == len(d.pending) && !eof {
			break
		}
		end := index + 1
		if ch == '\r' && end < len(d.pending) && d.pending[end] == '\n' {
			end++
		}
		if index == line {
			if !utf8.Valid(d.pending[start:end]) {
				return nil, fmt.Errorf("invalid UTF-8 in stream event")
			}
			record := strings.ReplaceAll(strings.ReplaceAll(string(d.pending[start:end]), "\r\n", "\n"), "\r", "\n")
			var values []string
			eventName := ""
			for _, line := range strings.Split(record, "\n") {
				if line == "data" {
					values = append(values, "")
				} else if strings.HasPrefix(line, "data:") {
					values = append(values, strings.TrimPrefix(line[5:], " "))
				} else if line == "event" {
					eventName = ""
				} else if strings.HasPrefix(line, "event:") {
					eventName = strings.TrimPrefix(line[6:], " ")
				}
			}
			if eventName == "error" {
				return nil, fmt.Errorf("stream returned an error")
			}
			data := strings.Join(values, "\n")
			if data == "[DONE]" {
				d.Done = true
				d.pending = nil
				return events, nil
			} else if data != "" {
				var event map[string]any
				if err := json.Unmarshal([]byte(data), &event); err != nil {
					return nil, err
				}
				if _, failed := event["error"]; failed || event["type"] == "error" {
					return nil, fmt.Errorf("stream returned an error")
				}
				events = append(events, event)
			}
			start = end
		}
		line, index = end, end
	}
	d.pending = d.pending[start:]
	return events, nil
}

func textDelta(event map[string]any) string {
	choices, _ := event["choices"].([]any)
	if len(choices) == 0 {
		return ""
	}
	choice, _ := choices[0].(map[string]any)
	delta, _ := choice["delta"].(map[string]any)
	text, _ := delta["content"].(string)
	return text
}

// Display deltas while retaining only the completion ID from the plaintext.
func ReadChatStream(r io.Reader, output io.Writer) (string, error) {
	var decoder EventDecoder
	var id string
	chunk := make([]byte, 32*1024)
	for {
		n, readErr := r.Read(chunk)
		if readErr != nil && readErr != io.EOF {
			return "", readErr
		}
		events, err := decoder.Push(chunk[:n], readErr == io.EOF)
		if err != nil {
			return "", err
		}
		for _, event := range events {
			if field, exists := event["id"]; exists {
				next, ok := field.(string)
				if !ok || next == "" {
					return "", fmt.Errorf("invalid completion ID")
				}
				if id != "" && id != next {
					return "", fmt.Errorf("conflicting completion IDs")
				}
				id = next
			}
			if _, err := io.WriteString(output, textDelta(event)); err != nil {
				return "", err
			}
		}
		// Keep reading after [DONE] so the signature covers the entire wire body.
		if readErr == io.EOF {
			break
		}
	}
	if id == "" {
		return "", fmt.Errorf("missing completion ID")
	}
	_, err := fmt.Fprintln(output)
	return id, err
}

func ReadChatJSON(plain []byte) (id, text string, err error) {
	var result struct {
		ID      string                        `json:"id"`
		Choices []openai.ChatCompletionChoice `json:"choices"`
	}
	if err := json.Unmarshal(plain, &result); err != nil {
		return "", "", err
	}
	if result.ID == "" {
		return "", "", fmt.Errorf("missing completion ID")
	}
	if len(result.Choices) > 0 {
		text = result.Choices[0].Message.Content
	}
	return result.ID, text, nil
}
