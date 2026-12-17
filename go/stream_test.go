package nearai

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"testing"
)

type sseCase struct {
	Name, Wire, Data string
	Event            *string
}

func sseCases(t *testing.T) []sseCase {
	t.Helper()
	data, err := os.ReadFile("../test-fixtures/sse-records.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []sseCase
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func TestEveryByteSplitPreservesSSERecordsAndUTF8(t *testing.T) {
	cases := sseCases(t)
	var wire []byte
	for _, c := range cases {
		wire = append(wire, c.Wire...)
	}
	for split := 0; split <= len(wire); split++ {
		reader := sseReader{reader: bufio.NewReader(io.MultiReader(bytes.NewReader(wire[:split]), bytes.NewReader(wire[split:])))}
		for _, c := range cases {
			raw, err := reader.record()
			if err != nil || string(raw) != c.Wire {
				t.Fatalf("split %d/%s: %q, %v", split, c.Name, raw, err)
			}
		}
		if _, err := reader.record(); err != io.EOF {
			t.Fatalf("split %d: expected EOF, got %v", split, err)
		}
	}
}

func TestSSEFields(t *testing.T) {
	for _, c := range sseCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			data, event, hasEvent := sseFields([]byte(c.Wire))
			if data != c.Data || hasEvent != (c.Event != nil) || (c.Event != nil && event != *c.Event) {
				t.Fatalf("data=%q event=%q present=%v", data, event, hasEvent)
			}
		})
	}
}
