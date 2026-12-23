package nearai

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"
	"testing/iotest"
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

func TestSSERecordsAcrossOneByteReads(t *testing.T) {
	cases := append([]sseCase{{Name: "replacement_character", Wire: "data: \ufffd\n\n"}}, sseCases(t)...)
	var wire []byte
	for _, c := range cases {
		wire = append(wire, c.Wire...)
	}
	reader := sseReader{reader: bufio.NewReader(iotest.OneByteReader(bytes.NewReader(wire)))}
	for _, c := range cases {
		raw, err := reader.record()
		if err != nil || string(raw) != c.Wire {
			t.Fatalf("%s: %q, %v", c.Name, raw, err)
		}
	}
	if _, err := reader.record(); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
}

type openSSESource struct {
	data   []byte
	err    error
	reads  int
	closed bool
}

func (s *openSSESource) Read(p []byte) (int, error) {
	s.reads++
	if len(s.data) == 0 {
		return 0, s.err
	}
	n := copy(p, s.data)
	s.data = s.data[n:]
	return n, nil
}

func (s *openSSESource) Close() error {
	s.closed = true
	return nil
}

func TestE2EEInvalidUTF8BeforeRecordEnds(t *testing.T) {
	for name, version := range map[string]E2EEVersion{"v3": E2EEVersion3, "v4": E2EEVersion4} {
		t.Run(name, func(t *testing.T) {
			prepared := PreparedE2EEChatRequest{version: version, v4OuterStream: true}
			source := &openSSESource{data: []byte{0xff}, err: io.ErrUnexpectedEOF}
			reader := prepared.DecryptSSE(source)
			defer reader.Close()
			visible, err := io.ReadAll(reader)
			requireCode(t, err, "api.invalid_response")
			if len(visible) != 0 || source.reads != 1 || !source.closed {
				t.Fatalf("visible %q, reads %d, closed %t", visible, source.reads, source.closed)
			}
		})
	}
}

func TestSSEInterruptedCR(t *testing.T) {
	for _, body := range []string{"data: value\r", "data: [DONE]\r\r"} {
		t.Run(body, func(t *testing.T) {
			upstream := failure("ohttp.decryption_failed", nil)
			source := &openSSESource{data: []byte(body), err: upstream}
			reader := sseReader{reader: bufio.NewReader(source)}
			raw, err := reader.record()
			requireCode(t, err, "ohttp.decryption_failed")
			if len(raw) != 0 {
				t.Fatalf("record %q, error %v", raw, err)
			}
		})
	}
}

func TestSSEInterruptedUTF8(t *testing.T) {
	for name, end := range map[string]error{
		"clean EOF":   io.EOF,
		"interrupted": io.ErrUnexpectedEOF,
		"OHTTP":       failure("ohttp.decryption_failed", nil),
	} {
		t.Run(name, func(t *testing.T) {
			source := &openSSESource{data: []byte("data: \xe2"), err: end}
			prepared := PreparedE2EEChatRequest{version: E2EEVersion4, v4OuterStream: true}
			reader := prepared.DecryptSSE(source)
			defer reader.Close()
			visible, err := io.ReadAll(reader)
			if len(visible) != 0 {
				t.Fatalf("visible %q", visible)
			}
			switch end {
			case io.EOF:
				requireCode(t, err, "api.invalid_response")
			case io.ErrUnexpectedEOF:
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("got %v, want unexpected EOF", err)
				}
			default:
				requireCode(t, err, "ohttp.decryption_failed")
			}
		})
	}
}

func TestSSEFields(t *testing.T) {
	for _, c := range sseCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			fields := parseSSEFields([]byte(c.Wire))
			if fields.data != c.Data || fields.hasEvent != (c.Event != nil) || (c.Event != nil && fields.event != *c.Event) {
				t.Fatalf("data=%q event=%q present=%v", fields.data, fields.event, fields.hasEvent)
			}
		})
	}
}
