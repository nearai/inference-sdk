package nearai

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"sync"
	"unicode/utf8"
)

// sseReader preserves exact record separators, including lone CR and split CRLF.
// Capture occurs below this layer so signature verification uses wire bytes.
type sseReader struct {
	source     io.ReadCloser
	reader     *bufio.Reader
	observe    func(sseFields) error
	decrypt    func([]byte) ([]byte, error)
	terminal   func() bool
	requestErr func() error
	started    bool
	strictTail bool
	onEnd      func(error)
	finish     func() error
	pending    []byte
	pendingErr error
	ended      bool
	closeOnce  sync.Once
}

// ReadRune would turn an upstream failure in the middle of a character into
// a replacement rune. Preserve that failure and reject malformed bytes early.
func (s *sseReader) appendUTF8(raw *bytes.Buffer, first byte) error {
	start := raw.Len()
	raw.WriteByte(first)
	for !utf8.FullRune(raw.Bytes()[start:]) {
		b, err := s.reader.ReadByte()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		raw.WriteByte(b)
	}
	if !utf8.Valid(raw.Bytes()[start:]) {
		s.Close()
		return failure("api.invalid_response", nil)
	}
	return nil
}

func (s *sseReader) record() ([]byte, error) {
	var raw bytes.Buffer
	emptyLine := true
	for {
		b, e := s.reader.ReadByte()
		if e != nil {
			if e == io.EOF && raw.Len() > 0 {
				return raw.Bytes(), nil
			}
			return nil, e
		}
		if b >= utf8.RuneSelf {
			if err := s.appendUTF8(&raw, b); err != nil {
				return nil, err
			}
			emptyLine = false
			continue
		}
		raw.WriteByte(b)
		if b != '\r' && b != '\n' {
			emptyLine = false
			continue
		}
		if b == '\r' {
			// Peek consumes a pending read error. Only EOF completes a lone CR.
			next, err := s.reader.Peek(1)
			if err != nil && err != io.EOF {
				return nil, err
			}
			if err == nil && next[0] == '\n' {
				s.reader.ReadByte()
				raw.WriteByte('\n')
			}
		}
		if emptyLine {
			return raw.Bytes(), nil
		}
		emptyLine = true
	}
}

type sseFields struct {
	data, event       string
	hasData, hasEvent bool
	complete          bool
}

func parseSSEFields(record []byte) sseFields {
	text := strings.ReplaceAll(strings.ReplaceAll(string(record), "\r\n", "\n"), "\r", "\n")
	var fields sseFields
	var data []string
	for line := range strings.SplitSeq(text, "\n") {
		if line == "data" {
			data = append(data, "")
		} else if strings.HasPrefix(line, "data:") {
			data = append(data, strings.TrimPrefix(line[5:], " "))
		} else if line == "event" {
			fields.event, fields.hasEvent = "", true
		} else if strings.HasPrefix(line, "event:") {
			fields.event, fields.hasEvent = strings.TrimPrefix(line[6:], " "), true
		}
	}
	fields.data = strings.Join(data, "\n")
	fields.hasData = len(data) > 0
	fields.complete = text == "\n" || strings.HasSuffix(text, "\n\n")
	return fields
}

func (s *sseReader) readEvent() ([]byte, bool, error) {
	record, err := s.record()
	if err != nil {
		return nil, false, err
	}
	parsed := record
	if !s.started {
		parsed = bytes.TrimPrefix(record, []byte("\ufeff"))
		s.started = true
	}
	// Capture wire bytes below this reader. Interpret IDs and provider errors
	// only on the event that the consumer will receive.
	if s.decrypt != nil {
		record, err = s.decrypt(parsed)
		if err != nil || len(record) == 0 {
			return record, false, err
		}
		parsed = record
	}
	fields := parseSSEFields(parsed)
	if s.observe != nil {
		if err := s.observe(fields); err != nil {
			return nil, false, err
		}
	}
	return record, fields.data == "[DONE]", nil
}

func (s *sseReader) Read(p []byte) (int, error) {
	n, err := s.read(p)
	// A small read buffer can split the terminal event across several reads.
	if s.onEnd != nil && (err != nil || s.ended && len(s.pending) == 0) {
		s.onEnd(err)
		s.onEnd = nil
	}
	return n, err
}

func (s *sseReader) read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// Cancellation can arrive after the transport has buffered the entire
	// stream. The terminal event is complete only once its last byte is read.
	if s.requestErr != nil && (!s.ended || len(s.pending) != 0) {
		if err := s.requestErr(); err != nil {
			return 0, err
		}
	}
	for len(s.pending) == 0 {
		if s.pendingErr != nil {
			return 0, s.pendingErr
		}
		if s.ended {
			return 0, io.EOF
		}
		record, done, e := s.readEvent()
		if e != nil {
			s.ended = true
			if e == io.EOF && s.finish != nil {
				e = s.finish()
				if e == nil {
					e = io.EOF
				}
			}
			return 0, e
		}
		if done || (s.terminal != nil && s.terminal()) {
			s.ended = true
			if s.strictTail {
				// E2EE v4 requires its encrypted transport to end cleanly.
				tail, err := io.ReadAll(s.reader)
				if err != nil {
					return 0, err
				}
				if len(bytes.TrimSpace(tail)) != 0 {
					return 0, failure("e2ee.decryption_failed", nil)
				}
			} else if s.finish != nil {
				// Capture the entire body before returning the last event.
				if _, err := io.Copy(io.Discard, s.reader); err != nil {
					return 0, err
				}
			} else {
				// Standalone decryption preserves bytes after the SSE sentinel.
				tail, err := io.ReadAll(s.reader)
				if err != nil {
					return 0, err
				}
				record = append(record, tail...)
			}
			if s.finish != nil {
				if err := s.finish(); err != nil {
					return 0, err
				}
			}
		}
		s.pending = record
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

func (s *sseReader) Close() error {
	var e error
	s.closeOnce.Do(func() { e = s.source.Close() })
	return e
}
