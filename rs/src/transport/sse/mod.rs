mod anthropic;
mod openai;

use crate::{
    inference::{e2ee::ResponseContext, protocol::invalid_response},
    InferenceError,
};
use anthropic::AnthropicSseStream;
pub(crate) use openai::{OpenAiMode, OpenAiSseStream};
use serde_json::Value;

/// Incremental scanner: never rescan an unfinished line.
#[derive(Default)]
pub(crate) struct SseDecoder {
    pending: Vec<u8>,
    scan: usize,
    line: usize,
    utf8: usize,
}
impl SseDecoder {
    pub(crate) fn push(&mut self, bytes: &[u8], eof: bool) -> Vec<Vec<u8>> {
        let mut records = Vec::new();
        for part in bytes.chunks(8192) {
            self.pending.extend_from_slice(part);
            self.scan_records(false, &mut records);
        }
        if eof {
            self.scan_records(true, &mut records);
            if !self.pending.is_empty() {
                records.push(std::mem::take(&mut self.pending));
            }
            self.scan = 0;
            self.line = 0;
            self.utf8 = 0;
        }
        records
    }
    fn scan_records(&mut self, eof: bool, records: &mut Vec<Vec<u8>>) {
        let mut start = 0;
        while self.scan < self.pending.len() {
            let i = self.scan;
            let byte = self.pending[i];
            if byte != b'\r' && byte != b'\n' {
                self.scan += 1;
                continue;
            }
            if byte == b'\r' && i + 1 == self.pending.len() && !eof {
                break;
            }
            let end = i + if byte == b'\r' && self.pending.get(i + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
            if i == self.line {
                records.push(self.pending[start..end].to_vec());
                start = end;
            }
            self.line = end;
            self.scan = end;
        }
        self.pending.drain(..start);
        self.scan -= start;
        self.line -= start;
        self.utf8 = self.utf8.saturating_sub(start);
    }

    // Fail on an invalid byte before polling a stalled sender again. An incomplete
    // character can still be completed by the next chunk.
    pub(crate) fn validate_pending(&mut self) -> Result<(), InferenceError> {
        match std::str::from_utf8(&self.pending[self.utf8..]) {
            Ok(_) => self.utf8 = self.pending.len(),
            Err(e) if e.error_len().is_none() => self.utf8 += e.valid_up_to(),
            Err(_) => return Err(invalid_response().into()),
        }
        Ok(())
    }
}
fn lines(record: &str) -> Vec<(&str, &str)> {
    let bytes = record.as_bytes();
    let mut result = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\r' && bytes[i] != b'\n' {
            i += 1;
            continue;
        }
        let end = i + if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            2
        } else {
            1
        };
        result.push((&record[start..i], &record[i..end]));
        start = end;
        i = end;
    }
    if start < record.len() {
        result.push((&record[start..], ""));
    }
    result
}

fn field(line: &str) -> (&str, &str) {
    let (name, value) = line.split_once(':').unwrap_or((line, ""));
    (name, value.strip_prefix(' ').unwrap_or(value))
}

struct SseRecord<'a> {
    payload: &'a [u8],
    lines: Vec<(&'a str, &'a str)>,
    event: Option<&'a str>,
    data: String,
    data_lines: usize,
}

impl<'a> SseRecord<'a> {
    fn parse(record: &'a [u8], first: &mut bool) -> Result<Self, InferenceError> {
        let payload = if std::mem::take(first) {
            record.strip_prefix(b"\xef\xbb\xbf").unwrap_or(record)
        } else {
            record
        };
        let lines = lines(std::str::from_utf8(payload).map_err(|_| invalid_response())?);
        let mut event = None;
        let mut values = Vec::new();
        for (line, _) in &lines {
            match field(line) {
                ("event", value) => event = Some(value),
                ("data", value) => values.push(value),
                _ => {}
            }
        }
        Ok(Self {
            payload,
            lines,
            event,
            data: values.join("\n"),
            data_lines: values.len(),
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum SseMode {
    Chat,
    Responses,
    Messages,
}

/// Both consumers share framing, decryption and validation. Encode SSE only for byte consumers.
pub(crate) trait SseOutput: Sized {
    fn control(bytes: Vec<u8>) -> Option<Self>;
    fn event(value: Value, encode: impl FnOnce(&Value) -> Vec<u8>) -> Self;
}
impl SseOutput for bytes::Bytes {
    fn control(bytes: Vec<u8>) -> Option<Self> {
        Some(bytes.into())
    }
    fn event(value: Value, encode: impl FnOnce(&Value) -> Vec<u8>) -> Self {
        encode(&value).into()
    }
}
impl SseOutput for Value {
    fn control(_: Vec<u8>) -> Option<Self> {
        None
    }
    fn event(value: Value, _: impl FnOnce(&Value) -> Vec<u8>) -> Self {
        value
    }
}

pub(crate) enum SseStream {
    OpenAi(OpenAiSseStream),
    Anthropic(AnthropicSseStream),
}

impl SseStream {
    pub(crate) fn new(mode: SseMode) -> Self {
        match mode {
            SseMode::Chat => Self::OpenAi(OpenAiSseStream::new(OpenAiMode::Chat)),
            SseMode::Responses => Self::OpenAi(OpenAiSseStream::new(OpenAiMode::Responses)),
            SseMode::Messages => Self::Anthropic(AnthropicSseStream::new()),
        }
    }

    pub(crate) fn transform<T: SseOutput>(
        &mut self,
        record: Vec<u8>,
        ctx: Option<&ResponseContext>,
    ) -> Result<Option<T>, InferenceError> {
        match self {
            Self::OpenAi(stream) => stream.transform(record, ctx),
            Self::Anthropic(stream) => stream.transform(record),
        }
    }

    pub(crate) fn receipt_id(&self) -> Option<&str> {
        match self {
            Self::Anthropic(stream) => stream.id.as_deref(),
            Self::OpenAi(stream) => stream.id.as_deref(),
        }
    }

    pub(crate) fn is_terminal(&self) -> bool {
        match self {
            Self::OpenAi(stream) => stream.is_terminal(),
            Self::Anthropic(stream) => stream.is_terminal(),
        }
    }

    pub(crate) fn finish(&mut self, is_v4: bool) -> Result<String, InferenceError> {
        match self {
            Self::OpenAi(stream) => stream.finish(is_v4),
            Self::Anthropic(stream) => stream.finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        wire: String,
        data: String,
        event: Option<String>,
    }
    fn cases() -> Vec<Case> {
        serde_json::from_str(include_str!("../../../../test-fixtures/sse-records.json")).unwrap()
    }
    #[test]
    fn every_byte_split_preserves_sse_records_and_utf8() {
        let cases = cases();
        let records: Vec<_> = cases.iter().map(|c| c.wire.as_bytes()).collect();
        let input = records.concat();
        for split in 0..=input.len() {
            let mut decoder = SseDecoder::default();
            let mut got = decoder.push(&input[..split], false);
            got.extend(decoder.push(&input[split..], true));
            assert_eq!(got, records, "split {split}");
        }
    }
    #[test]
    fn sse_fields() {
        for case in cases() {
            let mut first = true;
            let record = SseRecord::parse(case.wire.as_bytes(), &mut first).unwrap();
            assert_eq!(record.data, case.data, "{}", case.name);
            assert_eq!(record.event, case.event.as_deref(), "{}", case.name);
        }
    }
    #[test]
    fn large_records_preserve_payload_across_chunks() {
        let input = format!("data: {}\n\n", "x".repeat(1024 * 1024 + 1));
        let mut decoder = SseDecoder::default();
        let mut records = Vec::new();
        for chunk in input.as_bytes().chunks(17) {
            records.extend(decoder.push(chunk, false));
        }
        records.extend(decoder.push(&[], true));
        assert_eq!(records, vec![input.into_bytes()]);
    }
}
