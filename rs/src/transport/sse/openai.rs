use super::{field, SseOutput, SseRecord};
use crate::{
    inference::{
        e2ee::{decrypt_response, v4::V4SseState, ResponseContext},
        protocol::invalid_response,
    },
    InferenceError,
};
use serde_json::Value;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum OpenAiMode {
    Chat,
    Responses,
    DecryptOnly,
}

pub(crate) struct OpenAiSseStream {
    mode: OpenAiMode,
    first: bool,
    done: bool,
    pub(super) id: Option<String>,
    v4: V4SseState,
}

impl OpenAiSseStream {
    pub(crate) fn new(mode: OpenAiMode) -> Self {
        Self {
            mode,
            first: true,
            done: false,
            id: None,
            v4: V4SseState::default(),
        }
    }

    pub(crate) fn transform<T: SseOutput>(
        &mut self,
        record: Vec<u8>,
        ctx: Option<&ResponseContext>,
    ) -> Result<Option<T>, InferenceError> {
        let is_v4 = ctx.is_some_and(|c| c.v4().is_some());
        if self.done {
            if is_v4 {
                if !record.iter().all(u8::is_ascii_whitespace) {
                    return Err(crate::utils::errors::protocol(
                        "e2ee.decryption_failed",
                        "trailing data after [DONE]",
                    )
                    .into());
                }
                return Ok(None);
            }
            return Ok(T::control(record));
        }
        let frame = SseRecord::parse(&record, &mut self.first)?;
        let event = frame.event;
        let joined = &frame.data;
        if event == Some("error") {
            if is_v4 {
                return Err(crate::utils::errors::protocol(
                    "e2ee.decryption_failed",
                    "unauthenticated SSE error event",
                )
                .into());
            }
            if self.mode != OpenAiMode::DecryptOnly {
                return Err(invalid_response().into());
            }
        }
        if is_v4 {
            let v4_ctx = ctx.and_then(|c| c.v4()).unwrap();
            if frame.data_lines == 0 {
                // Drop unauthenticated keep-alive comments without forwarding them.
                return Ok(None);
            }
            if joined.is_empty() {
                return Err(crate::utils::errors::protocol(
                    "e2ee.decryption_failed",
                    "empty SSE data record",
                )
                .into());
            }
            if joined == "[DONE]" {
                self.v4.on_done()?;
                if self.mode != OpenAiMode::DecryptOnly && self.id.is_none() {
                    return Err(invalid_response().into());
                }
                self.done = true;
                // Hold `[DONE]` until EOF tail validation and receipt registration complete.
                return Ok(None);
            }
            let body: Value = serde_json::from_str(joined).map_err(|_| {
                crate::utils::errors::protocol("e2ee.decryption_failed", "invalid SSE JSON")
            })?;
            if !body.is_object() {
                return Err(crate::utils::errors::protocol(
                    "e2ee.decryption_failed",
                    "expected SSE JSON object",
                )
                .into());
            }
            let Some((body, raw)) = self.v4.transform_event(body, v4_ctx)? else {
                return Ok(None);
            };
            self.observe(&body)?;
            return Ok(Some(T::event(body, |_| format_v4_event(&raw))));
        }
        let mut event_value = None;
        if joined == "[DONE]" {
            if self.mode != OpenAiMode::DecryptOnly && self.id.is_none() {
                return Err(invalid_response().into());
            }
            self.done = true;
        } else if !joined.is_empty() && event != Some("error") {
            let mut body: Value = serde_json::from_str(joined).map_err(|_| invalid_response())?;
            if !body.is_object() {
                return Err(invalid_response().into());
            }
            self.observe(&body)?;
            if let Some(ResponseContext::V3(key)) = ctx {
                if body.get("choices").is_some() {
                    decrypt_response(&mut body, key, true)?;
                    return Ok(Some(T::event(body, |body| {
                        replace_data(frame.lines, frame.data_lines, body)
                    })));
                }
            }
            event_value = Some(body);
        }
        // Preserve the wire representation on plaintext transports.
        let bytes = if ctx.is_some() && frame.payload.len() != record.len() {
            frame.payload.to_vec()
        } else {
            record
        };
        Ok(match event_value {
            Some(body) => Some(T::event(body, |_| bytes)),
            None => T::control(bytes),
        })
    }

    fn observe(&mut self, body: &Value) -> Result<(), InferenceError> {
        if self.mode == OpenAiMode::DecryptOnly {
            return Ok(());
        }
        if body.get("error").is_some() || body["type"] == "error" {
            return Err(invalid_response().into());
        }
        let receipt = if self.mode == OpenAiMode::Chat {
            if body.get("id").is_none() {
                return Ok(());
            }
            body
        } else {
            // Output item IDs are unrelated to the Responses receipt.
            self.done = matches!(
                body["type"].as_str(),
                Some("response.completed" | "response.incomplete" | "response.failed")
            );
            let Some(response) = body.get("response") else {
                return if self.done {
                    Err(invalid_response().into())
                } else {
                    Ok(())
                };
            };
            response
        };
        let id = receipt["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or_else(invalid_response)?;
        if let Some(previous) = self.id.as_deref() {
            if previous != id {
                return Err(invalid_response().into());
            }
        } else {
            self.id = Some(id.to_owned());
        }
        Ok(())
    }

    pub(crate) fn is_terminal(&self) -> bool {
        self.done
    }

    pub(crate) fn finish_decrypt(&self, is_v4: bool) -> Result<(), InferenceError> {
        if is_v4 {
            self.v4.finish()?;
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self, is_v4: bool) -> Result<String, InferenceError> {
        self.finish_decrypt(is_v4)?;
        Ok(self.id.take().ok_or_else(invalid_response)?)
    }
}

fn format_v4_event(raw: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(raw).expect("validated JSON");
    let mut event = String::from("data: ");
    for (line, ending) in super::lines(text) {
        event.push_str(line);
        if !ending.is_empty() {
            event.push_str("\ndata: ");
        }
    }
    event.push_str("\n\n");
    event.into_bytes()
}

fn replace_data(lines: Vec<(&str, &str)>, mut remaining: usize, body: &Value) -> Vec<u8> {
    let mut result = String::new();
    for (line, ending) in lines {
        if field(line).0 != "data" {
            result.push_str(line);
            result.push_str(ending);
        } else {
            remaining -= 1;
            if remaining == 0 {
                result.push_str("data: ");
                result.push_str(&body.to_string());
                result.push_str(ending);
            }
        }
    }
    result.into_bytes()
}
