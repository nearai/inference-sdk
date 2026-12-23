use super::{SseOutput, SseRecord};
use crate::{inference::protocol::invalid_response, InferenceError};
use serde_json::Value;

pub(crate) struct AnthropicSseStream {
    first: bool,
    done: bool,
    pub(super) id: Option<String>,
}

impl AnthropicSseStream {
    pub(super) fn new() -> Self {
        Self {
            first: true,
            done: false,
            id: None,
        }
    }

    pub(super) fn transform<T: SseOutput>(
        &mut self,
        record: Vec<u8>,
    ) -> Result<Option<T>, InferenceError> {
        if self.done {
            return Ok(T::control(record));
        }
        let frame = SseRecord::parse(&record, &mut self.first)?;
        if !frame.lines.last().is_some_and(|(line, _)| line.is_empty())
            || frame.event == Some("error")
        {
            return Err(invalid_response().into());
        }
        if frame.data.is_empty() {
            return Ok(T::control(record));
        }
        let body: Value = serde_json::from_str(&frame.data).map_err(|_| invalid_response())?;
        let kind = body["type"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid_response)?;
        if frame.event.is_some_and(|name| name != kind) {
            return Err(invalid_response().into());
        }
        match kind {
            "error" => return Err(invalid_response().into()),
            "ping" => return Ok(T::control(record)),
            "message_start" => {
                if self.id.is_some() {
                    return Err(invalid_response().into());
                }
                let id = body["message"]["id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .ok_or_else(invalid_response)?;
                self.id = Some(id.to_owned());
            }
            "message_stop" => self.done = true,
            _ => {}
        }
        Ok(Some(T::event(body, |_| record)))
    }

    pub(super) fn is_terminal(&self) -> bool {
        self.done
    }

    pub(super) fn finish(&mut self) -> Result<String, InferenceError> {
        if !self.done {
            return Err(invalid_response().into());
        }
        Ok(self.id.take().ok_or_else(invalid_response)?)
    }
}
