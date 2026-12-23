//! Chat fields encrypted individually by E2EE v3.
use super::*;

fn fields(
    target: &mut Value,
    names: &[&str],
    transform: &impl Fn(&str) -> Result<String, VerificationError>,
) -> Result<(), VerificationError> {
    for name in names {
        if let Some(value) = target.get_mut(*name) {
            if let Some(text) = value.as_str() {
                *value = Value::String(transform(text)?);
            } else if !value.is_null() {
                return Err(protocol(
                    "e2ee.decryption_failed",
                    "expected an encrypted string",
                ));
            }
        }
    }
    Ok(())
}

fn response_object(value: &Value) -> Result<(), VerificationError> {
    if value.is_null() || value.is_object() {
        Ok(())
    } else {
        Err(protocol(
            "e2ee.decryption_failed",
            "expected a response object",
        ))
    }
}

fn response_objects(value: Option<&mut Value>) -> Result<&mut [Value], VerificationError> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(&mut []);
    };
    let entries = value
        .as_array_mut()
        .ok_or_else(|| protocol("e2ee.decryption_failed", "expected a response array"))?;
    if entries.iter().any(|v| !v.is_object()) {
        return Err(protocol(
            "e2ee.decryption_failed",
            "expected a response object",
        ));
    }
    Ok(entries)
}

fn objects(value: Option<&mut Value>) -> impl Iterator<Item = &mut Value> {
    value
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter(|v| v.is_object())
}

fn encrypt_fields(
    target: &mut Value,
    names: &[&str],
    model: &E2eeModelKey,
    aad: &[u8],
    path: &str,
) -> Result<(), InferenceError> {
    for name in names {
        let Some(value) = target.get_mut(*name).filter(|v| !v.is_null()) else {
            continue;
        };
        let label = format!("{path}.{name}");
        let serialized;
        let plaintext = if *name == "content" && value.is_array() {
            serialized = value.to_string();
            &serialized
        } else {
            value
                .as_str()
                .ok_or_else(|| crate::utils::errors::input(&label, "unsupported_value"))?
        };
        *value = Value::String(encrypt_with_aad(plaintext, model, &field_aad(aad, &label))?);
    }
    Ok(())
}

pub(super) fn encrypt_request(
    body: &mut Value,
    model: &E2eeModelKey,
    aad: &[u8],
) -> Result<(), InferenceError> {
    let transform = |s: &str, field: &str| encrypt_with_aad(s, model, &field_aad(aad, field));
    for message in objects(body.get_mut("messages")) {
        encrypt_fields(
            message,
            &[
                "content",
                "reasoning_content",
                "reasoning",
                "name",
                "refusal",
            ],
            model,
            aad,
            "messages[]",
        )?;
        if let Some(audio) = message.get_mut("audio") {
            encrypt_fields(audio, &["data"], model, aad, "messages[].audio")?;
        }
        for call in objects(message.get_mut("tool_calls")) {
            if let Some(f) = call.get_mut("function") {
                encrypt_fields(
                    f,
                    &["name", "arguments"],
                    model,
                    aad,
                    "messages[].tool_calls[].function",
                )?;
            }
        }
        if let Some(f) = message.get_mut("function_call") {
            encrypt_fields(
                f,
                &["name", "arguments"],
                model,
                aad,
                "messages[].function_call",
            )?;
        }
    }
    for tool in objects(body.get_mut("tools")) {
        if let Some(f) = tool.get_mut("function") {
            encrypt_fields(f, &["name", "description"], model, aad, "tools[].function")?;
            if let Some(parameters) = f.get_mut("parameters") {
                *parameters = Value::String(transform(
                    &parameters.to_string(),
                    "tools[].function.parameters",
                )?);
            }
        }
    }
    if let Some(f) = body
        .get_mut("tool_choice")
        .and_then(|v| v.get_mut("function"))
    {
        encrypt_fields(f, &["name"], model, aad, "tool_choice.function")?;
    }
    if let Some(f) = body.get_mut("function_call") {
        encrypt_fields(f, &["name"], model, aad, "function_call")?;
    }
    Ok(())
}

pub(crate) fn decrypt_response(
    body: &mut Value,
    key: &ResponseKey,
    streaming: bool,
) -> Result<(), VerificationError> {
    let transform = |s: &str| key.decrypt(s);
    for choice in response_objects(body.get_mut("choices"))? {
        if let Some(message) = choice.get_mut(if streaming { "delta" } else { "message" }) {
            response_object(message)?;
            fields(
                message,
                &["reasoning_content", "reasoning", "refusal"],
                &transform,
            )?;
            if let Some(parts) = message.get_mut("content").and_then(Value::as_array_mut) {
                for part in parts {
                    if !part.is_object() {
                        return Err(protocol(
                            "e2ee.decryption_failed",
                            "expected a content part object",
                        ));
                    }
                    fields(part, &["text"], &transform)?;
                }
            } else {
                fields(message, &["content"], &transform)?;
            }
            if let Some(audio) = message.get_mut("audio") {
                response_object(audio)?;
                fields(audio, &["data"], &transform)?;
            }
            for call in response_objects(message.get_mut("tool_calls"))? {
                if let Some(f) = call.get_mut("function") {
                    response_object(f)?;
                    fields(f, &["name", "arguments"], &transform)?;
                }
            }
            if let Some(f) = message.get_mut("function_call") {
                response_object(f)?;
                fields(f, &["name", "arguments"], &transform)?;
            }
            if streaming {
                if let Some(f) = message.get_mut("nearai_tool_result") {
                    response_object(f)?;
                    fields(f, &["output"], &transform)?;
                }
            }
        }
        if let Some(logprobs) = choice.get_mut("logprobs") {
            response_object(logprobs)?;
            for name in ["content", "refusal"] {
                decrypt_logprobs(logprobs.get_mut(name), key)?;
            }
        }
    }
    Ok(())
}

fn decrypt_logprobs(value: Option<&mut Value>, key: &ResponseKey) -> Result<(), VerificationError> {
    for entry in response_objects(value)? {
        fields(entry, &["token"], &|s| key.decrypt(s))?;
        if let Some(raw) = entry.get_mut("bytes") {
            if let Some(text) = raw.as_str() {
                *raw = serde_json::from_str(&key.decrypt(text)?)
                    .map_err(|_| protocol("e2ee.decryption_failed", "invalid logprob bytes"))?;
            } else if !raw.is_null() {
                return Err(protocol(
                    "e2ee.decryption_failed",
                    "expected encrypted logprob bytes",
                ));
            }
        }
        decrypt_logprobs(entry.get_mut("top_logprobs"), key)?;
    }
    Ok(())
}
