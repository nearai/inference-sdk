// mod golden_measurements;
mod embeddings;
mod images;
mod integrated;
mod messages;
mod responses;
mod systemone;

use nearai_inference_sdk::{
    CompletionSignatureKind, DefaultAmdCpuVerifier, ModelVerificationOptions, SigningAlgo,
    SigningIdentity,
};
use serde::Deserialize;
use serde_json::Value;
use std::{env, error::Error, io, sync::Arc};

#[derive(Clone, Deserialize)]
struct ReceiptMode {
    id: String,
    signing_algo: SigningAlgo,
    ohttp: bool,
    #[serde(default)]
    amd: bool,
}

#[derive(Clone, Deserialize)]
struct ChatMode {
    #[serde(flatten)]
    receipt: ReceiptMode,
    e2ee: bool,
    version: Option<u8>,
    model_key_mode: Option<String>,
    verify_first: bool,
}

impl ChatMode {
    fn is_pq(&self) -> bool {
        matches!(
            self.receipt.signing_algo,
            SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87
        )
    }
}

/*
#[derive(Deserialize)]
struct GoldenMeasurementsCase {
    base_url: String,
    model: String,
}
*/

#[derive(Clone, Deserialize)]
struct EmbeddingMode {
    id: String,
    signing_algo: SigningAlgo,
    e2ee: bool,
    signature_kind: CompletionSignatureKind,
}

#[derive(Deserialize)]
struct LiveCases {
    // golden_measurements: GoldenMeasurementsCase,
    chat: Vec<ChatMode>,
    amd_kds_url: String,
    receipts: Vec<ReceiptMode>,
    embeddings: Vec<EmbeddingMode>,
    pq_messages: Vec<ReceiptMode>,
    systemone: Vec<SigningAlgo>,
}

fn cases() -> LiveCases {
    serde_json::from_str(include_str!("../../e2e/live-cases.json")).unwrap()
}

#[derive(Clone, Deserialize)]
struct LiveModel {
    id: String,
    provider: String,
    endpoint: String,
    #[serde(default)]
    ephemeral: bool,
    #[serde(default)]
    pq: bool,
    #[serde(default)]
    amd: bool,
}

impl LiveModel {
    fn test_name(&self) -> String {
        if self.amd {
            format!("amd/{}", self.id)
        } else {
            self.id.clone()
        }
    }

    fn model_verification(&self, kds_url: &str) -> ModelVerificationOptions {
        let mut options = ModelVerificationOptions::default();
        if self.amd {
            options.cpu.amd = Some(Arc::new(DefaultAmdCpuVerifier::new(kds_url)));
        }
        options
    }
}

fn same_signer(left: &SigningIdentity, right: &SigningIdentity) -> bool {
    left.signing_algo == right.signing_algo
        && left
            .signing_address
            .to_ascii_lowercase()
            .trim_start_matches("0x")
            == right
                .signing_address
                .to_ascii_lowercase()
                .trim_start_matches("0x")
}

fn select_models(json: &str, endpoint: &str) -> io::Result<Vec<LiveModel>> {
    let models: Vec<LiveModel> = serde_json::from_str(json)?;
    let models: Vec<_> = models
        .into_iter()
        .filter(|model| model.endpoint == endpoint)
        .collect();
    if models.is_empty() {
        return Err(io::Error::other(format!(
            "No models selected for {endpoint}"
        )));
    }
    Ok(models)
}

fn selects_models_by_endpoint() {
    let json = r#"[
        {"id":"near/chat","provider":"near","endpoint":"chat"},
        {"id":"typesafe/decision","provider":"external","endpoint":"systemone"},
        {"id":"anthropic/text","provider":"external","endpoint":"messages"}
    ]"#;
    for (endpoint, id) in [
        ("chat", "near/chat"),
        ("systemone", "typesafe/decision"),
        ("messages", "anthropic/text"),
    ] {
        let models = select_models(json, endpoint).unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, id);
    }
}

fn checked_completion_id(completion: &Value) -> Result<String, Box<dyn Error>> {
    let content = completion["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or_default();
    assert_eq!(
        completion["choices"][0]["finish_reason"].as_str(),
        Some("stop")
    );
    assert!(
        !content.trim().is_empty(),
        "Expected non-empty Chat content"
    );
    completion_id(completion)
}

fn chat_chunks_id(chunks: Vec<Value>) -> Result<String, Box<dyn Error>> {
    let mut id = None;
    let mut content = String::new();
    let mut finish_reason = None;
    for chunk in chunks {
        let chunk_id = completion_id(&chunk)?;
        if let Some(id) = &id {
            assert_eq!(id, &chunk_id);
        } else {
            id = Some(chunk_id);
        }
        content.push_str(
            chunk["choices"][0]["delta"]["content"]
                .as_str()
                .unwrap_or_default(),
        );
        if let Some(reason) = chunk["choices"][0]["finish_reason"].as_str() {
            finish_reason = Some(reason.to_owned());
        }
    }
    assert_eq!(
        finish_reason.as_deref(),
        Some("stop"),
        "SSE must complete without truncation"
    );
    assert!(
        !content.trim().is_empty(),
        "Expected non-empty Chat content"
    );
    id.ok_or_else(|| io::Error::other("SSE has no completion ID").into())
}

fn completion_id(value: &Value) -> Result<String, Box<dyn Error>> {
    value["id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("Chat has no completion ID").into())
}

fn required_env(name: &str) -> Result<String, io::Error> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| io::Error::other(format!("{name} is required for live E2E tests")))
}

fn live_test<F>(name: String, run: impl FnOnce() -> F + Send + 'static) -> libtest_mimic::Trial
where
    F: std::future::Future<Output = Result<(), Box<dyn Error>>>,
{
    libtest_mimic::Trial::test(name, move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(180), run()).await?
            })
            .map_err(|error| error.to_string().into())
    })
    .with_ignored_flag(true)
}

fn main() -> io::Result<()> {
    use libtest_mimic::{Arguments, Trial};
    use nearai_inference_sdk::E2eeVersion;
    let args = Arguments::from_args();
    let mut trials = vec![
        Trial::test("selects_models_by_endpoint", || {
            selects_models_by_endpoint();
            Ok(())
        }),
        Trial::test("receipt_retry", || {
            integrated::receipt_retry();
            Ok(())
        }),
    ];
    let catalog = match required_env("NEARAI_E2E_MODELS") {
        Ok(catalog) => catalog,
        Err(error) if !args.list && (args.ignored || args.include_ignored) => return Err(error),
        Err(_) => {
            let manifest: Vec<Value> =
                serde_json::from_str(include_str!("../../e2e/models.json")).unwrap();
            let mut models = Vec::new();
            for model in manifest {
                for endpoint in model["endpoints"].as_array().unwrap() {
                    models.push(serde_json::json!({
                        "id": model["id"],
                        "provider": model["provider"],
                        "endpoint": endpoint,
                        "ephemeral": model["ephemeral"].as_bool().unwrap_or(false),
                        "pq": model["pq"].as_bool().unwrap_or(false),
                        "amd": model["amd"].as_bool().unwrap_or(false),
                    }));
                }
            }
            serde_json::to_string(&models).unwrap()
        }
    };
    let cases = cases();
    let chat = select_models(&catalog, "chat")?;

    /*
    let golden = cases.golden_measurements;
    if args.list
        || env::var("NEARAI_BASE_URL").is_ok_and(|url| url.trim_end_matches('/') == golden.base_url)
    {
        let model = golden.model;
        trials.push(live_test(format!("golden/{model}"), move || async move {
            golden_measurements::verify(&model).await
        }));
    }
    */

    for model in select_models(&catalog, "embeddings")? {
        for mode in &cases.embeddings {
            let id = model.id.clone();
            let mode = mode.clone();
            trials.push(live_test(
                format!("embeddings/{}/{id}", mode.id),
                move || async move { embeddings::verify(&id, &mode).await },
            ));
        }
    }

    for model in select_models(&catalog, "images")? {
        trials.push(live_test(
            format!("images/{}", model.id),
            move || async move { images::verify(&model.id).await },
        ));
    }

    for mode in cases.chat {
        let version = match mode.version {
            Some(3) => E2eeVersion::V3,
            Some(4) => E2eeVersion::V4,
            Some(v) => panic!("unknown E2EE version {v}"),
            None => {
                let default = nearai_inference_sdk::InferenceClientOptions::default().e2ee_version;
                assert_eq!(default, E2eeVersion::V4);
                default
            }
        };
        let selected: Vec<_> = chat
            .iter()
            .filter(|m| !m.amd || mode.receipt.amd)
            .filter(|m| !(mode.e2ee || mode.receipt.ohttp) || m.provider == "near")
            .filter(|m| mode.model_key_mode.is_none() || m.ephemeral)
            .filter(|m| !mode.is_pq() || (m.provider == "near" && m.pq))
            .collect();
        if selected.is_empty() {
            return Err(io::Error::other(format!(
                "No models selected for {}",
                mode.receipt.id
            )));
        }
        for (index, model) in selected.into_iter().enumerate() {
            let model = model.clone();
            let mode = mode.clone();
            let kds_url = cases.amd_kds_url.clone();

            trials.push(live_test(
                format!("chat/{}/{}", mode.receipt.id, model.test_name()),
                move || async move {
                    integrated::verify_chat(&model, &mode, version, index == 0, &kds_url).await
                },
            ));
        }
    }
    for endpoint in ["responses", "messages"] {
        for model in select_models(&catalog, endpoint)? {
            let modes = if endpoint == "messages" && model.provider == "near" {
                &cases.pq_messages
            } else {
                &cases.receipts
            };

            for mode in modes {
                if model.amd && !mode.amd {
                    continue;
                }
                let (algo, ohttp) = (mode.signing_algo, mode.ohttp);
                let model = model.clone();
                let kds_url = cases.amd_kds_url.clone();
                trials.push(live_test(
                    format!("{endpoint}/{}/{}", mode.id, model.test_name()),
                    move || async move {
                        if endpoint == "messages" {
                            messages::verify_messages(&model.id, algo, ohttp).await
                        } else {
                            responses::verify_responses(&model, algo, ohttp, &kds_url).await
                        }
                    },
                ));
            }
        }
    }
    for model in select_models(&catalog, "systemone")? {
        for &algo in &cases.systemone {
            let id = model.id.clone();
            trials.push(live_test(
                format!("systemone/{algo}/{id}"),
                move || async move { systemone::verify_systemone(&id, algo).await },
            ));
        }
    }
    libtest_mimic::run(&args, trials).exit();
}
