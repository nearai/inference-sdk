use super::*;
use crate::transport::{ordinary_client, Transport};

/// Send Chat Completions directly with a trusted routing key and transport.
#[derive(Clone, Default)]
pub struct ChatCompletionOptions<'a> {
    pub connection: CloudApiOptions,
    /// Select ML-DSA for plaintext Gateway receipts. Encrypted calls infer it from the key.
    pub signing_algo: Option<SigningAlgo>,
    /// Optional routing pin. Required for E2EE.
    pub model_key: Option<ModelKey>,
    pub e2ee: bool,
    pub e2ee_version: E2eeVersion,
    pub model_key_mode: Option<ModelKeyMode>,
    /// When present, inference uses this transport instead of `connection.http_client`.
    pub ohttp_client: Option<OhttpClient>,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

/// Embeddings support v4 with a standard classical key or an ephemeral ML-DSA key pair.
#[derive(Clone, Default)]
pub struct EmbeddingOptions<'a> {
    pub connection: CloudApiOptions,
    /// Select ML-DSA for plaintext Gateway receipts. Encrypted calls infer it from the key.
    pub signing_algo: Option<SigningAlgo>,
    pub model_key: Option<ModelKey>,
    pub e2ee: bool,
    pub ohttp_client: Option<OhttpClient>,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

/// Image generation supports the same E2EE v4 options as embeddings.
pub type ImageGenerationOptions<'a> = EmbeddingOptions<'a>;

/// Responses support a routing pin and OHTTP.
#[derive(Clone, Default)]
pub struct ResponseOptions<'a> {
    pub connection: CloudApiOptions,
    /// Select ML-DSA for plaintext Gateway receipts. Encrypted calls infer it from the key.
    pub signing_algo: Option<SigningAlgo>,
    pub model_key: Option<ModelKey>,
    pub ohttp_client: Option<OhttpClient>,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

/// Messages support OHTTP without model routing.
#[derive(Clone, Default)]
pub struct MessageOptions<'a> {
    pub connection: CloudApiOptions,
    /// Select ML-DSA for plaintext Gateway receipts. Encrypted calls infer it from the key.
    pub signing_algo: Option<SigningAlgo>,
    pub ohttp_client: Option<OhttpClient>,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

/// System One supports a routing pin over ordinary or pinned TLS.
#[derive(Clone, Default)]
pub struct SystemOneOptions<'a> {
    pub connection: CloudApiOptions,
    pub model_key: Option<ModelKey>,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

macro_rules! impl_request_options {
    ($name:ident) => {
        impl $name<'_> {
            pub fn new(api_key: impl Into<Option<String>>) -> Self {
                Self {
                    connection: CloudApiOptions::new(api_key),
                    ..Default::default()
                }
            }

            /// Retain this exchange for [`verify_response`]. Use a fresh receipt for each call.
            pub fn with_receipt<'a>(self, receipt: &'a ResponseReceipt) -> $name<'a> {
                $name {
                    receipt: Some(receipt),
                    ..self
                }
            }
        }
    };
}

impl_request_options!(ChatCompletionOptions);
impl_request_options!(EmbeddingOptions);
impl_request_options!(ResponseOptions);
impl_request_options!(MessageOptions);
impl_request_options!(SystemOneOptions);

impl ChatCompletionOptions<'_> {
    pub(super) fn scope(self) -> Result<Inference, InferenceError> {
        RoutingOptions {
            signing_algo: self.signing_algo,
            model_key: self.model_key,
            ohttp_client: self.ohttp_client,
            e2ee: self.e2ee,
            e2ee_version: self.e2ee_version,
            model_key_mode: self.model_key_mode,
        }
        .scope(self.connection, self.request, self.receipt)
    }
}

impl EmbeddingOptions<'_> {
    pub(super) fn scope(self) -> Result<Inference, InferenceError> {
        RoutingOptions {
            signing_algo: self.signing_algo,
            model_key: self.model_key,
            ohttp_client: self.ohttp_client,
            e2ee: self.e2ee,
            e2ee_version: E2eeVersion::V4,
            ..Default::default()
        }
        .scope(self.connection, self.request, self.receipt)
    }
}

impl ResponseOptions<'_> {
    pub(super) fn scope(self) -> Result<Inference, InferenceError> {
        RoutingOptions {
            signing_algo: self.signing_algo,
            model_key: self.model_key,
            ohttp_client: self.ohttp_client,
            ..Default::default()
        }
        .scope(self.connection, self.request, self.receipt)
    }
}

impl MessageOptions<'_> {
    pub(super) fn scope(self) -> Result<Inference, InferenceError> {
        RoutingOptions {
            signing_algo: self.signing_algo,
            ohttp_client: self.ohttp_client,
            ..Default::default()
        }
        .scope(self.connection, self.request, self.receipt)
    }
}

impl SystemOneOptions<'_> {
    pub(super) fn scope(self) -> Result<Inference, InferenceError> {
        RoutingOptions {
            model_key: self.model_key,
            ..Default::default()
        }
        .scope(self.connection, self.request, self.receipt)
    }
}

#[derive(Default)]
struct RoutingOptions {
    signing_algo: Option<SigningAlgo>,
    model_key: Option<ModelKey>,
    ohttp_client: Option<OhttpClient>,
    e2ee: bool,
    e2ee_version: E2eeVersion,
    model_key_mode: Option<ModelKeyMode>,
}

impl RoutingOptions {
    fn scope(
        self,
        mut connection: CloudApiOptions,
        request: RequestOptions,
        receipt: Option<&ResponseReceipt>,
    ) -> Result<Inference, InferenceError> {
        let base_url = crate::cloud_api::parse_base_url(&connection.base_url)?.to_string();
        let mut model_key = self.model_key;
        let signing_algo = model_key
            .as_ref()
            .map(|key| key.signing_algo)
            .or(self.signing_algo);
        if self.signing_algo.is_some() && signing_algo != self.signing_algo {
            return Err(input("signing_algo", "conflicts with selected model key").into());
        }
        if signing_algo.and_then(SigningAlgo::pq_profile).is_some()
            && (self.e2ee_version != E2eeVersion::V4
                || self.ohttp_client.is_some()
                || self.model_key_mode == Some(ModelKeyMode::Standard))
        {
            return Err(input(
                "signing_algo",
                "ML-DSA requires the Gateway without OHTTP or v3",
            )
            .into());
        }
        let model_key_mode = if let Some(key) = &mut model_key {
            key.key_mode = key.resolve_mode(self.model_key_mode)?;
            key.key_mode
        } else {
            self.model_key_mode
        };
        options::validate_key_mode(self.e2ee, self.e2ee_version, model_key_mode)?;
        if self.e2ee && model_key.is_none() {
            return Err(input("model_key", "E2EE requires an explicit model key").into());
        }
        let model_key = model_key.map(ModelKey::canonical).transpose()?;
        options::apply_auth(&mut connection.headers, connection.api_key.as_deref())?;
        let transport = match (self.ohttp_client, connection.http_client) {
            (Some(ohttp), _) => Transport::Ohttp(ohttp),
            (None, Some(client)) => Transport::Http(client),
            (None, None) => Transport::Http(ordinary_client()?),
        };
        Ok(Inference {
            request,
            receipts: Receipts::standalone(receipt)?,
            options: Arc::new(SendOptions {
                base_url,
                signing_algo,
                headers: connection.headers,
                max_retries: connection.max_retries,
                e2ee: self.e2ee,
                e2ee_version: self.e2ee_version,
                model_key_mode,
                ohttp: matches!(transport, Transport::Ohttp(_)),
                route: Route::Standalone {
                    transport: Box::new(transport),
                    model_key,
                },
            }),
        })
    }
}
