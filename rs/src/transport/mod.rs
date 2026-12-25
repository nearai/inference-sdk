//! HTTP connections, request attempts and streaming responses.
mod ohttp;
mod pinned_tls;
pub(crate) mod retry;
pub(crate) mod sse;

pub use ohttp::{create_ohttp_client, OhttpClient};
pub use pinned_tls::create_pinned_tls_client;
pub(crate) use pinned_tls::monitored_client;

#[derive(Clone)]
pub(crate) enum Transport {
    Http(reqwest::Client),
    Ohttp(OhttpClient),
}

pub(crate) fn ordinary_client() -> Result<reqwest::Client, crate::InferenceError> {
    reqwest::Client::builder()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| crate::utils::errors::input("client", "invalid HTTP configuration").into())
}
