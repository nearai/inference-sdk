use super::{verify::CapturedResponse, *};
use crate::{
    client::deployments::tests::empty_session,
    deployment::Session,
    inference::{protocol::invalid_response, Endpoint},
    ApiError, ApiResource, ApiTransportReason, InferenceError,
};
use bytes::Bytes;
use futures_util::{FutureExt, StreamExt};
use std::{sync::Arc, time::Duration};
use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn model_receipt_polling_respects_server_limits_and_its_own_budget() {
    let server = MockServer::start().await;
    let api = crate::cloud_api::CloudApiClient::with_base_url(None, &server.uri())
        .unwrap()
        .with_retries(8);
    for (id, status, wait, calls) in [
        ("pending", 200, "0", 3),
        ("busy", 429, "0", 3),
        ("wait", 429, "121", 1),
    ] {
        Mock::given(path(format!("/signature/{id}")))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("Retry-After", wait)
                    .set_body_json(serde_json::json!({"status":"unavailable"})),
            )
            .expect(calls)
            .mount(&server)
            .await;
        let error = api
            .fetch_model_receipt(id, crate::SigningAlgo::MlDsa65, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "api.completion_signature_unavailable");
    }
}

#[tokio::test]
async fn client_receipt_keeps_its_session_until_lookup_reaches_a_terminal_result() {
    let server = MockServer::start().await;
    Mock::given(path("/signature/receipt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "error_code": "NOT_READY", "message": "signature unavailable"
        })))
        .with_priority(1)
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/signature/receipt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "text": "signed", "signature": "aa", "signing_address": "22".repeat(20),
            "signing_algo": "ecdsa", "signature_kind": "gateway"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let session = Arc::new(Session {
        api: crate::cloud_api::CloudApiClient::with_base_url(None, &server.uri()).unwrap(),
        ..empty_session()
    });
    let retained = Arc::downgrade(&session);
    let records = Receipts::new(Duration::from_secs(60));
    let record = records.reserve("receipt", 0).unwrap().unwrap();
    record.finish(Ok(CapturedResponse {
        response: Bytes::from_static(b"response"),
        binding: ReceiptBinding {
            signing_algo: None,
            context: None,
            request: vec![1],
            session: Some(session),
            model_key: None,
            policy: SignerPolicy::GatewayOrModel,
        },
    }));

    assert_eq!(
        records.verify("receipt").await.unwrap_err().code(),
        "api.completion_signature_unavailable"
    );
    assert!(retained.upgrade().is_some());
    for _ in 0..2 {
        assert_eq!(
            records.verify("receipt").await.unwrap_err().code(),
            "signature.signer_mismatch"
        );
        assert!(retained.upgrade().is_none());
    }
    server.verify().await;
}

#[tokio::test(start_paused = true)]
async fn active_stream_has_no_expiry_and_idle_cache_releases_finished_records() {
    let ttl = Duration::from_secs(10);
    let receipts = Receipts::new(ttl);
    let record = receipts.reserve("id", 0).unwrap().unwrap();
    tokio::time::advance(ttl * 2).await;
    assert!(matches!(
        receipts.reserve("id", 0),
        Err(ApiError::DuplicateCompletionId)
    ));
    record.finish(Err(invalid_response().into()));
    let released = Arc::downgrade(&record);
    drop(record);
    tokio::task::yield_now().await;
    tokio::time::advance(ttl / 2).await;
    assert_eq!(
        receipts.verify("id").await.unwrap_err().code(),
        "api.invalid_response"
    );
    tokio::time::advance(ttl).await;
    tokio::task::yield_now().await;
    assert!(released.upgrade().is_none());
    assert!(receipts.reserve("id", 0).unwrap().is_some());
}

#[tokio::test]
async fn transport_failure_after_done_withholds_the_terminal_event_and_fails_the_receipt() {
    let receipt = ResponseReceipt::new();
    let capture = ResponseCapture {
        header_id: None,
        receipts: Receipts::standalone(Some(&receipt)).unwrap(),
        binding: ReceiptBinding {
            signing_algo: None,
            context: None,
            request: vec![],
            session: None,
            model_key: None,
            policy: SignerPolicy::GatewayOrModel,
        },
        endpoint: Endpoint::Chat,
        enc_ctx: None,
        generation: 0,
    };
    let source = futures_util::stream::iter([
        Ok(Bytes::from_static(
            b"data: {\"id\":\"id\"}\n\ndata: [DONE]\n\n",
        )),
        Err(ApiError::Transport {
            resource: ApiResource::Ohttp,
            reason: ApiTransportReason::ResponseBody,
        }
        .into()),
    ]);
    let mut stream = Box::pin(capture.records::<Bytes>(Box::pin(source)));
    stream.next().await.unwrap().unwrap();
    let gateway = crate::golden::tests::gateway("gateway");
    let signature = CompletionSignature {
        kind: CompletionSignatureKind::Gateway,
        signer: gateway.evidence.signer.clone(),
        signed_text: String::new(),
        signature: String::new(),
    };
    let mut waiter = Box::pin(verify_response(
        &receipt,
        VerifyResponseOptions {
            signature: SignatureSource::Offline(&signature),
            gateway: &gateway,
            models: &[],
        },
    ));
    assert!(futures_util::poll!(&mut waiter).is_pending());
    let failure = stream.next().await.unwrap().unwrap_err();
    for error in [failure, waiter.now_or_never().unwrap().unwrap_err()] {
        assert!(matches!(
            error,
            InferenceError::Api(ApiError::Transport {
                resource: ApiResource::Ohttp,
                reason: ApiTransportReason::ResponseBody,
            })
        ));
    }
}
