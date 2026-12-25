use nearai_inference_sdk::{
    prepare_e2ee_chat_request, prepare_e2ee_chat_request_with_version, prepare_e2ee_v4_request,
    E2eeVersion, ModelKey, XWingKey,
};
use serde_json::{json, Value};

#[test]
fn standalone_v4_binds_both_model_keys_and_retains_receipt_inputs() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../test-fixtures/pq-interop.json")).unwrap();

    for case in cases {
        let request = |path| {
            reqwest::Client::new()
                .post(format!("https://example.test/v1/{path}"))
                .header("x-client-pub-key", "stale")
                .json(&json!({ "model": case["model"] }))
                .build()
                .unwrap()
        };
        let mut signing = ModelKey {
            key_mode: None,
            xwing: None,
            signing_algo: serde_json::from_value(case["algorithm"].clone()).unwrap(),
            public_key: case["signing_key"].as_str().unwrap().to_owned(),
        };
        assert!(prepare_e2ee_chat_request(request("chat/completions"), &signing).is_err());
        signing.xwing = Some(XWingKey {
            model: case["model"].as_str().unwrap().to_owned(),
            public_key: case["public_key"].as_str().unwrap().to_owned(),
        });
        let keys = &signing;

        let chat = prepare_e2ee_chat_request(request("chat/completions"), keys).unwrap();
        let headers = chat.request.headers();
        let (path, nonce) = chat.response_context().unwrap();

        assert_eq!(path, "/v1/chat/completions");
        assert_eq!(headers["x-model-pub-key"], case["pin"].as_str().unwrap());
        assert_eq!(headers["x-key-mode"], "ephemeral");
        assert!(!headers.contains_key("x-client-pub-key"));
        assert!(chat
            .decrypt_json(case["response"].as_str().unwrap().as_bytes())
            .is_err());

        let embeddings = prepare_e2ee_v4_request(request("embeddings"), keys, None).unwrap();
        let (path, other_nonce) = embeddings.response_context().unwrap();

        assert_eq!(path, "/v1/embeddings");
        assert_ne!(nonce, other_nonce);

        let old = prepare_e2ee_chat_request_with_version(
            request("chat/completions"),
            keys,
            E2eeVersion::V3,
        );
        assert!(old.is_err());
        signing.xwing.as_mut().unwrap().public_key = signing.public_key.clone();
        assert!(prepare_e2ee_chat_request(request("chat/completions"), &signing).is_err());
    }
}
