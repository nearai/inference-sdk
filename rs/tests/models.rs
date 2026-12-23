use nearai_inference_sdk::{
    list_model_catalog, list_models, retrieve_model, ApiError, CloudApiOptions, InferenceClient,
    InferenceClientOptions, ModelCatalogParams, RequestOptions,
};
use serde_json::{json, Value};
use wiremock::{
    matchers::{method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

fn base_url(server: &MockServer) -> String {
    format!("{}/v1", server.uri())
}

fn model_list_fixture() -> Value {
    serde_json::from_str(include_str!("../../test-fixtures/model-list.json")).unwrap()
}

fn model_catalog_fixture() -> Value {
    serde_json::from_str(include_str!("../../test-fixtures/model-catalog.json")).unwrap()
}

#[tokio::test]
async fn list_and_retrieve_models_without_preflight() {
    let server = MockServer::start().await;
    let catalog = model_catalog_fixture();
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(include_str!("../../test-fixtures/model-list.json")),
        )
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/model/list"))
        .and(query_param("limit", "1"))
        .and(query_param("offset", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&catalog))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/model/example%2Fmodel"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&catalog["models"][0]))
        .expect(2)
        .mount(&server)
        .await;
    let mut cloud = CloudApiOptions {
        base_url: format!("{}/v1///", server.uri()),
        api_key: Some("test".into()),
        ..Default::default()
    };
    cloud.headers.insert("api-key", "fallback".parse().unwrap());
    cloud.headers.insert("x-tenant", "example".parse().unwrap());
    let client = InferenceClient::with_options(InferenceClientOptions {
        base_url: cloud.base_url.clone(),
        api_key: cloud.api_key.clone(),
        headers: cloud.headers.clone(),
        e2ee: true,
        ..Default::default()
    })
    .unwrap();
    let models = client.list_models().await.unwrap();
    let model = &models.data[0];
    assert_eq!(model.id, "example/model");
    assert_eq!(model.pricing.as_ref().unwrap().prompt, "0.000001");
    assert_eq!(
        model.architecture.as_ref().unwrap().input_modalities,
        ["text"]
    );
    let params = ModelCatalogParams {
        limit: Some(1),
        offset: Some(0),
    };
    let page = client.list_model_catalog(params).await.unwrap();
    let entry = &page.models[0];
    assert_eq!(page.total, 2);
    assert_eq!(entry.model_id, model.id);
    assert!(entry.metadata.attestation_supported);
    assert_eq!(entry.input_cost_per_token.amount, 1000);

    let mut request = RequestOptions::default();
    request
        .headers
        .insert("x-tenant", "inference-only".parse().unwrap());
    let handle = client.with_request_options(request);
    let retrieved = handle.retrieve_model(&model.id).await.unwrap();
    assert_eq!(retrieved.model_id, entry.model_id);
    assert_eq!(retrieved.metadata.context_length, 8192);
    assert_eq!(retrieved.output_cost_per_token.amount, 2000);
    assert_eq!(list_models(&cloud).await.unwrap(), models);
    assert_eq!(list_model_catalog(params, &cloud).await.unwrap(), page);
    assert_eq!(retrieve_model(&model.id, &cloud).await.unwrap(), retrieved);
    assert_eq!(&retrieved, entry);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 6);
    for request in requests {
        assert_eq!(request.headers["authorization"], "Bearer test");
        assert_eq!(request.headers["x-tenant"], "example");
        assert!(!request.headers.contains_key("api-key"));
    }
}

async fn serve(raw: Value) -> (MockServer, CloudApiOptions) {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(raw))
        .mount(&server)
        .await;
    let cloud = CloudApiOptions {
        base_url: base_url(&server),
        ..Default::default()
    };
    (server, cloud)
}

fn assert_path(error: ApiError, expected: &str) {
    assert_eq!(error.code(), "api.invalid_response");
    let ApiError::InvalidResponse { path, .. } = error else {
        unreachable!()
    };
    assert_eq!(path, expected);
}

#[tokio::test]
async fn model_queries_reject_invalid_ids_before_dispatch() {
    let server = MockServer::start().await;
    let options = CloudApiOptions {
        base_url: base_url(&server),
        ..Default::default()
    };
    let client = InferenceClient::with_options(InferenceClientOptions {
        base_url: base_url(&server),
        ..Default::default()
    })
    .unwrap();
    let cases: Value =
        serde_json::from_str(include_str!("../../test-fixtures/cloud-api-inputs.json")).unwrap();
    for invalid in cases["invalid_path_ids"].as_array().unwrap() {
        let id = invalid.as_str().unwrap();
        let reason = if id.is_empty() {
            "missing_model"
        } else {
            "unsupported_value"
        };
        let bare = retrieve_model(id, &options).await.unwrap_err();
        let query = client.retrieve_model(id).await.unwrap_err();
        let check = client.verify_deployment(id).await.unwrap_err();
        for err in [bare.into(), query, check] {
            let nearai_inference_sdk::InferenceError::Api(ApiError::InvalidInput {
                field,
                reason: actual,
                ..
            }) = err
            else {
                panic!("expected an invalid model ID, got {err:?}")
            };
            assert_eq!(field, "model");
            assert_eq!(actual, reason);
        }
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn optional_fields_preserve_unknown_provider_settings() {
    let mut catalog = model_catalog_fixture();
    let entry = &mut catalog["models"][0];
    entry["futureField"] = json!(true);
    entry["cacheReadCostPerToken"] = Value::Null;
    entry["metadata"]["modelIcon"] = Value::Null;
    entry["metadata"]["providerConfig"] = json!({"region":null});
    entry["textPricing"] = json!({"tiers":[]});
    let (_server, cloud) = serve(catalog).await;
    let page = list_model_catalog(Default::default(), &cloud)
        .await
        .unwrap();
    let entry = &page.models[0];
    assert!(entry.cache_read_cost_per_token.is_none());
    assert!(entry.metadata.model_icon.is_none());
    assert_eq!(
        entry
            .metadata
            .provider_config
            .as_ref()
            .unwrap()
            .get("region"),
        Some(&Value::Null)
    );
    assert_eq!(entry.text_pricing.as_ref().unwrap()["tiers"], json!([]));
}

#[tokio::test]
async fn invalid_fields_identify_their_position_in_the_response() {
    let mut list = model_list_fixture();
    let mut extra = list["data"][0].clone();
    extra["id"] = json!("");
    list["data"].as_array_mut().unwrap().push(extra);
    let (_server, cloud) = serve(list).await;
    assert_path(list_models(&cloud).await.unwrap_err(), "data[1].id");

    for (pointer, value, expected) in [
        (
            "/supported_features",
            json!(["tools", null]),
            "data[0].supported_features[1]",
        ),
        (
            "/architecture/inputModalities",
            json!([null]),
            "data[0].architecture.inputModalities[0]",
        ),
    ] {
        let mut list = model_list_fixture();
        *list["data"][0].pointer_mut(pointer).unwrap() = value;
        let (_server, cloud) = serve(list).await;
        assert_path(list_models(&cloud).await.unwrap_err(), expected);
    }
}

async fn assert_invalid_entry(entry: Value, field: &str) {
    let mut page = model_catalog_fixture();
    page["models"][0] = entry.clone();
    let (_server, cloud) = serve(entry).await;
    assert_path(
        retrieve_model("example/model", &cloud).await.unwrap_err(),
        field,
    );
    let (_server, cloud) = serve(page).await;
    assert_path(
        list_model_catalog(Default::default(), &cloud)
            .await
            .unwrap_err(),
        &format!("models[0].{field}"),
    );
}

#[tokio::test]
async fn catalog_and_retrieve_report_the_same_invalid_fields() {
    let entry = || model_catalog_fixture()["models"][0].take();
    let mut empty_id = entry();
    empty_id["modelId"] = json!("");
    assert_invalid_entry(empty_id, "modelId").await;
    let mut aliases = entry();
    aliases["metadata"]["aliases"] = json!([null]);
    assert_invalid_entry(aliases, "metadata.aliases[0]").await;
    let mut incomplete = entry();
    incomplete["inputCostPerToken"] = json!({"amount":1000,"scale":9});
    // Serde locates a missing field at its containing object.
    assert_invalid_entry(incomplete, "inputCostPerToken").await;
    let mut invalid_currency = entry();
    invalid_currency["inputCostPerToken"]["currency"] = json!(false);
    assert_invalid_entry(invalid_currency, "inputCostPerToken.currency").await;
    let mut invalid_pricing = entry();
    invalid_pricing["textPricing"] = json!([]);
    assert_invalid_entry(invalid_pricing, "textPricing").await;
    let mut invalid_provider = entry();
    invalid_provider["metadata"]["providerConfig"] = json!([]);
    assert_invalid_entry(invalid_provider, "metadata.providerConfig").await;
}

#[tokio::test]
async fn list_models_preserves_the_callers_api_key_header() {
    let (server, mut options) = serve(model_list_fixture()).await;
    options.headers.insert("api-key", "custom".parse().unwrap());
    list_models(&options).await.unwrap();
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests[0].headers["api-key"], "custom");
    assert!(!requests[0].headers.contains_key("authorization"));
}
