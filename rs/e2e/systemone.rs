use nearai_inference_sdk::{
    CompletionSignatureKind, InferenceClient, InferenceClientOptions, SigningAlgo,
    SystemOneContent, SystemOneDecisionAnswer as SystemOneAnswer, SystemOneDecisionQuestion,
    SystemOneParams,
};
use serde_json::json;
use std::error::Error;

pub(super) async fn verify_systemone(model: &str, algo: SigningAlgo) -> Result<(), Box<dyn Error>> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(super::required_env("NEARAI_API_KEY")?),
        base_url: super::required_env("NEARAI_BASE_URL")?,
        signing_algo: algo,
        max_retries: 2,
        ..Default::default()
    })?;

    let request = systemone_request(model);

    let result = client.system_one(&request).await?;

    assert!(!result.decision_id.is_empty());
    let receipt =
        super::integrated::verify_receipt_with_retry(&client, &result.decision_id).await?;

    assert_eq!(receipt.id, result.decision_id);
    assert!(!result.model.is_empty());
    if let SystemOneAnswer::Choice { choice, .. } = &result.answers["team"] {
        assert!(["billing", "support"].contains(&choice.as_str()));
    }
    assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
    assert_eq!(receipt.signature.signer.signing_algo, algo);
    match receipt.attestation {
        nearai_inference_sdk::VerifiedCompletionAttestation::Gateway(attestation) => {
            assert!(matches!(
                attestation.tls_binding,
                nearai_inference_sdk::GatewayTlsBinding::Attested { .. }
            ));
        }
        _ => unreachable!(),
    }
    assert!(matches!(
        result.answers["billing"],
        SystemOneAnswer::Noul { .. }
    ));
    assert!(matches!(
        result.answers["team"],
        SystemOneAnswer::Choice { .. }
    ));
    assert!(matches!(
        result.answers["urgency"],
        SystemOneAnswer::Score { .. }
    ));

    println!("{algo}: verified System One Gateway receipt");
    Ok(())
}

fn systemone_request(model: &str) -> SystemOneParams {
    SystemOneParams {
        model: model.into(),
        state: SystemOneContent::Object(
            [(
                "message".into(),
                json!("I was charged twice for my subscription. Please help."),
            )]
            .into_iter()
            .collect(),
        ),
        questions: [
            (
                "billing".into(),
                SystemOneDecisionQuestion::Noul {
                    instructions: "Is this about billing?".into(),
                    criteria: None,
                },
            ),
            (
                "team".into(),
                SystemOneDecisionQuestion::Choice {
                    instructions: "Which team should handle this?".into(),
                    criteria: [
                        ("billing".into(), Some("Payments and subscriptions".into())),
                        ("support".into(), Some("Technical issues".into())),
                    ]
                    .into(),
                },
            ),
            (
                "urgency".into(),
                SystemOneDecisionQuestion::Score {
                    instructions: "How urgent is this request?".into(),
                    criteria: vec![
                        "Routine".into(),
                        "Needs prompt attention".into(),
                        "Critical".into(),
                    ],
                },
            ),
        ]
        .into(),
        assets: None,
    }
}
