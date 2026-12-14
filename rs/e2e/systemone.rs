use nearai_inference_sdk::{
    CompletionSignatureKind, InferenceClient, InferenceClientOptions, SigningAlgo,
    SystemOneContent, SystemOneDecisionAnswer as SystemOneAnswer, SystemOneDecisionQuestion,
    SystemOneParams,
};
use serde_json::json;
use std::{error::Error, time::Duration};

#[tokio::test]
#[ignore = "requires NEARAI_BASE_URL, NEARAI_API_KEY and NEARAI_E2E_MODELS"]
async fn verified_systemone_decisions() -> Result<(), Box<dyn Error>> {
    let models = super::select_models(&super::required_env("NEARAI_E2E_MODELS")?, "systemone")?;

    for algo in [SigningAlgo::Ed25519, SigningAlgo::Ecdsa] {
        tokio::time::timeout(Duration::from_secs(180), async {
            let client = InferenceClient::with_options(InferenceClientOptions {
                api_key: Some(super::required_env("NEARAI_API_KEY")?),
                base_url: super::required_env("NEARAI_BASE_URL")?,
                signing_algo: algo,
                max_retries: 2,
                ..Default::default()
            })?;

            let request = systemone_request(&models[0].id);

            let result = client.system_one(&request).await?;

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
            Ok::<_, Box<dyn Error>>(())
        })
        .await??;
    }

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
