use nearai_inference_sdk::{
    AmdCpuVerifier, DefaultAmdCpuVerifier, DefaultIntelCpuVerifier, DefaultNvidiaGpuVerifier,
    IntelCpuVerifier, NvidiaGpuVerifier, SnpReportEvidence, VerificationError,
};

#[tokio::test]
async fn rejects_query_and_fragment_before_parsing_verifier_evidence() {
    let evidence = SnpReportEvidence {
        report: vec![],
        cert_chain: vec![],
    };
    let base = "https://proxy.example/prefix";
    for suffix in ["?route=one", "#section", "?", "#"] {
        let url = format!("{base}{suffix}");
        let amd = DefaultAmdCpuVerifier::new(&url);
        let intel = DefaultIntelCpuVerifier::new(&url);
        let nras = DefaultNvidiaGpuVerifier::new(&url);
        let jwks = DefaultNvidiaGpuVerifier::new(base).with_jwks_url(&url);
        for (expected, error) in [
            ("kds_url", amd.verify(&evidence).await.unwrap_err()),
            ("pccs_url", intel.verify("").await.unwrap_err()),
            ("nras_url", nras.verify("").await.unwrap_err()),
            ("jwks_url", jwks.verify("").await.unwrap_err()),
        ] {
            assert_eq!(error.code(), "input.invalid");
            assert!(!error.retryable());
            assert!(matches!(
                error,
                VerificationError::InvalidInput { field, reason }
                    if field == expected && reason == "invalid_url"
            ));
        }
    }
}
