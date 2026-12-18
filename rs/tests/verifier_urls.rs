use nearai_inference_sdk::{
    AmdCpuVerifier, DefaultAmdCpuVerifier, DefaultIntelCpuVerifier, DefaultNvidiaGpuVerifier,
    IntelCpuVerifier, NvidiaGpuVerifier, SnpReportEvidence, VerificationError,
};

#[tokio::test]
async fn rejects_base_url_queries_and_all_fragments_before_parsing_evidence() {
    let evidence = SnpReportEvidence {
        report: vec![],
        cert_chain: vec![],
    };
    let base = "https://proxy.example/prefix";
    for suffix in ["?route=one", "#section", "?", "#", "?route=one#section"] {
        let url = format!("{base}{suffix}");
        let amd = DefaultAmdCpuVerifier::new(&url);
        let intel = DefaultIntelCpuVerifier::new(&url);
        assert_invalid_url("kds_url", amd.verify(&evidence).await.unwrap_err());
        assert_invalid_url("pccs_url", intel.verify("").await.unwrap_err());
        if suffix.contains('#') {
            let nras = DefaultNvidiaGpuVerifier::new(&url);
            let jwks = DefaultNvidiaGpuVerifier::new(base).with_jwks_url(&url);
            assert_invalid_url("nras_url", nras.verify("").await.unwrap_err());
            assert_invalid_url("jwks_url", jwks.verify("").await.unwrap_err());
        }
    }
}

fn assert_invalid_url(expected: &str, error: VerificationError) {
    assert_eq!(error.code(), "input.invalid");
    assert!(!error.retryable());
    assert!(matches!(
        error,
        VerificationError::InvalidInput { field, reason }
            if field == expected && reason == "invalid_url"
    ));
}
