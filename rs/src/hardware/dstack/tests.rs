use super::super::snp::{Collateral, CollateralPaths};
use super::*;

const TURIN: &[u8] = include_bytes!("../../../../test-fixtures/turin.scale");
const MILAN: &[u8] = include_bytes!("../../../../test-fixtures/milan.scale");
const MEASUREMENTS: &str = include_str!("../../../../test-fixtures/snp-measurements.json");

#[test]
fn extracts_milan_v3_in_both_envelopes_before_builtin_verifier_rejects_it() {
    let scale = Evidence::decode_envelope(MILAN).unwrap();
    let Platform::Snp(raw) = &scale.platform else {
        panic!("expected SNP")
    };
    let v1 = Envelope {
        version: 1,
        platform: Platform::Snp(Snp {
            report: raw.report.clone(),
            cert_chain: raw.cert_chain.clone(),
            mr_config: raw.mr_config.clone(),
        }),
        stack: Stack::Dstack {
            report_data: scale.report_data.to_vec(),
            runtime_events: vec![],
            _config: String::new(),
        },
    };
    let v1 = rmp_serde::to_vec_named(&v1).unwrap();
    for bytes in [MILAN, &v1] {
        let evidence = Evidence::decode(&hex::encode(bytes)).unwrap();
        let Prepared::SevSnp(snp) = evidence.prepare().unwrap() else {
            panic!("expected SNP")
        };
        assert_eq!(snp.report, raw.report);
        assert_eq!(snp.cert_chain, raw.cert_chain);
        assert_eq!(
            snp.collateral_paths().err().unwrap().to_string(),
            "expected SNP report v5"
        );
    }
}

#[test]
fn verifies_turin_v5_with_embedded_and_detached_certificates() {
    const NOW: u64 = 1_797_292_800; // 2026-12-15
    let evidence = Evidence::decode(&hex::encode(TURIN)).unwrap();
    let Prepared::SevSnp(mut snp) = evidence.prepare().unwrap() else {
        panic!("expected SNP")
    };
    let ask = include_bytes!("../../../../test-fixtures/turin-ask.der");
    let vcek = include_bytes!("../../../../test-fixtures/turin-vcek.pem");
    let crl = include_bytes!("../../../../test-fixtures/turin.crl");
    let supplied = || Collateral {
        crl,
        chain: None,
        vcek: None,
    };
    snp.cert_chain = vec![ask.to_vec(), vcek.to_vec()];
    let verified = snp.verify_report(supplied(), NOW).unwrap();
    let expected: serde_json::Value = serde_json::from_str(MEASUREMENTS).unwrap();
    let turin = &expected["turin"];
    assert_eq!(hex::encode(verified.report_data), turin["report_data"]);
    assert_eq!(hex::encode(verified.host_data), turin["host_data"]);
    assert_eq!(hex::encode(verified.measurement), turin["measurement"]);
    assert_eq!(verified.report_data, evidence.report_data);
    assert!(snp.verify_report(supplied(), NOW + 90 * 86400).is_err());
    let mut bad_crl = crl.to_vec();
    *bad_crl.last_mut().unwrap() ^= 1;
    assert!(snp
        .verify_report(
            Collateral {
                crl: &bad_crl,
                ..supplied()
            },
            NOW
        )
        .is_err());

    snp.cert_chain.clear();
    let der = super::super::certificate::cert_der(vcek).unwrap();
    let detached = || Collateral {
        crl,
        chain: Some(ask),
        vcek: Some(&der),
    };
    assert_eq!(
        snp.verify_report(detached(), NOW).unwrap().report_data,
        evidence.report_data
    );
    snp.report[0x2a0] ^= 1;
    assert!(snp.verify_report(detached(), NOW).is_err());
}

#[test]
fn rejects_trailing_and_unknown_envelopes() {
    let mut trailing = MILAN.to_vec();
    trailing.push(0);
    for raw in [trailing, vec![0, 2], vec![0xff]] {
        assert!(Evidence::decode(&hex::encode(raw)).is_err());
    }
}

#[test]
fn verifies_messagepack_v2_runtime_events_against_the_signed_rtmr() {
    let event = Event {
        event: "system-ready".into(),
        payload: vec![],
        version: Some(2),
    };
    let canonical = br#"{"name":"system-ready","payload":"","type":134217729}"#;
    let digest = Sha384::digest(canonical);
    let replay = Sha384::new()
        .chain_update([0; 48])
        .chain_update(digest)
        .finalize();
    let mut mr = [0; 48];
    mr[0] = 1;
    mr[1..33].copy_from_slice(&Sha256::digest(b"{}"));
    let wire = Envelope {
        version: 1,
        platform: Platform::Tdx(Tdx {
            quote: vec![0xaa],
            event_log: vec![PlatformEvent {
                _imr: 3,
                event_type: RUNTIME_EVENT,
                digest: digest.to_vec(),
                event: "system-ready".into(),
                event_payload: vec![],
                version: Some(2),
                preimage: Some(hex::encode(canonical)),
            }],
        }),
        stack: Stack::Dstack {
            report_data: vec![0x11; 64],
            runtime_events: vec![event],
            _config: String::new(),
        },
    };
    let encoded = hex::encode(rmp_serde::to_vec_named(&wire).unwrap());
    let mut evidence = Evidence::decode(&encoded).unwrap();
    let claims = HardwareClaims::Tdx {
        report_data: vec![0x11; 64],
        rtmr3: replay.to_vec(),
        mr_config_id: mr.to_vec(),
    };
    assert!(evidence.verify_deployment(&claims, "{}").is_ok());
    let mut incomplete = Evidence::decode(&encoded).unwrap();
    incomplete.runtime_events[0].event = "boot".into();
    for reason in ["missing_system_ready", "no_events"] {
        let err = incomplete.verify_deployment(&claims, "{}").err().unwrap();
        assert_eq!(err.downcast_ref::<CheckFailure>().unwrap().reason, reason);
        incomplete.runtime_events.clear();
    }

    let Platform::Tdx(tdx) = &mut evidence.platform else {
        unreachable!()
    };
    tdx.event_log[0].preimage = Some("00".into());
    assert!(evidence.verify_deployment(&claims, "{}").is_err());
}

#[test]
fn prepares_v5_turin_collateral_from_signed_field_layout() {
    let evidence = Evidence::decode(&hex::encode(TURIN)).unwrap();
    let Prepared::SevSnp(mut snp) = evidence.prepare().unwrap() else {
        unreachable!()
    };
    let CollateralPaths {
        vcek_path,
        chain_path,
        crl_path,
    } = snp.collateral_paths().unwrap();
    let vcek = vcek_path.unwrap();
    let chip = hex::encode(&snp.report[0x1a0..0x1a8]);
    assert_eq!(
        vcek,
        format!("/vcek/v1/Turin/{chip}?fmcSPL=1&blSPL=3&teeSPL=3&snpSPL=8&ucodeSPL=118")
    );
    assert_eq!(chain_path.as_deref(), Some("/vcek/v1/Turin/cert_chain"));
    assert_eq!(crl_path, "/vcek/v1/Turin/crl");
    // Each signed TCB must meet every component floor independently.
    for offset in [0x180, 0x1e0, 0x1f0] {
        for component in [0, 1, 2, 3, 7] {
            snp.report[offset + component] -= 1;
            assert_eq!(
                snp.collateral_paths().err().unwrap().to_string(),
                "SNP firmware below minimum TCB"
            );
            snp.report[offset + component] += 1;
        }
    }
    snp.report[0x18a] = 2;
    assert_eq!(
        snp.collateral_paths().err().unwrap().to_string(),
        "unsupported SNP CPU stepping"
    );
}

#[test]
fn admits_only_version_five_at_the_snp_header() {
    let evidence = Evidence::decode(&hex::encode(TURIN)).unwrap();
    let Prepared::SevSnp(mut snp) = evidence.prepare().unwrap() else {
        unreachable!()
    };
    for version in [0u32, 1, 2, 3, 4, 6, 0x105, u32::MAX] {
        snp.report[..4].copy_from_slice(&version.to_le_bytes());
        assert_eq!(
            snp.collateral_paths().err().unwrap().to_string(),
            "expected SNP report v5"
        );
    }
    snp.report[..4].copy_from_slice(&5u32.to_le_bytes());
    assert!(snp.collateral_paths().is_ok());
}

#[test]
fn binds_snp_deployment_to_authenticated_fields() {
    let mut evidence = Evidence::decode_envelope(MILAN).unwrap();
    let Platform::Snp(snp) = &mut evidence.platform else {
        unreachable!()
    };
    snp.mr_config = serde_json::json!({
        "version": 3,
        "key_provider": "kms",
        "app_id": "AA".repeat(20),
        "instance_id": "bb".repeat(20),
        "key_provider_id": "33".repeat(32),
        "compose_hash": hex::encode(Sha256::digest(b"{}")),
    })
    .to_string();
    let host_data = Sha256::new()
        .chain_update(b"dstack-mr-config-v3:\0")
        .chain_update(snp.mr_config.as_bytes())
        .finalize()
        .into();
    let claims = HardwareClaims::SevSnp(Claims {
        report_data: evidence.report_data,
        host_data,
        measurement: [0x42; 48],
    });
    let claims = serde_json::from_value(serde_json::to_value(claims).unwrap()).unwrap();
    let measured = evidence.verify_deployment(&claims, "{}").unwrap();
    let expected: serde_json::Value = serde_json::from_str(MEASUREMENTS).unwrap();
    let custom = &expected["custom_snp"];
    assert_eq!(
        measured.snp_launch_measurement.as_deref(),
        custom["snp_launch_measurement"].as_str()
    );
    assert_eq!(
        measured.compose_hash.as_deref(),
        custom["compose_hash"].as_str()
    );
    assert_eq!(measured.app_id, Some("aa".repeat(20)));
    assert_eq!(measured.instance_id, Some("bb".repeat(20)));
    assert_eq!(measured.mr_kms, None);
    assert_eq!(measured.os_image_hash, None);
    assert!(evidence.verify_deployment(&claims, "{ }").is_err());
    let wrong_platform = HardwareClaims::Tdx {
        report_data: evidence.report_data.to_vec(),
        rtmr3: vec![0; 48],
        mr_config_id: vec![0; 48],
    };
    assert!(evidence.verify_deployment(&wrong_platform, "{}").is_err());
    evidence.report_data[0] ^= 1;
    assert!(evidence.verify_deployment(&claims, "{}").is_err());
    evidence.report_data[0] ^= 1;
    let Platform::Snp(snp) = &mut evidence.platform else {
        unreachable!()
    };
    snp.mr_config.push(' ');
    assert!(evidence.verify_deployment(&claims, "{}").is_err());
}
