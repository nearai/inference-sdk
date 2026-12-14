use super::*;

const MILAN: &[u8] = include_bytes!("fixtures/milan.scale");
const CRL: &[u8] = include_bytes!("fixtures/milan.crl");
const NOVEMBER_30_2026: u64 = 1795996800;

#[test]
fn checks_milan_v3_signature_and_policy_but_rejects_model_admission() {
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
        let error = Evidence::decode(&hex::encode(bytes)).err().unwrap();
        assert_eq!(
            error.to_string(),
            "unsupported dstack SNP report version 3: expected 5"
        );

        // Bypass the envelope version check to exercise the signed Milan fixture.
        // Even a valid signature does not authorize an unlisted CPU.
        let mut evidence = Evidence::decode_envelope(bytes).unwrap();
        let Platform::Snp(snp) = &mut evidence.platform else {
            unreachable!()
        };
        let collateral = || Collateral {
            crl: CRL,
            vcek: None,
            chain: None,
        };
        let verify = |snp: &Snp| snp.verify_report(collateral(), NOVEMBER_30_2026);
        let unsupported = verify(snp).err().unwrap();
        assert_eq!(unsupported.to_string(), "unsupported SNP CPU stepping");

        let ask = snp.cert_chain[0].clone();
        let vcek = snp::cert_der(&snp.cert_chain[1]).unwrap();
        snp.cert_chain.clear();
        let from_kds = || Collateral {
            crl: CRL,
            vcek: Some(&vcek),
            chain: Some(&ask),
        };
        let verify_detached = |snp: &Snp| snp.verify_report(from_kds(), NOVEMBER_30_2026);
        assert_eq!(
            verify_detached(snp).err().unwrap().to_string(),
            unsupported.to_string()
        );
        snp.report[0x2a0] ^= 1;
        assert_ne!(
            verify_detached(snp).err().unwrap().to_string(),
            unsupported.to_string()
        );
    }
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
    let mut evidence =
        Evidence::decode(&hex::encode(rmp_serde::to_vec_named(&wire).unwrap())).unwrap();
    let claims = HardwareClaims::Tdx {
        report_data: vec![0x11; 64],
        rtmr3: replay.to_vec(),
        mr_config_id: mr.to_vec(),
    };
    assert!(evidence.verify_deployment(&claims, "{}").is_ok());
    let Platform::Tdx(tdx) = &mut evidence.platform else {
        unreachable!()
    };
    tdx.event_log[0].preimage = Some("00".into());
    assert!(evidence.verify_deployment(&claims, "{}").is_err());
}

#[test]
fn prepares_v5_turin_collateral_from_signed_field_layout() {
    let mut evidence = Evidence::decode_envelope(MILAN).unwrap();
    let Platform::Snp(snp) = &mut evidence.platform else {
        unreachable!()
    };
    snp.cert_chain.clear();
    // Synthetic layout for the preparation step. It does not carry a valid signature.
    snp.report[..4].copy_from_slice(&5u32.to_le_bytes());
    snp.report[0x188..0x18b].copy_from_slice(&[0x1a, 2, 1]);
    snp.report[0x1a0..0x1e0].fill(0);
    snp.report[0x1a0..0x1a8].fill(0x11);
    for offset in [0x38, 0x180, 0x1e0, 0x1f0] {
        snp.report[offset..offset + 8].copy_from_slice(&[1, 3, 3, 8, 0, 0, 0, 118]);
    }
    snp.report[0x1f8..0x200].copy_from_slice(&1u64.to_le_bytes());
    let Prepared::SevSnp {
        vcek_path,
        chain_path,
        crl_path,
    } = snp.prepare().unwrap()
    else {
        unreachable!()
    };
    let vcek = vcek_path.unwrap();
    assert!(vcek.starts_with("/vcek/v1/Turin/1111111111111111?"));
    assert!(vcek.contains("fmcSPL=1"));
    assert_eq!(chain_path.as_deref(), Some("/vcek/v1/Turin/cert_chain"));
    assert_eq!(crl_path, "/vcek/v1/Turin/crl");
    // Each signed TCB must meet every component floor independently.
    for offset in [0x180, 0x1e0, 0x1f0] {
        for component in [0, 1, 2, 3, 7] {
            snp.report[offset + component] -= 1;
            assert_eq!(
                snp.prepare().err().unwrap().to_string(),
                "SNP firmware below minimum TCB"
            );
            snp.report[offset + component] += 1;
        }
    }
    snp.report[0x18a] = 2;
    assert_eq!(
        snp.prepare().err().unwrap().to_string(),
        "unsupported SNP CPU stepping"
    );
}

#[test]
fn admits_only_version_five_at_the_snp_header() {
    let mut envelope = MILAN.to_vec();
    // The SCALE envelope and compact report length occupy the first four bytes.
    for version in [0u32, 1, 2, 3, 4, 6, 0x105, u32::MAX] {
        envelope[4..8].copy_from_slice(&version.to_le_bytes());
        let error = Evidence::decode(&hex::encode(&envelope)).err().unwrap();
        assert_eq!(
            error.to_string(),
            format!("unsupported dstack SNP report version {version}: expected 5")
        );
    }
    envelope[4..8].copy_from_slice(&5u32.to_le_bytes());
    assert!(Evidence::decode(&hex::encode(&envelope)).is_ok());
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
        "compose_hash": hex::encode(Sha256::digest(b"{}")),
    })
    .to_string();
    let host_data = Sha256::new()
        .chain_update(b"dstack-mr-config-v3:\0")
        .chain_update(snp.mr_config.as_bytes())
        .finalize()
        .into();
    let claims = HardwareClaims::SevSnp {
        report_data: evidence.report_data,
        host_data,
        measurement: [0x42; 48],
    };
    let claims = serde_json::from_value(serde_json::to_value(claims).unwrap()).unwrap();
    let measured = evidence.verify_deployment(&claims, "{}").unwrap();
    assert_eq!(measured.snp_launch_measurement, Some("42".repeat(48)));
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
