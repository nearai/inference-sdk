use super::*;
use serde_json::json;

const MILAN: &[u8] = include_bytes!("fixtures/milan.scale");
const CRL: &[u8] = include_bytes!("fixtures/milan.crl");
const NOVEMBER_30_2026: u64 = 1795996800;

fn policy() -> SnpPolicy {
    serde_json::from_value(json!({
        "launches": [{
            "measurement":"7f51e17f72a04d5422cb2c00998166536019a217376f3aa45a630e59c805a599847ff250dbffcd07e1ba639771d6f05d",
            "compose_hash":"86e59625be93207bc2351c4d1bba20037cec8e168da6b18f559af5af657b7a23",
            "os_image_hash":"f69c8e5031ec2b269bbc08839ce02cb98ee255d695626f941f4b37b95946d352"
        }],
        "minimum_tcbs":[{"cpuid":"00a00f11","bootloader":4,"tee":0,"snp":23,"microcode":213}]
    })).unwrap()
}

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

        // Exercise the version-independent signature and policy checks with this signed fixture.
        let mut evidence = Evidence::decode_envelope(bytes).unwrap();
        let policy = policy();
        let collateral = || Collateral {
            crl: CRL,
            vcek: None,
            chain: None,
        };
        let Platform::Snp(snp) = &mut evidence.platform else {
            panic!("expected SNP")
        };
        let verify = |snp: &Snp, policy: &SnpPolicy| {
            snp.verify(collateral(), policy, NOVEMBER_30_2026, evidence.report_data)
        };
        let claims = verify(snp, &policy).unwrap();
        assert_eq!(
            claims.compose_hash.as_ref(),
            Some(&policy.launches[0].compose_hash)
        );
        assert_eq!(
            claims.os_image_hash.as_ref(),
            Some(&policy.launches[0].os_image_hash)
        );
        let mut detached = Snp {
            report: snp.report.clone(),
            cert_chain: vec![],
            mr_config: snp.mr_config.clone(),
        };
        let Prepared::SevSnp {
            vcek_path,
            chain_path,
            ..
        } = detached.prepare().unwrap()
        else {
            unreachable!()
        };
        assert!(vcek_path.is_some() && chain_path.is_some());
        let vcek = snp::cert_der(&snp.cert_chain[1]).unwrap();
        let from_kds = || Collateral {
            crl: CRL,
            vcek: Some(&vcek),
            chain: Some(&snp.cert_chain[0]),
        };
        assert!(detached
            .verify(from_kds(), &policy, NOVEMBER_30_2026, evidence.report_data)
            .is_ok());
        detached.mr_config.push(' ');
        assert!(detached
            .verify(from_kds(), &policy, NOVEMBER_30_2026, evidence.report_data)
            .is_err());
        let mut wrong = policy.clone();
        wrong.minimum_tcbs[0].components.microcode = 255;
        assert!(verify(snp, &wrong).is_err());
        assert!(evidence
            .verify_snp(collateral(), &policy, "{}", NOVEMBER_30_2026)
            .is_err());
        let Platform::Snp(snp) = &mut evidence.platform else {
            unreachable!()
        };
        snp.report[0x2a0] ^= 1;
        assert!(verify(snp, &policy).is_err());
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
    assert!(evidence.verify_tdx(&[0x11; 64], &replay, &mr, "{}").is_ok());
    let Platform::Tdx(tdx) = &mut evidence.platform else {
        unreachable!()
    };
    tdx.event_log[0].preimage = Some("00".into());
    assert!(evidence
        .verify_tdx(&[0x11; 64], &replay, &mr, "{}")
        .is_err());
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
        snp.report[offset..offset + 8].copy_from_slice(&[1, 2, 3, 4, 0, 0, 0, 5]);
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
    assert!(Evidence::decode(&hex::encode(&envelope))
        .unwrap()
        .prepare()
        .is_ok());
}
