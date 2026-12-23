//! AMD VCEK certificate profile and KDS collateral (AMD publication 57230).
use super::super::certificate::cert_der;
use super::{Collateral, Report};
use anyhow::{bail, ensure, Context, Result};
use p384::ecdsa::VerifyingKey;
use rsa::{
    pkcs1::{DecodeRsaPublicKey, RsaPssParamsOwned, RsaPssParamsRef},
    pss,
    sha2::Sha384,
    signature::Verifier,
    traits::PublicKeyParts,
    PublicKey,
};
use std::collections::BTreeSet;
use x509::{
    crl::CertificateList,
    der::{
        asn1::{BitString, Ia5StringRef, OctetStringRef},
        oid::{
            db::{rfc4519, rfc5280, rfc5912},
            ObjectIdentifier,
        },
        Decode, Encode, Reader, SliceReader,
    },
    ext::{
        pkix::{
            AuthorityKeyIdentifier, BasicConstraints, CrlNumber, KeyUsage, SubjectKeyIdentifier,
        },
        Extension,
    },
    AlgorithmIdentifier, Certificate, TbsCertificate, Version,
};

// AMD KDS /vcek/v1/Turin/cert_chain. Only the ARK is a trust anchor.
const ARK: &[u8] = include_bytes!("turin-ark.der");
const ASK: &[u8] = include_bytes!("turin-ask.der");

pub(super) fn verify(
    chain: &[Vec<u8>],
    collateral: Collateral<'_>,
    report: &Report<'_>,
    now: u64,
) -> Result<VerifyingKey> {
    let (ask, vcek) = match chain {
        [] => (
            collateral.chain.context("missing AMD signing chain")?,
            collateral.vcek.context("missing VCEK")?,
        ),
        [table] => certificate_table(table)?,
        [ask, vcek] => (ask.as_slice(), vcek.as_slice()),
        _ => bail!("invalid SNP certificate chain"),
    };
    let ark = parse_certificate(ARK, "ARK-Turin", true, now)?;
    let root = issuer_key(ark.tbs_certificate())?;
    let ask_der = cert_der(ask)?;
    let ask = parse_certificate(&ask_der, "SEV-Turin", true, now)?;
    verify_child(&ask_der, &ask, &ark, &root)?;
    check_revocation(collateral.crl, &ark, &root, &ask, now)?;

    let vcek_der = cert_der(vcek)?;
    let vcek = parse_certificate(&vcek_der, "SEV-VCEK", false, now)?;
    verify_child(&vcek_der, &vcek, &ask, &issuer_key(ask.tbs_certificate())?)?;
    bind_vcek(vcek.tbs_certificate(), report)
}

// GHCB certificate table entries contain a GUID and a little-endian offset/size pair.
fn certificate_table(table: &[u8]) -> Result<(&[u8], &[u8])> {
    const VCEK_ID: u128 = 0x63da758d_e664_4564_adc5_f4b93be8accd;
    const ASK_ID: u128 = 0x4ab7b379_bbac_4fe4_a02f_05aef327c782;
    let mut ask = None;
    let mut vcek = None;
    let mut first_cert = table.len();
    let mut seen = BTreeSet::new();
    for (i, entry) in table.as_chunks::<24>().0.iter().enumerate() {
        ensure!(
            (i + 1) * 24 <= first_cert,
            "overlapping SNP certificate table"
        );
        let id = u128::from_be_bytes(entry[..16].try_into()?);
        if id == 0 {
            ensure!(entry[16..] == [0; 8], "invalid SNP certificate terminator");
            return Ok((ask.unwrap_or(ASK), vcek.context("missing VCEK")?));
        }
        ensure!(seen.insert(id), "duplicate SNP certificate");
        let offset = u32::from_le_bytes(entry[16..20].try_into()?) as usize;
        let len = u32::from_le_bytes(entry[20..].try_into()?) as usize;
        first_cert = first_cert.min(offset);
        let data = table
            .get(offset..)
            .and_then(|rest| rest.get(..len))
            .filter(|data| !data.is_empty())
            .context("invalid SNP certificate range")?;
        match id {
            ASK_ID => ask = Some(data),
            VCEK_ID => vcek = Some(data),
            _ => {}
        }
    }
    bail!("unterminated SNP certificate table")
}

fn check_extensions(exts: &[Extension], allowed_critical: &[ObjectIdentifier]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for ext in exts {
        ensure!(
            seen.insert(ext.extn_id),
            "duplicate extension {}",
            ext.extn_id
        );
        ensure!(
            !ext.critical || allowed_critical.contains(&ext.extn_id),
            "unsupported critical extension {}",
            ext.extn_id
        );
    }
    Ok(())
}

fn parse_certificate(der: &[u8], name: &str, ca: bool, now: u64) -> Result<Certificate> {
    let cert = Certificate::from_der(der)?;
    let tbs = cert.tbs_certificate();
    ensure!(tbs.version() == Version::V3, "expected X.509 v3");
    {
        let mut names = tbs.subject().iter().filter(|a| a.oid == rfc4519::CN);
        ensure!(
            names
                .next()
                .is_some_and(|n| n.value.value() == name.as_bytes())
                && names.next().is_none(),
            "unexpected AMD certificate subject"
        );
    }
    let validity = tbs.validity();
    ensure!(
        validity.not_before.to_unix_duration().as_secs() <= now
            && now <= validity.not_after.to_unix_duration().as_secs(),
        "{name} outside validity period"
    );
    let ca_extensions = [rfc5280::ID_CE_BASIC_CONSTRAINTS, rfc5280::ID_CE_KEY_USAGE];
    check_extensions(
        tbs.extensions().map_or(&[], Vec::as_slice),
        if ca { &ca_extensions } else { &[] },
    )?;
    ensure!(
        tbs.get_extension::<BasicConstraints>()?
            .is_some_and(|(_, constraints)| constraints.ca)
            == ca,
        "invalid {name} CA constraints"
    );
    if let Some((_, usage)) = tbs.get_extension::<KeyUsage>()? {
        ensure!(
            if ca {
                usage.key_cert_sign()
            } else {
                usage.digital_signature()
            },
            "invalid {name} key usage"
        );
    }
    Ok(cert)
}

fn issuer_key(tbs: &TbsCertificate) -> Result<pss::VerifyingKey<Sha384>> {
    let info = tbs.subject_public_key_info();
    ensure!(
        info.algorithm.oid == rfc5912::RSA_ENCRYPTION,
        "invalid AMD CA key type"
    );
    let key = PublicKey::from_pkcs1_der(
        info.subject_public_key
            .as_bytes()
            .context("invalid RSA key")?,
    )?;
    ensure!(key.size() == 512, "expected RSA-4096");
    Ok(pss::VerifyingKey::new(key))
}

fn verify_child(
    der: &[u8],
    child: &Certificate,
    parent: &Certificate,
    key: &pss::VerifyingKey<Sha384>,
) -> Result<()> {
    let tbs = child.tbs_certificate();
    ensure!(
        tbs.issuer() == parent.tbs_certificate().subject(),
        "AMD certificate issuer mismatch"
    );
    verify_signature(
        der,
        tbs.signature(),
        child.signature_algorithm(),
        child.signature(),
        key,
    )
}

fn verify_signature(
    der: &[u8],
    inner: &AlgorithmIdentifier,
    outer: &AlgorithmIdentifier,
    signature: &BitString,
    key: &pss::VerifyingKey<Sha384>,
) -> Result<()> {
    ensure!(
        inner == outer && inner.oid == rfc5912::ID_RSASSA_PSS,
        "expected AMD RSA-PSS signature"
    );
    let params = inner
        .parameters
        .as_ref()
        .context("missing PSS parameters")?
        .decode_as::<RsaPssParamsOwned>()?;
    ensure!(
        params.to_der()? == RsaPssParamsRef::new::<Sha384>(48).to_der()?,
        "invalid AMD RSA-PSS parameters"
    );
    // Verify the original signed DER, including any explicitly encoded defaults.
    let mut reader = SliceReader::new(der)?;
    let signed = reader.sequence(|seq| {
        let bytes = seq.tlv_bytes()?;
        seq.tlv_bytes()?;
        seq.tlv_bytes()?;
        Ok::<_, x509::der::Error>(bytes)
    })?;
    let signature =
        pss::Signature::try_from(signature.as_bytes().context("invalid RSA signature")?)?;
    key.verify(signed, &signature)
        .context("invalid AMD signature")
}

fn check_revocation(
    der: &[u8],
    ark: &Certificate,
    root: &pss::VerifyingKey<Sha384>,
    ask: &Certificate,
    now: u64,
) -> Result<()> {
    let crl = CertificateList::from_der(der)?;
    let list = &crl.tbs_cert_list;
    ensure!(
        list.version == Version::V2 && &list.issuer == ark.tbs_certificate().subject(),
        "invalid AMD CRL issuer or version"
    );
    verify_signature(
        der,
        &list.signature,
        &crl.signature_algorithm,
        &crl.signature,
        root,
    )?;
    let start = list.this_update.to_unix_duration().as_secs();
    let end = list
        .next_update
        .context("CRL missing next update")?
        .to_unix_duration()
        .as_secs();
    ensure!(
        (start..end).contains(&now),
        "AMD CRL outside validity period"
    );
    let exts = list.crl_extensions.as_deref().unwrap_or_default();
    check_extensions(exts, &[])?;
    let mut numbered = false;
    let mut authority = None;
    for ext in exts {
        let value = ext.extn_value.as_bytes();
        match ext.extn_id {
            rfc5280::ID_CE_AUTHORITY_KEY_IDENTIFIER => {
                authority = AuthorityKeyIdentifier::from_der(value)?.key_identifier
            }
            rfc5280::ID_CE_CRL_NUMBER => {
                numbered = CrlNumber::from_der(value)?.0.as_bytes().len() <= 20
            }
            rfc5280::ID_CE_DELTA_CRL_INDICATOR | rfc5280::ID_CE_ISSUING_DISTRIBUTION_POINT => {
                bail!("expected a complete AMD CRL")
            }
            _ => {}
        }
    }
    let (_, root_id) = ark
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()?
        .context("missing ARK key identifier")?;
    ensure!(
        numbered && authority.as_ref() == Some(&root_id.0),
        "invalid AMD CRL metadata"
    );
    let mut seen = BTreeSet::new();
    for entry in list.revoked_certificates.iter().flatten() {
        let exts = entry.crl_entry_extensions.as_deref().unwrap_or_default();
        check_extensions(exts, &[])?;
        ensure!(
            !exts
                .iter()
                .any(|ext| ext.extn_id == rfc5280::ID_CE_CERTIFICATE_ISSUER),
            "indirect AMD CRL"
        );
        ensure!(
            seen.insert(entry.serial_number.as_bytes()),
            "duplicate revoked serial"
        );
        ensure!(
            &entry.serial_number != ask.tbs_certificate().serial_number(),
            "revoked AMD signing certificate"
        );
    }
    Ok(())
}

fn bind_vcek(tbs: &TbsCertificate, report: &Report<'_>) -> Result<VerifyingKey> {
    let exts = tbs.extensions().context("missing VCEK extensions")?;
    let find = |suffix: &str| -> Result<Option<&[u8]>> {
        let id = ObjectIdentifier::new(&format!("1.3.6.1.4.1.3704.1.{suffix}"))?;
        Ok(exts
            .iter()
            .find(|ext| ext.extn_id == id)
            .map(|ext| ext.extn_value.as_bytes()))
    };
    let required = |suffix| find(suffix)?.context("missing AMD VCEK extension");
    let level = |suffix| -> Result<u8> { Ok(u8::from_der(required(suffix)?)?) };
    let name = Ia5StringRef::from_der(required("2")?)?.as_str();
    let turin = name == "Turin"
        || name.strip_prefix("Turin-").is_some_and(|revision| {
            (1..=8).contains(&revision.len()) && revision.bytes().all(|c| c.is_ascii_alphanumeric())
        });
    ensure!(
        level("1")? == 1 && turin && find("5")?.is_none(),
        "expected Turin VCEK"
    );
    let hwid = required("4")?;
    let chip = if hwid.len() == 8 {
        hwid
    } else {
        <&OctetStringRef>::from_der(hwid)?.as_bytes()
    };
    ensure!(chip == report.chip, "VCEK chip ID mismatch");
    // Turin stores FMC first and reserves the three bytes before microcode.
    let certified = [
        level("3.9")?,
        level("3.1")?,
        level("3.2")?,
        level("3.3")?,
        level("3.5")?,
        level("3.6")?,
        level("3.7")?,
        level("3.8")?,
    ];
    ensure!(
        find("3.4")?.is_none() && certified == report.reported.to_bytes(),
        "VCEK TCB mismatch"
    );
    let info = tbs.subject_public_key_info();
    let curve = info
        .algorithm
        .parameters
        .as_ref()
        .context("missing VCEK curve")?
        .decode_as::<ObjectIdentifier>()?;
    ensure!(
        info.algorithm.oid == rfc5912::ID_EC_PUBLIC_KEY && curve == rfc5912::SECP_384_R_1,
        "expected P-384 VCEK"
    );
    Ok(VerifyingKey::from_sec1_bytes(
        info.subject_public_key
            .as_bytes()
            .context("invalid VCEK key")?,
    )?)
}
