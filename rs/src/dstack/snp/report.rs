//! AMD SEV-SNP Firmware ABI (56860), v5 ATTESTATION_REPORT and Turin TCB_VERSION.
use super::HardwareClaims;
use anyhow::{ensure, Context, Result};
use p384::ecdsa::{signature::Verifier, Signature, VerifyingKey};

const REPORT_SIZE: usize = 0x4a0;
const SIGNED_SIZE: usize = 0x2a0;
const TURIN_CPUID: [u8; 3] = [0x1a, 0x02, 0x01];
// SEV firmware 1.58.10 and microcode 0x0B002176 for this CPU stepping.
const MIN_TCB: TurinTcb = TurinTcb {
    fmc: 1,
    bootloader: 3,
    tee: 3,
    snp: 8,
    microcode: 118,
};

#[derive(Clone, Copy)]
pub(super) struct TurinTcb {
    fmc: u8,
    bootloader: u8,
    tee: u8,
    snp: u8,
    microcode: u8,
}

impl TurinTcb {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let [fmc, bootloader, tee, snp, 0, 0, 0, microcode] = *bytes else {
            anyhow::bail!("invalid Turin TCB")
        };
        Ok(Self {
            fmc,
            bootloader,
            tee,
            snp,
            microcode,
        })
    }

    pub(super) fn to_bytes(self) -> [u8; 8] {
        let Self {
            fmc,
            bootloader,
            tee,
            snp,
            microcode,
        } = self;
        [fmc, bootloader, tee, snp, 0, 0, 0, microcode]
    }

    fn at_least(self, floor: Self) -> bool {
        self.fmc >= floor.fmc
            && self.bootloader >= floor.bootloader
            && self.tee >= floor.tee
            && self.snp >= floor.snp
            && self.microcode >= floor.microcode
    }
}

// Parsed fields may select collateral. Only authenticate() returns claims.
pub(super) struct Report<'a> {
    bytes: &'a [u8; REPORT_SIZE],
    pub chip: &'a [u8],
    pub reported: TurinTcb,
}

impl<'a> Report<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self> {
        let r: &[u8; REPORT_SIZE] = input.try_into().context("invalid SNP report length")?;
        ensure!(r[..4] == 5u32.to_le_bytes(), "expected SNP report v5");
        ensure!(
            r[0x188..0x18b] == TURIN_CPUID,
            "unsupported SNP CPU stepping"
        );
        ensure!(r[0x30..0x34] == [0; 4], "expected VMPL 0");
        ensure!(
            r[0x34..0x38] == 1u32.to_le_bytes(),
            "invalid SNP signature algorithm"
        );
        // Only AUTHOR_KEY_EN may vary for an unmasked VCEK.
        ensure!(
            u32::from_le_bytes(r[0x48..0x4c].try_into()?) <= 1,
            "expected an unmasked SNP VCEK report"
        );
        let chip = &r[0x1a0..0x1a8];
        ensure!(
            chip != [0; 8] && r[0x1a8..0x1e0] == [0; 56],
            "invalid Turin chip ID"
        );
        for range in [
            0x4c..0x50,
            0x18b..0x1a0,
            0x1eb..0x1ec,
            0x1ef..0x1f0,
            0x208..SIGNED_SIZE,
            0x2d0..0x2e8,
            0x318..REPORT_SIZE,
        ] {
            ensure!(
                r[range].iter().all(|&v| v == 0),
                "nonzero reserved SNP bytes"
            );
        }
        let policy = u64::from_le_bytes(r[8..16].try_into()?);
        let platform = u64::from_le_bytes(r[0x40..0x48].try_into()?);
        // Bit 17 is required. Reject migration agents and debug guests.
        ensure!(
            policy >> 26 == 0 && policy & (0b111 << 17) == 1 << 17,
            "invalid SNP guest policy"
        );
        // SMT, RAPL disablement and ciphertext hiding must agree with guest policy.
        ensure!(
            (policy & (1 << 16) != 0 || platform & 1 == 0)
                && (policy & (1 << 23) == 0 || platform & (1 << 3) != 0)
                && (policy & (1 << 24) == 0 || platform & (1 << 4) != 0),
            "SNP platform policy mismatch"
        );
        TurinTcb::parse(&r[0x38..0x40])?;
        let reported = TurinTcb::parse(&r[0x180..0x188])?;
        let committed = TurinTcb::parse(&r[0x1e0..0x1e8])?;
        let launch = TurinTcb::parse(&r[0x1f0..0x1f8])?;
        ensure!(
            [reported, committed, launch]
                .iter()
                .all(|v| v.at_least(MIN_TCB)),
            "SNP firmware below minimum TCB"
        );
        Ok(Self {
            bytes: r,
            chip,
            reported,
        })
    }

    pub fn vcek_path(&self) -> Result<String> {
        let t = self.reported;
        let fmc = t.fmc;
        ensure!(
            [fmc, t.bootloader, t.tee, t.snp].iter().all(|&v| v <= 127),
            "invalid KDS patch level"
        );
        Ok(format!(
            "/vcek/v1/Turin/{}?fmcSPL={fmc}&blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
            hex::encode(self.chip),
            t.bootloader,
            t.tee,
            t.snp,
            t.microcode
        ))
    }

    pub fn authenticate(&self, key: &VerifyingKey) -> Result<HardwareClaims> {
        let r = self.bytes;
        // AMD stores R and S little-endian in separate 72-byte slots.
        let mut signature = [0u8; 96];
        signature[..48].copy_from_slice(&r[0x2a0..0x2d0]);
        signature[48..].copy_from_slice(&r[0x2e8..0x318]);
        signature[..48].reverse();
        signature[48..].reverse();
        key.verify(&r[..SIGNED_SIZE], &Signature::from_slice(&signature)?)
            .context("invalid SNP report signature")?;
        Ok(HardwareClaims::SevSnp {
            report_data: r[0x50..0x90].try_into()?,
            measurement: r[0x90..0xc0].try_into()?,
            host_data: r[0xc0..0xe0].try_into()?,
        })
    }
}
