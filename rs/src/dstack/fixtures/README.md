The [shared Milan sample](../../../../test-fixtures/milan.scale) retains the hardware-signed report, endorsements, MrConfig document and report data from the [dstack public SEV-SNP fixture](https://github.com/Dstack-TEE/dstack/blob/v0.6.6/dstack/verifier/fixtures/sev-snp-attestation.json).

The [Turin v5 report and VCEK](https://github.com/Dstack-TEE/dstack/tree/3e0578294c0e83692e7007ec36c3627571be2d1c/dstack/dstack-attest/tests) are verified with the [AMD Turin CRL](https://kdsintf.amd.com/vcek/v1/Turin/crl) at a fixed time.

dstack lists the [Milan sample](https://github.com/Dstack-TEE/dstack/blob/v0.6.6/REUSE.toml#L244-L246) and the [Turin report and VCEK](https://github.com/Dstack-TEE/dstack/blob/3e0578294c0e83692e7007ec36c3627571be2d1c/REUSE.toml#L114-L126) under CC0-1.0.
