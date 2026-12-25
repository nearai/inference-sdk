//! Keep signature verification bound to the exact request attempt and response bytes.
mod capture;
mod pq;
mod records;
mod signatures;
mod signers;
#[cfg(test)]
mod tests;
mod verify;

pub(crate) use capture::ResponseCapture;
pub(crate) use records::Receipts;
pub use records::{verify_response, ResponseReceipt, SignatureSource, VerifyResponseOptions};
pub use signatures::*;
#[allow(deprecated)]
pub use signers::{find_model_attestation_for_signature, find_model_attestations_for_signature};
pub(crate) use verify::{ReceiptBinding, SignerPolicy};
pub use verify::{VerifiedCompletionAttestation, VerifiedCompletionResult};
