//! Stable receipt envelope for the pinned strict profile.

use core::fmt;

use serde::{Deserialize, Serialize};
use stwo::core::fields::m31::{M31, P};
use stwo::core::fields::qm31::QM31;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher;
use stwo_examples::state_machine::components::{
    StateMachineProof, StateMachineStatement0, StateMachineStatement1,
};

const MAGIC: [u8; 4] = *b"PVFR";
const VERSION: u32 = 1;
const VERSION_BYTES: [u8; 4] = VERSION.to_le_bytes();
pub const MAX_RECEIPT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Envelope {
    magic: [u8; 4],
    version: [u8; 4],
    public_input: [[u32; 2]; 2],
    stmt0: [u32; 2],
    stmt1: [[u32; 4]; 2],
    stark_proof: StarkProof<Blake2sMerkleHasher>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptCodecError {
    Codec(String),
    InvalidMagic,
    UnsupportedVersion(u32),
    NonCanonicalField,
    ReceiptTooLarge { actual: usize, maximum: usize },
}

impl fmt::Display for ReceiptCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "receipt codec error: {e}"),
            Self::InvalidMagic => f.write_str("invalid receipt magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported receipt version {v}"),
            Self::NonCanonicalField => f.write_str("receipt contains a non-canonical M31 value"),
            Self::ReceiptTooLarge { actual, maximum } => {
                write!(f, "receipt is {actual} bytes; maximum is {maximum}")
            }
        }
    }
}

impl std::error::Error for ReceiptCodecError {}

pub fn encode_receipt(
    proof: &StateMachineProof<Blake2sMerkleHasher>,
) -> Result<Vec<u8>, ReceiptCodecError> {
    let qm31 = |v: QM31| v.to_m31_array().map(|x| x.0);
    let envelope = Envelope {
        magic: MAGIC,
        version: VERSION_BYTES,
        public_input: proof.public_input.map(|s| s.map(|v| v.0)),
        stmt0: [proof.stmt0.n, proof.stmt0.m],
        stmt1: [
            qm31(proof.stmt1.x_axis_claimed_sum),
            qm31(proof.stmt1.y_axis_claimed_sum),
        ],
        stark_proof: proof.stark_proof.clone(),
    };
    let encoded =
        serde_zap::to_vec(&envelope).map_err(|e| ReceiptCodecError::Codec(e.to_string()))?;
    if encoded.len() > MAX_RECEIPT_BYTES {
        return Err(ReceiptCodecError::ReceiptTooLarge {
            actual: encoded.len(),
            maximum: MAX_RECEIPT_BYTES,
        });
    }
    Ok(encoded)
}

/// Decodes hostile receipt bytes without allowing them to select a format or
/// trigger unbounded sequence preallocation. Success establishes the envelope
/// version and the canonical wrapper fields; proof-shape and cryptographic
/// validity remain the strict verifier's responsibility.
pub fn decode_receipt(
    bytes: &[u8],
) -> Result<StateMachineProof<Blake2sMerkleHasher>, ReceiptCodecError> {
    if bytes.len() > MAX_RECEIPT_BYTES {
        return Err(ReceiptCodecError::ReceiptTooLarge {
            actual: bytes.len(),
            maximum: MAX_RECEIPT_BYTES,
        });
    }
    let header = bytes
        .get(..8)
        .ok_or_else(|| ReceiptCodecError::Codec("truncated receipt header".into()))?;
    if header[..4] != MAGIC {
        return Err(ReceiptCodecError::InvalidMagic);
    }
    let version = u32::from_le_bytes(
        header[4..8]
            .try_into()
            .map_err(|_| ReceiptCodecError::Codec("truncated receipt header".into()))?,
    );
    if version != VERSION {
        return Err(ReceiptCodecError::UnsupportedVersion(version));
    }
    let (envelope, trailing): (Envelope, &[u8]) =
        serde_zap::take_from_bytes(bytes).map_err(|e| ReceiptCodecError::Codec(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(ReceiptCodecError::Codec(
            "receipt contains trailing bytes".into(),
        ));
    }
    if envelope.magic != MAGIC {
        return Err(ReceiptCodecError::InvalidMagic);
    }
    if envelope.version != VERSION_BYTES {
        return Err(ReceiptCodecError::UnsupportedVersion(u32::from_le_bytes(
            envelope.version,
        )));
    }
    let field = |v: u32| {
        if v < P {
            Ok(M31::from_u32_unchecked(v))
        } else {
            Err(ReceiptCodecError::NonCanonicalField)
        }
    };
    let state = |s: [u32; 2]| Ok([field(s[0])?, field(s[1])?]);
    let secure = |v: [u32; 4]| {
        Ok(QM31::from_m31(
            field(v[0])?,
            field(v[1])?,
            field(v[2])?,
            field(v[3])?,
        ))
    };
    Ok(StateMachineProof {
        public_input: [
            state(envelope.public_input[0])?,
            state(envelope.public_input[1])?,
        ],
        stmt0: StateMachineStatement0 {
            n: envelope.stmt0[0],
            m: envelope.stmt0[1],
        },
        stmt1: StateMachineStatement1 {
            x_axis_claimed_sum: secure(envelope.stmt1[0])?,
            y_axis_claimed_sum: secure(envelope.stmt1[1])?,
        },
        stark_proof: envelope.stark_proof,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{prove_strict, verify_strict, StrictProfile};

    #[test]
    fn round_trip_verifies_and_reencodes_canonically() {
        let profile = StrictProfile::v1(5);
        let receipt = prove_strict(&profile, [M31::from(0), M31::from(0)]).unwrap();
        let encoded = encode_receipt(&receipt.proof).unwrap();
        let decoded = decode_receipt(&encoded).unwrap();
        assert!(verify_strict(&profile, &receipt.expected, &decoded).is_accepted());
        assert_eq!(encode_receipt(&decoded).unwrap(), encoded);
    }

    #[test]
    fn rejects_each_envelope_boundary_before_verification() {
        let profile = StrictProfile::v1(5);
        let receipt = prove_strict(&profile, [M31::from(0), M31::from(0)]).unwrap();
        let encoded = encode_receipt(&receipt.proof).unwrap();

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(decode_receipt(&trailing).is_err());

        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 1;
        assert!(matches!(
            decode_receipt(&bad_magic),
            Err(ReceiptCodecError::InvalidMagic)
        ));

        let mut bad_version = encoded.clone();
        bad_version[4..8].copy_from_slice(&2_u32.to_le_bytes());
        assert!(matches!(
            decode_receipt(&bad_version),
            Err(ReceiptCodecError::UnsupportedVersion(2))
        ));

        let (mut noncanonical_envelope, trailing): (Envelope, &[u8]) =
            serde_zap::take_from_bytes(&encoded).unwrap();
        assert!(trailing.is_empty());
        noncanonical_envelope.public_input[0][0] = P;
        let noncanonical = serde_zap::to_vec(&noncanonical_envelope).unwrap();
        assert!(matches!(
            decode_receipt(&noncanonical),
            Err(ReceiptCodecError::NonCanonicalField)
        ));

        let oversized = vec![0_u8; MAX_RECEIPT_BYTES + 1];
        assert!(matches!(
            decode_receipt(&oversized),
            Err(ReceiptCodecError::ReceiptTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_absurd_sequence_length_without_preallocation() {
        // Locate the commitments length prefix by comparing the canonical
        // receipt against the same typed envelope with that vector emptied.
        // Replacing the one-byte count with a maximal varint directly tests
        // the first hostile nested collection boundary.
        let profile = StrictProfile::v1(5);
        let receipt = prove_strict(&profile, [M31::from(0), M31::from(0)]).unwrap();
        let encoded = encode_receipt(&receipt.proof).unwrap();
        let mut empty_commitments = receipt.proof;
        empty_commitments.stark_proof.0.commitments.0.clear();
        let empty_encoded = encode_receipt(&empty_commitments).unwrap();
        let offset = encoded
            .iter()
            .zip(&empty_encoded)
            .position(|(left, right)| left != right)
            .expect("commitment count must change the encoding");
        assert_eq!(empty_encoded[offset], 0);

        let mut malformed = encoded[..offset].to_vec();
        malformed.push(253);
        malformed.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(decode_receipt(&malformed).is_err());
    }
}
