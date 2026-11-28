use hex_literal::hex;
use sha3::{Digest, Sha3_256};

use super::{XWING_LABEL, combiner};

/// SHA3-256 of 128 zero bytes followed by `XWING_LABEL`, i.e. the combiner on all-zero inputs.
/// Computed independently of the `sha3` crate, with Python's
/// `hashlib.sha3_256(bytes(128) + bytes.fromhex("5c2e2f2f5e5c")).hexdigest()`.
const ZERO_INPUTS_SS: [u8; 32] =
    hex!("d363b9b9b060f3efcb3e0d2915df5f3bb8d07c2ba1f542a7d83668cbf2c85af4");

// ---- XWING_LABEL ----

#[test]
fn xwing_label_matches_draft_ascii() {
    assert_eq!(XWING_LABEL, *br"\.//^\", "ASCII form");
}

// ---- combiner ----

#[test]
fn combiner_known_answer_for_zero_inputs() {
    let zero = [0u8; 32];
    assert_eq!(
        combiner(&zero, &zero, &zero, &zero).as_bytes(),
        &ZERO_INPUTS_SS,
        "all-zero inputs"
    );
}

#[test]
fn combiner_hashes_inputs_in_draft_order_with_label_last() {
    // Each input has its own byte, so a dropped or swapped input changes the hash.
    let [ss_m, ss_x, ct_x, pk_x] = [[0x01; 32], [0x02; 32], [0x03; 32], [0x04; 32]];
    let expected: [u8; 32] = Sha3_256::new()
        .chain_update(ss_m)
        .chain_update(ss_x)
        .chain_update(ct_x)
        .chain_update(pk_x)
        .chain_update(br"\.//^\")
        .finalize()
        .into();

    assert_eq!(
        combiner(&ss_m, &ss_x, &ct_x, &pk_x).as_bytes(),
        &expected,
        "SHA3-256(ss_m || ss_x || ct_x || pk_x || XWING_LABEL)"
    );
}
