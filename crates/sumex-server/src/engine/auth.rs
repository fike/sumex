// SPDX-License-Identifier: Apache-2.0

use sha2::Digest;

/// Constant-time comparison of byte slices via fixed-length SHA-256 digests.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = sha2::Sha256::digest(a);
    let hb = sha2::Sha256::digest(b);
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Verifies an optional `Authorization: Bearer <token>` header against `expected` in constant time.
pub fn verify_bearer_token(expected: Option<&str>, header_val: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    if expected.trim().is_empty() {
        return false;
    }
    let Some(token) = header_val.and_then(|v| v.strip_prefix("Bearer ")) else {
        return false;
    };
    constant_time_eq(token.as_bytes(), expected.as_bytes())
}
