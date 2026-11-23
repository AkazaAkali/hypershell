use serde_json::Value;
use std::path::Path;

pub(super) fn policy_hash(value: &Value) -> String {
    let canonical = hypershell_policy::canonical_json(value);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hypershell/policy_hash/v1\0");
    hasher.update(canonical.as_bytes());
    hasher.finalize().to_hex().to_string()
}

pub(super) fn path_bytes(path: &Path) -> String {
    hex_bytes(path.as_os_str().as_encoded_bytes())
}

pub(super) fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 15)]));
    }
    encoded
}
