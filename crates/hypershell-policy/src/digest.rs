use crate::PolicyDocumentV1;
use serde_json::Value;

const DOCUMENT_DOMAIN: &[u8] = b"hypershell/document_hash/v1";

/// Hashes a complete declaration with the v1 document purpose prefix.
pub fn document_hash(document: &PolicyDocumentV1) -> Result<String, serde_json::Error> {
    let mut projection = serde_json::to_value(document)?;
    // Preserve the v1 digest of unchanged declarations. This retired default
    // is hash input only. New authorizations are hashed in allow_from_default.
    projection["syscalls"]["session_control"] = Value::Bool(false);
    Ok(hash_document_projection(&projection))
}

fn hash_document_projection(projection: &Value) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOCUMENT_DOMAIN);
    hasher.update(&[0]);
    hasher.update(canonical_json(projection).as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Encodes a policy projection with JCS key order and decimal integer strings.
/// The policy and backend projections contain only integer numeric values.
pub fn canonical_json(value: &Value) -> String {
    let mut canonical = String::new();
    write_json(value, &mut canonical);
    canonical
}

fn write_json(value: &Value, output: &mut String) {
    match value {
        Value::Object(object) => {
            let mut entries: Vec<_> = object.iter().collect();
            entries.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
            output.push('{');
            for (index, (key, value)) in entries.into_iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                write_string(key, output);
                output.push(':');
                write_json(value, output);
            }
            output.push('}');
        }
        Value::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                write_json(value, output);
            }
            output.push(']');
        }
        // The policy projections contain only integer JSON numbers. Encoding
        // these as strings preserves the full signed/unsigned range in JCS.
        Value::Number(value) => write_string(&value.to_string(), output),
        Value::String(value) => write_string(value, output),
        Value::Bool(false) => output.push_str("false"),
        Value::Bool(true) => output.push_str("true"),
        Value::Null => output.push_str("null"),
    }
}

fn write_string(text: &str, output: &mut String) {
    output.push_str(&serde_json::to_string(text).expect("a JSON string is always serializable"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jcs_projection_preserves_integer_precision_and_utf16_key_order() {
        let value = json!({"\u{e000}": i64::MIN, "\u{10000}": u64::MAX, "text": "x\n"});
        assert_eq!(
            canonical_json(&value),
            "{\"text\":\"x\\n\",\"\u{10000}\":\"18446744073709551615\",\"\u{e000}\":\"-9223372036854775808\"}"
        );
        assert_eq!(
            hash_document_projection(&value),
            "1d00110996d8f89f324efbdbfaa67ac8d2debbd12fe155b4973242276c74d75f"
        );
    }

    #[test]
    fn document_digest_uses_normalized_values_and_preserves_semantic_changes() {
        let source = include_str!("../../../profiles/python-code.toml");
        let original = PolicyDocumentV1::parse(source).unwrap();
        let equivalent = PolicyDocumentV1::parse(
            &source
                .replace("0o077", "63")
                .replace("512MiB", "524288KiB")
                .replace(
                    "[\"${WORKSPACE}\", \"${SANDBOX_TMP}\"]",
                    "[\"${SANDBOX_TMP}\", \"${WORKSPACE}\"]",
                ),
        )
        .unwrap();
        let modified = PolicyDocumentV1::parse(&source.replace("512MiB", "1024MiB")).unwrap();
        let original_hash = document_hash(&original).unwrap();
        assert_eq!(original_hash, document_hash(&equivalent).unwrap());
        assert_ne!(original_hash, document_hash(&modified).unwrap());
    }

    #[test]
    fn exec_rules_preserve_archived_profile_digests_and_hash_rules() {
        for (source, baseline_digest) in [
            (
                include_str!("../../../profiles/python-code.toml"),
                "919554d80b700ec3954f66de3eb66349c52b632e71a98d3b42b6e02941c3d537",
            ),
            (
                include_str!("../../../profiles/macos/tool-execution.toml"),
                "f9f005d50b25fadedd28821f10e87f5b57e65a5cc9a4b43f0c1797ad74da8816",
            ),
            (
                include_str!("../../../profiles/windows/tool-execution.toml"),
                "94a297373d0823a9f5511bce8197d88034c87d4ff658c29c7de6e6ef489da09d",
            ),
        ] {
            let mut table: toml::Table = source.parse().unwrap();
            table.remove("exec_rules");
            if table["runtime"]["backend"].as_str() == Some("windows.mxc") {
                let current_without_rules =
                    PolicyDocumentV1::parse(&toml::to_string(&table).unwrap()).unwrap();
                assert_ne!(
                    document_hash(&current_without_rules).unwrap(),
                    baseline_digest
                );
                // Reconstruct the archived policy only for legacy digest compatibility.
                // The current Windows default deliberately omits this grant.
                table["filesystem"]["read_only_if_exists"]
                    .as_array_mut()
                    .unwrap()
                    .insert(0, toml::Value::String("${WORKSPACE}/.git".into()));
            }
            let source = toml::to_string(&table).unwrap();
            let legacy = PolicyDocumentV1::parse(&source).unwrap();
            assert_eq!(document_hash(&legacy).unwrap(), baseline_digest);

            if table["runtime"]["backend"].as_str() == Some("macos.seatbelt") {
                table["filesystem"].as_table_mut().unwrap().insert(
                    "read_write_files_if_exists".into(),
                    toml::Value::Array(vec![toml::Value::String("${WORKSPACE}/.git/HEAD".into())]),
                );
                let with_optional_files =
                    PolicyDocumentV1::parse(&toml::to_string(&table).unwrap()).unwrap();
                assert_ne!(
                    document_hash(&with_optional_files).unwrap(),
                    baseline_digest
                );
            }

            let configured = format!(
                "{source}\n[exec_rules]\ndefault = \"deny\"\nallowlist = [[\"git\", \"status\"]]\n"
            );
            let allow_status = PolicyDocumentV1::parse(&configured).unwrap();
            let allow_diff =
                PolicyDocumentV1::parse(&configured.replace("\"status\"", "\"diff\"")).unwrap();
            let configured_digest = document_hash(&allow_status).unwrap();
            assert_ne!(configured_digest, baseline_digest);
            assert_ne!(configured_digest, document_hash(&allow_diff).unwrap());
        }
    }

    #[test]
    fn backend_preference_order_affects_document_digest() {
        let source = include_str!("../../../profiles/python-code.toml");
        let auto = source.replace("backend = \"linux.process\"", "backend = \"auto\"");
        let linux_first = auto.replace(
            "preferred_backends = []",
            "preferred_backends = [\"linux.process\", \"macos.seatbelt\"]",
        );
        let macos_first = auto.replace(
            "preferred_backends = []",
            "preferred_backends = [\"macos.seatbelt\", \"linux.process\"]",
        );
        let linux_first = PolicyDocumentV1::parse(&linux_first).unwrap();
        let macos_first = PolicyDocumentV1::parse(&macos_first).unwrap();
        assert_ne!(
            document_hash(&linux_first).unwrap(),
            document_hash(&macos_first).unwrap()
        );
    }
}
