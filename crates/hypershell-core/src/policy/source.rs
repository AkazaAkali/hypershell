use super::{invalid, FsBackend, PolicyError, TmpMode, UnixMode};
use crate::capabilities::{Degrade, LandlockMode, NetMode};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Document {
    pub schema: u32,
    pub name: Option<String>,
    pub extends: Option<String>,
    pub abi_required: Option<u32>,
    pub landlock: Option<LandlockMode>,
    pub supervisor_required: Option<bool>,
    pub fs: Option<Fs>,
    pub net: Option<Net>,
    pub unix: Option<Unix>,
    pub limits: Option<LimitSource>,
    pub process: Option<Process>,
    pub degrade: Option<Degradation>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Fs {
    pub readonly: Option<Vec<String>>,
    pub writable: Option<Vec<String>>,
    pub deny: Option<Vec<String>>,
    pub tmp: Option<TmpMode>,
    pub backend: Option<FsBackend>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Net {
    pub mode: Option<NetMode>,
    pub connect_tcp: Option<Vec<u16>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Unix {
    pub mode: Option<UnixMode>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LimitSource {
    pub max_memory: Option<Quantity>,
    pub max_processes: Option<u64>,
    pub max_output_bytes: Option<u64>,
    pub timeout: Option<Quantity>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum Quantity {
    Integer(u64),
    Text(String),
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Process {
    pub clean_env: Option<bool>,
    pub no_new_privs: Option<bool>,
    pub interactive: Option<bool>,
    pub cleanup_scope: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Degradation {
    pub allow: Option<Vec<Degrade>>,
}

pub(super) fn parse(text: &str) -> Result<Document, PolicyError> {
    let doc: Document =
        toml::from_str(text).map_err(|e| invalid(format!("invalid policy TOML: {e}")))?;
    if doc.schema != 1 {
        return Err(invalid("policy schema must be 1"));
    }
    if let Some(name) = &doc.name {
        validate_name(name)?;
    }
    if let Some(parent) = &doc.extends {
        validate_name(parent)?;
    }
    if doc.abi_required == Some(0) {
        return Err(invalid("abi_required must be at least 1"));
    }
    Ok(doc)
}

pub(super) fn validate_name(name: &str) -> Result<(), PolicyError> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(invalid("profile references must be registry names (letters, digits, '-' or '_'), never file paths"));
    }
    Ok(())
}

pub(super) fn quantity(value: &Quantity, memory: bool) -> Result<u64, PolicyError> {
    let result = match value {
        Quantity::Integer(n) => *n,
        Quantity::Text(s) => {
            let (digits, suffix) =
                s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
            let number: u64 = digits
                .parse()
                .map_err(|_| invalid(format!("invalid quantity {s:?}")))?;
            let multiplier: u64 = if memory {
                match suffix {
                    "" | "B" => 1,
                    "K" | "KiB" => 1024,
                    "M" | "MiB" => 1024 * 1024,
                    "G" | "GiB" => 1024 * 1024 * 1024,
                    "T" | "TiB" => 1024 * 1024 * 1024 * 1024,
                    _ => return Err(invalid(format!("unsupported memory unit in {s:?}"))),
                }
            } else {
                match suffix {
                    "" | "ms" => 1,
                    "s" => 1000,
                    "m" => 60_000,
                    _ => return Err(invalid(format!("unsupported timeout unit in {s:?}"))),
                }
            };
            number
                .checked_mul(multiplier)
                .ok_or_else(|| invalid("limit overflows u64"))?
        }
    };
    positive(result, if memory { "max_memory" } else { "timeout" })
}

pub(super) fn positive(value: u64, field: &str) -> Result<u64, PolicyError> {
    if value == 0 {
        Err(invalid(format!("{field} must be greater than zero")))
    } else {
        Ok(value)
    }
}
