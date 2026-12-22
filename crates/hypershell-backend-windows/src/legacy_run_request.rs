//! Wire framing for the local Legacy broker. A decoded request is only
//! intent: it is never authority to launch or to change ACLs.
use serde::{Deserialize, Serialize};
use std::io;

const MAGIC: &[u8; 8] = b"HSLIPC1\0";
const HEADER: usize = MAGIC.len() + 1 + 4;
pub(crate) const MAX_MESSAGE: usize = 32 * 1024;
const MAX_ARGS: usize = 256;
pub(crate) const MAX_INPUT: usize = 1024 * 1024;
const RUN: u8 = 1;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrialBinding {
    // The program is only a comparison claim. With an installer-scoped
    // registration, the workspace is a selection beneath the pinned parent;
    // the broker independently checks the native chain and authenticated owner.
    pub(crate) program: String,
    pub(crate) workspace: String,
    pub(crate) document_hash: String,
    #[serde(default)]
    pub(crate) stdin_length: u32,
    #[serde(default)]
    pub(crate) timeout_ms: Option<u64>,
    #[serde(default)]
    pub(crate) max_output_bytes: Option<u64>,
    #[serde(default)]
    pub(crate) max_memory_bytes: Option<u64>,
    #[serde(default)]
    pub(crate) max_cpu_percent: Option<u64>,
    #[serde(default)]
    pub(crate) max_processes: Option<u64>,
}
impl TrialBinding {
    pub(crate) fn resources(
        &self,
    ) -> io::Result<hypershell_core::execution::ResolvedResourceLimits> {
        crate::job::resolve_limits(hypershell_core::execution::JobResourceLimits {
            max_memory_bytes: self.max_memory_bytes,
            max_cpu_percent: self.max_cpu_percent,
            max_processes: self.max_processes,
        })
        .map_err(|_| invalid("invalid Legacy resource limits"))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunIntent {
    // Trusted service-side registration identifier. Not a path or a policy
    // document; the broker must independently resolve it to an approved plan.
    pub(crate) registration: String,
    // Broker-generated generation forwarded by the client, never an override.
    pub(crate) generation: u64,
    // Only argv tail. The executable, workspace scope, account, environment,
    // flows, and policy all come from the installed service registration.
    pub(crate) args: Vec<String>,
    pub(crate) trial: TrialBinding,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn valid_registration_id(value: &str) -> bool {
    let name = value.as_bytes();
    (1..=64).contains(&name.len())
        && (name[0].is_ascii_lowercase() || name[0].is_ascii_digit())
        && name
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
}

fn validate(intent: &RunIntent) -> io::Result<()> {
    if !valid_registration_id(&intent.registration) || intent.generation == 0 {
        return Err(invalid("invalid Legacy registration identity"));
    }
    if intent.args.len() > MAX_ARGS
        || intent.args.iter().any(|arg| arg.contains('\0'))
        || intent
            .args
            .iter()
            .map(|arg| arg.encode_utf16().count() + 1)
            .sum::<usize>()
            > 16_384
    {
        return Err(invalid("Legacy argument limits exceeded"));
    }
    let binding = &intent.trial;
    binding.resources()?;
    if [&binding.program, &binding.workspace]
        .into_iter()
        .any(|path| path.is_empty() || path.len() > 2048 || path.contains('\0'))
        || binding.stdin_length as usize > MAX_INPUT
        // The broker applies the installed policy ceiling after authentication.
        || binding.timeout_ms == Some(0)
        || binding
            .max_output_bytes
            .is_some_and(|value| value > 2 * 1024 * 1024)
        || binding.document_hash.len() != 64
        || !binding
            .document_hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(invalid("invalid Legacy trial comparison claims"));
    }
    Ok(())
}

pub(crate) fn decode(message: &[u8]) -> io::Result<RunIntent> {
    if !(HEADER..=MAX_MESSAGE).contains(&message.len()) || !message.starts_with(MAGIC) {
        return Err(invalid("invalid Legacy request frame"));
    }
    if message[MAGIC.len()] != RUN {
        return Err(invalid("unrecognized Legacy request type"));
    }
    let declared = u32::from_le_bytes(message[HEADER - 4..HEADER].try_into().unwrap()) as usize;
    if declared != message.len() - HEADER {
        return Err(invalid("Legacy request payload length mismatch"));
    }
    let value = serde_json::from_slice(&message[HEADER..])
        .map_err(|_| invalid("invalid Legacy run fields"))?;
    validate(&value)?;
    Ok(value)
}

pub(crate) fn encode(intent: &RunIntent) -> io::Result<Vec<u8>> {
    validate(intent)?;
    let payload =
        serde_json::to_vec(intent).map_err(|_| invalid("cannot encode Legacy run fields"))?;
    if payload.len() > MAX_MESSAGE - HEADER {
        return Err(invalid("Legacy run frame is too large"));
    }
    let mut message = Vec::with_capacity(HEADER + payload.len());
    message.extend_from_slice(MAGIC);
    message.push(RUN);
    message.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    message.extend_from_slice(&payload);
    Ok(message)
}

#[cfg(test)]
pub(crate) fn test_binding() -> TrialBinding {
    TrialBinding {
        program: r"C:\fixture\payload.exe".into(),
        workspace: r"C:\fixture\work".into(),
        document_hash: "48".repeat(32),
        stdin_length: 0,
        timeout_ms: None,
        max_output_bytes: None,
        max_memory_bytes: None,
        max_cpu_percent: None,
        max_processes: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known() -> RunIntent {
        RunIntent {
            registration: "fixture-1".into(),
            generation: 70,
            trial: test_binding(),
            args: vec![
                "".into(),
                "有空格 的字符串".into(),
                "literal \"quoted\"".into(),
            ],
        }
    }

    fn frame(payload: &str) -> Vec<u8> {
        let mut buf = Vec::from(MAGIC.as_slice());
        buf.push(RUN);
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload.as_bytes());
        buf
    }

    #[test]
    fn broker_defaults_and_rejections() {
        let mut wire = serde_json::to_value(known()).unwrap();
        for field in ["max_memory_bytes", "max_cpu_percent", "max_processes"] {
            wire["trial"].as_object_mut().unwrap().remove(field);
        }
        let decoded = decode(&frame(&wire.to_string())).unwrap();
        let limits = decoded.trial.resources().unwrap();
        assert_eq!(limits.max_memory_bytes, 2 << 30);
        assert_eq!(limits.max_cpu_percent, 50);
        assert_eq!(limits.max_processes, 128);
        for (key, value) in [
            ("max_memory_bytes", 0),
            ("max_memory_bytes", 1),
            ("max_cpu_percent", 0),
            ("max_cpu_percent", 101),
            ("max_processes", 0),
            ("max_processes", u32::MAX),
        ] {
            let mut invalid = wire.clone();
            invalid["trial"][key] = value.into();
            assert!(decode(&frame(&invalid.to_string())).is_err());
        }
    }

    #[test]
    fn preserves_argument_boundaries_and_unicode() {
        let value = known();
        assert_eq!(decode(&encode(&value).unwrap()).unwrap(), value);
    }

    #[test]
    fn trial_timeout_is_optional_and_positive() {
        let mut request = known();
        for timeout in [None, Some(1), Some(900_000)] {
            request.trial.timeout_ms = timeout;
            assert_eq!(decode(&encode(&request).unwrap()).unwrap(), request);
        }
        request.trial.timeout_ms = Some(0);
        assert!(encode(&request).is_err());
    }

    #[test]
    fn rejects_malformed_truncated_and_oversized_frames() {
        let buf = encode(&known()).unwrap();
        assert!(decode(&buf[..buf.len() - 1]).is_err());
        let mut long = buf.clone();
        long.push(b' ');
        assert!(decode(&long).is_err());
        let mut unknown = buf;
        unknown[MAGIC.len()] += 1;
        assert!(decode(&unknown).is_err());
        assert!(decode(&vec![0; MAX_MESSAGE + 1]).is_err());
    }

    #[test]
    fn refuses_sender_chosen_authority_and_unknown_fields() {
        let valid = serde_json::to_string(&known()).unwrap();
        for field in [
            r#""account":"Other""#,
            r#""cwd":"C:\\work""#,
            r#""program":"C:\\program.exe""#,
            r#""environment":{"PATH":"C:\\bad"}"#,
            r#""network":"unrestricted""#,
            r#""registration":"other""#,
        ] {
            let input = format!("{},{}{}", valid.strip_suffix('}').unwrap(), field, "}");
            assert!(decode(&frame(&input)).is_err());
        }
        let mut unbound = serde_json::to_value(known()).unwrap();
        unbound.as_object_mut().unwrap().remove("trial");
        assert!(decode(&frame(&unbound.to_string())).is_err());
    }

    #[test]
    fn refuses_invalid_ids_generation_and_arguments() {
        for name in ["", "../host", r"C:\host", "a.b", "-label", "Upper", "词"] {
            assert!(
                encode(&RunIntent {
                    registration: name.into(),
                    ..known()
                })
                .is_err()
            );
        }
        assert!(
            encode(&RunIntent {
                generation: 0,
                ..known()
            })
            .is_err()
        );
        for args in [
            vec!["\0".into()],
            vec!["".into(); MAX_ARGS + 1],
            vec!["a".repeat(16_384)],
        ] {
            assert!(encode(&RunIntent { args, ..known() }).is_err());
        }
    }
}
