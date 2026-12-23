//! Bounded runtime IPC framing.
//!
//! IPC accepts policy sources for trusted compilation, never external snapshots
//! as execution authorization.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;

pub const PROTOCOL_VERSION: u32 = 3;
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_JOB_OUTPUT_BYTES: usize = 1024 * 1024;
/// Base64-decoded `job.run.stdin` bytes are capped here so a payload file stays
/// small and finite (no streaming, no unbounded disk use).
pub const MAX_JOB_STDIN_BYTES: usize = 1024 * 1024;

fn default_output_page_bytes() -> usize {
    64 * 1024
}

/// Read one four-byte, big-endian length-prefixed UTF-8 JSON frame.
///
/// EOF is a clean end of stream only between frames. Empty and oversized frames
/// are rejected before allocating their bodies.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<serde_json::Value>> {
    let mut header = [0_u8; 4];
    loop {
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    reader.read_exact(&mut header[1..])?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame length must be between 1 and 8388608 bytes",
        ));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Serialize, write, and flush one complete frame without buffering over the limit.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let mut body = FrameBuffer(Vec::new());
    serde_json::to_writer(&mut body, value).map_err(|error| {
        io::Error::new(
            error.io_error_kind().unwrap_or(io::ErrorKind::InvalidData),
            error,
        )
    })?;
    writer.write_all(&(body.0.len() as u32).to_be_bytes())?;
    writer.write_all(&body.0)?;
    writer.flush()
}

struct FrameBuffer(Vec<u8>);

impl Write for FrameBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_FRAME_BYTES - self.0.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "serialized IPC frame exceeds 8388608 bytes",
            ));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub message: Message,
}

// Each request declares its wire name and whether it is implemented/advertised.
// Adding a variant also requires a handler through Controller's exhaustive match.
macro_rules! messages {
    ($($variant:ident($wire:literal, $advertised:literal) $body:tt),* $(,)?) => {
        /// Client input, never a trusted compiled policy or execution plan.
        #[derive(Clone, Debug, Deserialize, Serialize)]
        #[serde(tag = "type", deny_unknown_fields)]
        pub enum Message {
            $(#[serde(rename = $wire)] $variant $body),*
        }
        impl Message {
            const METHODS: &'static [(&'static str, bool)] = &[$(($wire, $advertised)),*];

            pub fn features() -> Vec<&'static str> {
                // exec identifies the execution capability, not a request method.
                std::iter::once("exec")
                    .chain(Self::METHODS.iter().filter_map(|&(name, advertised)| advertised.then_some(name)))
                    .collect()
            }
        }
    };
}

// A missing field is ordinary. Explicit null must not opt out of credential checks.
fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Box<str>>, D::Error> {
    Box::<str>::deserialize(d).map(Some)
}

/// Boxed as a unit so small requests such as job.output stay compact.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobRun {
    pub instance_id: String,
    pub generation: u64,
    #[serde(default)]
    pub restrictions: crate::policy::JobRestrictions,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub credential_ref: Option<Box<str>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub credential_env: Option<Box<str>>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub call: Option<String>,
    #[serde(default)]
    pub args: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    pub pool: Option<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_output_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu_percent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_processes: Option<u64>,
    // Older proto=3 services reject unknown fields, even when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stream_output: bool,
    #[serde(default)]
    pub stdin: Option<String>,
}

messages! {
    Hello("hello", false) { proto: u32 },
    PolicyRegister("policy.register", true) {
        #[serde(default)]
        profile: Option<String>,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        workspace: Option<PathBuf>,
        #[serde(default)]
        agent_root: Option<PathBuf>,
    },
    PolicyForget("policy.forget", true) { instance_id: String, generation: u64 },
    JobRun("job.run", true) (Box<JobRun>),
    JobOutput("job.output", true) {
        job_id: String,
        #[serde(default)]
        stdout_offset: usize,
        #[serde(default)]
        stderr_offset: usize,
        #[serde(default = "default_output_page_bytes")]
        max_bytes: usize,
        #[serde(default)]
        timeout_ms: u64,
    },
    JobWait("job.wait", true) {
        job_id: String,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    JobKill("job.kill", true) { job_id: String },
    JobInspect("job.inspect", true) { job_id: String },
    JobList("job.list", true) {},
    JobForget("job.forget", true) { job_id: String },
    PoolEnsure("pool.ensure", false) {
        #[serde(default)]
        profile: Option<String>,
        #[serde(default)]
        workers: Option<u32>,
    },
    PoolDrop("pool.drop", false) {
        #[serde(default)]
        profile: Option<String>,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Response {
    pub id: Option<u64>,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(flatten)]
    pub data: serde_json::Value,
}

impl Response {
    pub fn new(id: u64, kind: &str, data: serde_json::Value) -> Self {
        Self {
            id: Some(id),
            kind: kind.to_owned(),
            data,
        }
    }

    pub fn error(id: Option<u64>, code: &str, message: impl Into<String>, exit_code: i32) -> Self {
        Self {
            id,
            kind: "error".to_owned(),
            data: serde_json::json!({
                "code": code,
                "message": message.into(),
                "exit_code": exit_code,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PolicyDeclaration;
    use serde_json::json;
    use std::io::Cursor;

    #[test]
    fn interface_names_and_advertising_are_derived_from_the_same_declaration() {
        let supported = serde_json::to_value(Message::JobList {}).unwrap();
        assert!(Message::features().contains(&supported["type"].as_str().unwrap()));
        let hello = serde_json::to_value(Message::Hello {
            proto: PROTOCOL_VERSION,
        })
        .unwrap();
        assert!(!Message::features().contains(&hello["type"].as_str().unwrap()));
    }

    #[test]
    fn request_schema_method_names_match_the_declaration() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/protocol.schema.json")).unwrap();
        let names: std::collections::BTreeSet<_> = schema["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                schema
                    .pointer(entry["$ref"].as_str().unwrap().strip_prefix('#').unwrap())
                    .unwrap()["properties"]["type"]["const"]
                    .as_str()
                    .unwrap()
            })
            .collect();
        assert_eq!(
            names,
            Message::METHODS.iter().map(|&(name, _)| name).collect()
        );
    }

    // Serde supplies the full wire-name list on an unknown variant. No third
    // hand-maintained enum list, source parser, or production reflection API.
    #[derive(Debug)]
    struct Variants(&'static [&'static str]);
    impl std::fmt::Display for Variants {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("enum names")
        }
    }
    impl std::error::Error for Variants {}
    impl serde::de::Error for Variants {
        fn custom<T: std::fmt::Display>(_: T) -> Self {
            Self(&[])
        }
        fn unknown_variant(_: &str, names: &'static [&'static str]) -> Self {
            Self(names)
        }
    }
    fn variant_names<T: serde::de::DeserializeOwned>(tag: Option<&str>) -> &'static [&'static str] {
        use serde::de::value::{MapDeserializer, StrDeserializer};
        let result = match tag {
            Some(tag) => T::deserialize(MapDeserializer::<_, Variants>::new(std::iter::once((
                tag,
                "__contract_unknown__",
            )))),
            None => T::deserialize(StrDeserializer::<Variants>::new("__contract_unknown__")),
        };
        let names = result.err().unwrap().0;
        assert!(!names.is_empty(), "Serde did not expose the enum names");
        names
    }

    #[test]
    fn sdk_contract() {
        use crate::{
            control::MAX_WAIT_MS,
            execution::{CleanupScope, JobState, TerminationReason},
        };
        let requests: Vec<_> = request_samples()
            .into_iter()
            .map(|mut value| {
                value["id"] = 1.into();
                let value = serde_json::to_value(serde_json::from_value::<Request>(value).unwrap())
                    .unwrap();
                let required: Vec<_> = value
                    .as_object()
                    .unwrap()
                    .keys()
                    .filter(|key| {
                        let mut omitted = value.clone();
                        omitted.as_object_mut().unwrap().remove(*key);
                        serde_json::from_value::<Request>(omitted).is_err()
                    })
                    .cloned()
                    .collect();
                json!({"value":value, "required":required})
            })
            .collect();
        let names: std::collections::BTreeSet<_> = requests
            .iter()
            .map(|r| r["value"]["type"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), Message::METHODS.len());
        println!(
            "SDK_CONTRACT={}",
            json!({
                "proto":PROTOCOL_VERSION, "max_frame_bytes":MAX_FRAME_BYTES,
                "max_output_bytes":MAX_JOB_OUTPUT_BYTES, "max_wait_ms":MAX_WAIT_MS,
                "features":Message::features(), "requests":requests,
                "states":variant_names::<JobState>(None),
                "reasons":variant_names::<TerminationReason>(Some("kind")),
                "cleanup_scopes":variant_names::<CleanupScope>(None),
            })
        );
    }

    struct Fragments<T> {
        inner: T,
        interrupt: bool,
    }

    impl<T: Read> Read for Fragments<T> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if std::mem::take(&mut self.interrupt) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let length = buffer.len().min(1);
            self.inner.read(&mut buffer[..length])
        }
    }

    impl<T: Write> Write for Fragments<T> {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            if std::mem::take(&mut self.interrupt) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.inner.write(&buffer[..buffer.len().min(2)])
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    #[test]
    fn write_frame_flushes_buffered_output() {
        let frame = json!({"id": 1, "type": "hello_ok"});
        let mut writer = io::BufWriter::new(Vec::new());
        write_frame(&mut writer, &frame).unwrap();
        let mut input = writer.get_ref().as_slice();
        assert_eq!(read_frame(&mut input).unwrap(), Some(frame));
    }

    #[test]
    fn frame_round_trips_fragmented_reads_and_writes_and_clean_eof() {
        let first = json!({"id": 7, "type": "hello", "proto": PROTOCOL_VERSION});
        let second = json!({"message": "中文\n\u{0}", "bytes": [0, 255]});
        let mut writer = Fragments {
            inner: Vec::new(),
            interrupt: true,
        };
        write_frame(&mut writer, &first).unwrap();
        write_frame(&mut writer, &second).unwrap();
        let first_length = u32::from_be_bytes(writer.inner[..4].try_into().unwrap());
        assert_eq!(
            first_length as usize,
            serde_json::to_vec(&first).unwrap().len()
        );
        let mut reader = Fragments {
            inner: Cursor::new(writer.inner),
            interrupt: true,
        };
        assert_eq!(read_frame(&mut reader).unwrap(), Some(first));
        assert_eq!(read_frame(&mut reader).unwrap(), Some(second));
        assert_eq!(read_frame(&mut reader).unwrap(), None);
    }

    #[test]
    fn eof_is_clean_only_before_the_header() {
        assert_eq!(read_frame(&mut Cursor::new([])).unwrap(), None);
        for bytes in [
            vec![0],
            vec![0, 0],
            vec![0, 0, 0],
            vec![0, 0, 0, 2],
            vec![0, 0, 0, 2, b'{'],
        ] {
            assert_eq!(
                read_frame(&mut Cursor::new(bytes)).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[test]
    fn invalid_lengths_are_rejected_before_reading_a_body() {
        for length in [0, MAX_FRAME_BYTES as u32 + 1, u32::MAX] {
            let mut reader = Cursor::new(length.to_be_bytes());
            assert_eq!(
                read_frame(&mut reader).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(reader.position(), 4);
        }
    }

    #[test]
    fn invalid_json_and_utf8_are_invalid_data() {
        for body in [b"{".as_slice(), b"{} {}", &[0xff], b"null trailing"] {
            let mut bytes = (body.len() as u32).to_be_bytes().to_vec();
            bytes.extend_from_slice(body);
            assert_eq!(
                read_frame(&mut Cursor::new(bytes)).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn maximum_frame_length_is_inclusive() {
        let value = "x".repeat(MAX_FRAME_BYTES - 2);
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &value).unwrap();
        assert_eq!(bytes.len(), 4 + MAX_FRAME_BYTES);
        assert_eq!(read_frame(&mut Cursor::new(bytes)).unwrap().unwrap(), value);
    }

    #[test]
    fn oversized_serialization_does_not_write_a_partial_frame() {
        let mut output = Vec::new();
        let error = write_frame(&mut output, &"x".repeat(MAX_FRAME_BYTES - 1)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(output.is_empty());
    }

    #[test]
    fn serialization_errors_do_not_write_a_partial_frame() {
        struct Invalid;
        impl Serialize for Invalid {
            fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("invalid test value"))
            }
        }
        let mut output = Vec::new();
        assert_eq!(
            write_frame(&mut output, &Invalid).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(output.is_empty());
    }

    fn request_samples() -> Vec<serde_json::Value> {
        vec![
            json!({"type":"hello","proto":PROTOCOL_VERSION}),
            json!({"type":"policy.register"}),
            json!({"type":"policy.forget","instance_id":"instance","generation":2}),
            json!({"type":"job.run","instance_id":"instance","generation":2,"argv":["/bin/echo","ok"]}),
            json!({"type":"job.run","instance_id":"instance","generation":2,"argv":["/bin/echo","ok"],"stream_output":true,"max_memory_bytes":4096,"max_cpu_percent":100,"max_processes":1}),
            json!({"type":"job.run","instance_id":"instance","generation":2,"argv":["/bin/true"],
                "credential_ref":"sk-tool-0123456789abcdef0123456789abcdef"}),
            json!({"type":"job.run","instance_id":"instance","generation":2,"argv":["/bin/true"],
                "credential_ref":"sk-tool-0123456789abcdef0123456789abcdef","credential_env":"API_TOKEN"}),
            json!({"type":"job.run","instance_id":"instance","generation":2,"code":"print(1)","pool":"python-code"}),
            json!({"type":"job.run","instance_id":"instance","generation":2,"path":"/usr/share/example.py"}),
            json!({"type":"job.run","instance_id":"instance","generation":2,"call":"json:dumps","args":{"obj":[1,true,null]}}),
            json!({"type":"job.run","instance_id":"instance","generation":2,"argv":["/bin/true"],"restrictions":{"filesystem":{"read_write":["/srv/work"],"add_read_only":["/opt/sdk"],"add_read_write":["/srv/cache"]}}}),
            json!({"type":"job.wait","job_id":"opaque"}),
            json!({"type":"job.output","job_id":"opaque"}),
            json!({"type":"job.kill","job_id":"opaque"}),
            json!({"type":"job.inspect","job_id":"opaque"}),
            json!({"type":"pool.ensure"}),
            json!({"type":"pool.drop"}),
            json!({"type":"job.list"}),
            json!({"type":"job.forget","job_id":"opaque"}),
        ]
    }

    #[test]
    fn request_messages_use_explicit_wire_names_and_optional_defaults() {
        for message in request_samples() {
            let mut input = message;
            input["id"] = 9.into();
            let request: Request = serde_json::from_value(input.clone()).unwrap();
            assert_eq!(request.id, 9);
            let output = serde_json::to_value(request).unwrap();
            assert_eq!(output["type"], input["type"]);
            assert_eq!(output["id"], 9);
            if input["type"] == "job.run" {
                for field in [
                    "stream_output",
                    "credential_ref",
                    "credential_env",
                    "max_memory_bytes",
                    "max_cpu_percent",
                    "max_processes",
                ] {
                    assert_eq!(output.get(field), input.get(field));
                }
            }
        }
        let request: Request = serde_json::from_value(json!({
            "id":1,"type":"job.run","instance_id":"instance","generation":3,"argv":["/bin/true"],
            "env":{"LANG":"C"},"cwd":"/tmp","timeout_ms":4,"max_output_bytes":5,"stdin":"aGk="
        }))
        .unwrap();
        let Message::JobRun(job) = request.message else {
            panic!("unexpected request variant");
        };
        let JobRun {
            env,
            cwd,
            timeout_ms,
            max_output_bytes,
            stdin,
            ..
        } = *job;
        assert_eq!(env.unwrap()["LANG"], "C");
        assert_eq!(cwd.unwrap(), PathBuf::from("/tmp"));
        assert_eq!(timeout_ms, Some(4));
        assert_eq!(max_output_bytes, Some(5));
        assert_eq!(stdin.as_deref(), Some("aGk="));
    }

    #[test]
    fn request_messages_reject_unknown_or_mistyped_fields() {
        for input in [
            json!({"type":"hello","proto":PROTOCOL_VERSION}),
            json!({"id":null,"type":"hello","proto":PROTOCOL_VERSION}),
            json!({"id":-1,"type":"hello","proto":PROTOCOL_VERSION}),
            json!({"id":1,"type":"hello","proto":"1"}),
            json!({"id":1,"type":"hello","proto":PROTOCOL_VERSION,"unknown":true}),
            json!({"id":1,"type":"policy.register","snapshot":{}}),
            json!({"id":1,"type":"job.run","generation":1,"argv":["/bin/true"],"unchecked":true}),
            json!({"id":1,"type":"job.run","generation":1,"code":1}),
            json!({"id":1,"type":"job.run","generation":1,"path":[]}),
            json!({"id":1,"type":"job.run","generation":1,"call":"json:dumps","args":[]}),
            json!({"id":1,"type":"job.run","generation":1,"code":"pass","pool":1}),
            json!({"id":1,"type":"job.wait","job_id":1}),
            json!({"id":1,"type":"job.run","instance_id":"instance","generation":1,"argv":["cmd"],"stream_output":1}),
            json!({"id":1,"type":"job.output","job_id":"opaque","stdout_offset":-1}),
            json!({"id":1,"type":"job.output","job_id":"opaque","stderr_offset":null}),
            json!({"id":1,"type":"job.output","job_id":"opaque","max_bytes":true}),
            json!({"id":1,"type":"job.output","job_id":"opaque","offset":1}),
            json!({"id":1,"type":"job.list","job_id":"opaque"}),
            json!({"id":1,"type":"pool.drop","workers":1}),
            json!({"id":1,"type":"unknown"}),
        ] {
            assert!(
                serde_json::from_value::<Request>(input.clone()).is_err(),
                "accepted {input}"
            );
        }
    }

    #[test]
    fn responses_flatten_data_and_preserve_request_ids() {
        assert_eq!(
            serde_json::to_value(Response::new(
                7,
                "hello_ok",
                json!({"proto":PROTOCOL_VERSION})
            ))
            .unwrap(),
            json!({"id":7,"type":"hello_ok","proto":PROTOCOL_VERSION})
        );
        assert_eq!(
            serde_json::to_value(Response::error(
                Some(8),
                "invalid_request",
                "bad input",
                126
            ))
            .unwrap(),
            json!({"id":8,"type":"error","code":"invalid_request","message":"bad input","exit_code":126})
        );
        let error = Response::error(None, "frame", "bad frame", 125);
        let value = serde_json::to_value(error).unwrap();
        assert!(value["id"].is_null());
        let response: Response = serde_json::from_value(value).unwrap();
        assert_eq!(response.kind, "error");
        assert_eq!(response.data["code"], "frame");
    }

    #[test]
    fn policy_registration_requires_a_declaration_instead_of_a_snapshot() {
        let source = include_str!("../../../profiles/python-code.toml");
        let request: Request = serde_json::from_value(json!({
            "id": 1, "type": "policy.register", "source": source, "agent_root": "/tmp",
        }))
        .unwrap();
        let Message::PolicyRegister {
            source: Some(text),
            agent_root,
            ..
        } = request.message
        else {
            panic!("unexpected message");
        };
        assert_eq!(agent_root.as_deref(), Some(std::path::Path::new("/tmp")));
        assert_eq!(
            PolicyDeclaration::parse(&text)
                .unwrap()
                .document_hash()
                .len(),
            64
        );
    }
}
