//! Length-prefixed controller messages and response dispatch.
use hypershell_core::policy::v1::Network;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{mpsc, Arc, Mutex},
};

use serde_json::Value;
use std::io::{self, Read, Write};

pub(crate) fn send(mut w: impl Write, x: &impl serde::Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(x)?;
    if bytes.len() > 32 * 1024 * 1024 {
        return Err(io::Error::other("oversized gateway message"));
    }
    w.write_all(&(bytes.len() as u32).to_le_bytes())?;
    w.write_all(&bytes)?;
    w.flush()
}
pub(crate) fn recv<T: serde::de::DeserializeOwned>(mut r: impl Read) -> io::Result<T> {
    let mut n = [0; 4];
    r.read_exact(&mut n)?;
    let len = u32::from_le_bytes(n) as usize;
    if len > 32 * 1024 * 1024 {
        return Err(io::Error::other("oversized gateway message"));
    }
    let mut bytes = vec![0; len];
    r.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}
pub(crate) type Ready = Result<(Value, Option<Vec<u8>>), String>;
#[derive(Serialize, Deserialize)]
pub(crate) enum Op {
    Prepare {
        id: String,
        policy: Box<Network>,
        audit: bool,
    },
    Finish {
        id: String,
        drained: bool,
    },
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Request {
    pub seq: u64,
    pub op: Op,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Response {
    pub seq: u64,
    pub result: Ready,
}

pub(crate) type Pending = Arc<Mutex<Option<HashMap<u64, mpsc::Sender<Ready>>>>>;
pub(crate) fn route(mut output: impl Read, pending: Pending) {
    while let Ok(Response { seq, result }) = recv(&mut output) {
        let Some(tx) = pending
            .lock()
            .unwrap()
            .as_mut()
            .and_then(|m| m.remove(&seq))
        else {
            break;
        };
        let _ = tx.send(result);
    }
    pending.lock().unwrap().take();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routes_reordered_frames_and_disconnects_waiters() {
        let mut bytes = Vec::new();
        let pending: Pending = Arc::new(Mutex::new(Some(HashMap::new())));
        let mut readers = Vec::new();
        for seq in 1..=3 {
            let (tx, rx) = mpsc::channel();
            pending.lock().unwrap().as_mut().unwrap().insert(seq, tx);
            readers.push(rx);
        }
        for seq in [2, 1] {
            send(
                &mut bytes,
                &Response {
                    seq,
                    result: Ok((Value::from(seq), None)),
                },
            )
            .unwrap();
        }
        route(bytes.as_slice(), pending);
        assert_eq!(readers[0].recv().unwrap().unwrap().0, 1);
        assert_eq!(readers[1].recv().unwrap().unwrap().0, 2);
        assert!(readers[2].recv().is_err());
    }
    #[test]
    fn control_pipe_preserves_network_defaults() {
        let policy = hypershell_core::policy::v1::PolicyDocumentV1::parse(include_str!(
            "../../../profiles/windows/network-proxy.toml"
        ))
        .unwrap()
        .network
        .unwrap();
        let mut bytes = Vec::new();
        send(
            &mut bytes,
            &Request {
                seq: 42,
                op: Op::Prepare {
                    id: "job".into(),
                    policy: Box::new(policy.clone()),
                    audit: true,
                },
            },
        )
        .unwrap();
        let Request { seq, op } = recv(&bytes[..]).unwrap();
        assert_eq!(seq, 42);
        let Op::Prepare {
            policy: decoded, ..
        } = op
        else {
            panic!("wrong operation")
        };
        assert_eq!(*decoded, policy);
        assert!(recv::<Network>(&u32::MAX.to_le_bytes()[..]).is_err());
    }
}
