//! Inspect a bounded prefix without terminating TLS. Replay the exact bytes upstream.
use crate::Reason;
use tokio::io::{AsyncRead, AsyncReadExt};

const LIMIT: usize = 16 * 1024;

// rustls validates and reassembles the hello but exposes only the outer
// name. Walk the same bounded records to check extension IDs, never payload
// substrings. Stop at the first handshake even if more bytes were buffered.
fn offers_ech(mut records: &[u8]) -> Option<bool> {
    fn take<'a>(data: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
        let (head, tail) = data.split_at_checked(len)?;
        *data = tail;
        Some(head)
    }
    fn vector<'a>(data: &mut &'a [u8], wide: bool) -> Option<&'a [u8]> {
        let len = if wide {
            u16::from_be_bytes(take(data, 2)?.try_into().ok()?) as usize
        } else {
            take(data, 1)?[0] as usize
        };
        take(data, len)
    }

    let mut hello = Vec::new();
    loop {
        let header = take(&mut records, 5)?;
        if header[0] != 0x16 {
            return None;
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        hello.extend_from_slice(take(&mut records, len)?);
        if let Some(&[kind, high, mid, low]) = hello.first_chunk::<4>() {
            if kind != 1 || high != 0 {
                return None;
            }
            let end = 4 + u16::from_be_bytes([mid, low]) as usize;
            if hello.len() >= end {
                // Handshake header, legacy version and random.
                let mut body = hello.get(38..end)?;
                vector(&mut body, false)?; // session ID
                vector(&mut body, true)?; // cipher suites
                vector(&mut body, false)?; // compression methods
                let mut extensions = vector(&mut body, true)?;
                while !extensions.is_empty() {
                    let id = take(&mut extensions, 2)?;
                    if id == [0xfe, 0x0d] {
                        return Some(true);
                    }
                    vector(&mut extensions, true)?;
                }
                return Some(false);
            }
        }
    }
}

pub(crate) async fn checked_prefix(
    mut client: impl AsyncRead + Unpin,
    host: &str,
) -> Result<Vec<u8>, Reason> {
    let hostname = host.parse::<std::net::IpAddr>().is_err();
    let mut prefix = Vec::new();
    let mut parser = rustls::server::Acceptor::default();
    let mut buf = [0; 4096];
    while prefix.len() < LIMIT {
        let cap = buf.len().min(LIMIT - prefix.len());
        let n = client
            .read(&mut buf[..cap])
            .await
            .map_err(|_| Reason::TargetTlsError)?;
        if n == 0 {
            return Err(Reason::TargetTlsError);
        }
        prefix.extend_from_slice(&buf[..n]);
        if prefix[0] != 0x16 {
            return if hostname {
                Err(Reason::SniMismatch)
            } else {
                Ok(prefix)
            };
        }
        let mut input = &buf[..n];
        while !input.is_empty() {
            if parser
                .read_tls(&mut input)
                .map_err(|_| Reason::TargetTlsError)?
                == 0
            {
                return Err(Reason::TargetTlsError);
            }
            if let Some(hello) = parser.accept().map_err(|_| Reason::TargetTlsError)? {
                if hello.client_hello().server_name().map_or(hostname, |name| {
                    !name.trim_end_matches('.').eq_ignore_ascii_case(host)
                }) {
                    return Err(Reason::SniMismatch);
                }
                if hostname && offers_ech(&prefix).ok_or(Reason::TargetTlsError)? {
                    return Err(Reason::SniMismatch);
                }
                return Ok(prefix);
            }
        }
    }
    Err(Reason::TargetTlsError)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn matching_outer_name_cannot_hide_ech_across_records() {
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let mut client =
            rustls::ClientConnection::new(config.into(), "example.com".try_into().unwrap())
                .unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        // Split a valid hello into records, including inside the extension ID.
        let fragment = |data: &[u8], split: usize| {
            let mut result = Vec::new();
            for part in [&data[5..split], &data[split..]] {
                result.extend_from_slice(&data[..3]);
                result.extend_from_slice(&(part.len() as u16).to_be_bytes());
                result.extend_from_slice(part);
            }
            result
        };
        let plain = fragment(&wire, 24);
        assert_eq!(
            checked_prefix(&plain[..], "example.com").await.unwrap(),
            plain
        );
        let mut pos = 43;
        pos += 1 + wire[pos] as usize;
        pos += 2 + u16::from_be_bytes([wire[pos], wire[pos + 1]]) as usize;
        pos += 1 + wire[pos] as usize;
        let ech = [0xfe, 0x0d, 0, 11, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 42];
        for offset in [3, 7, pos] {
            let len = u16::from_be_bytes([wire[offset], wire[offset + 1]]) + ech.len() as u16;
            wire[offset..offset + 2].copy_from_slice(&len.to_be_bytes());
        }
        let split = wire.len() + 1;
        wire.extend_from_slice(&ech);
        for data in [&wire, &fragment(&wire, split)] {
            assert_eq!(
                checked_prefix(&data[..], "example.com").await,
                Err(Reason::SniMismatch)
            );
        }
    }

    #[tokio::test]
    async fn bounded_client_hello() {
        assert_eq!(
            checked_prefix(&b"plain"[..], "example.com").await,
            Err(Reason::SniMismatch)
        );
        for sni in [true, false] {
            let mut config = rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            config.enable_sni = sni;
            let mut client =
                rustls::ClientConnection::new(config.into(), "example.com".try_into().unwrap())
                    .unwrap();
            let mut data = Vec::new();
            client.write_tls(&mut data).unwrap();
            let result = checked_prefix(&data[..], "EXAMPLE.COM").await;
            if sni {
                assert_eq!(result.unwrap(), data);
            } else {
                assert_eq!(result, Err(Reason::SniMismatch));
                assert_eq!(checked_prefix(&data[..], "127.0.0.1").await.unwrap(), data);
            }
            assert_eq!(
                checked_prefix(&data[..], "other.example").await,
                Err(Reason::SniMismatch)
            );
            assert!(checked_prefix(&data[..data.len() - 1], "example.com")
                .await
                .is_err());
        }
        assert!(checked_prefix(&[0x16; LIMIT + 1][..], "x").await.is_err());
    }
}
