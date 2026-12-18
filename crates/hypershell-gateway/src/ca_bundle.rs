//! Managed-proxy CA public-file construction.
//!
//! The proxy CA private key stays with the backend that generated it. Only the
//! standalone public certificate and a replacement trust bundle are written to
//! the host runtime directory mounted read-only at the same path in a sandbox.
//! External bundles are parsed and re-encoded so only valid X.509 certificates
//! leave the host trust source.

use std::{
    collections::HashSet,
    env, fs, io,
    io::BufReader,
    path::{Path, PathBuf},
};
#[cfg(unix)]
use std::{
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};

#[cfg(unix)]
pub(crate) const PROXY_CA_FILE: &str = "proxy-ca.pem";
#[cfg(unix)]
pub(crate) const PROXY_CA_BUNDLE_FILE: &str = "proxy-ca-bundle.pem";

const MAX_SYSTEM_CA_BYTES: u64 = 16 * 1024 * 1024;
const MAX_INHERITED_CA_BYTES: u64 = 4 * 1024 * 1024;
const MAX_UPSTREAM_CA_BYTES: usize = 32 * 1024 * 1024;
const MAX_UPSTREAM_CA_DIR_FILES: usize = 1024;
#[cfg(unix)]
const SYSTEM_CA_BUNDLES: [&str; 3] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];
const INHERITED_CA_ENV_KEYS: [&str; 12] = [
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GIT_SSL_CAINFO",
    "AWS_CA_BUNDLE",
    "DENO_CERT",
    "CARGO_HTTP_CAINFO",
    "PIP_CERT",
    "BUNDLE_SSL_CA_CERT",
    "npm_config_cafile",
    "NPM_CONFIG_CAFILE",
];
const UPSTREAM_CA_ENV_KEYS: [&str; 2] = ["HYPERSHELL_UPSTREAM_CA", "HYPERSHELL_MITM_UPSTREAM_CA"];
const UPSTREAM_CA_DIR_ENV_KEYS: [&str; 2] = [
    "HYPERSHELL_UPSTREAM_CA_DIR",
    "HYPERSHELL_MITM_UPSTREAM_CA_DIR",
];

#[cfg(unix)]
static CA_RUNTIME_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct PublicCaDirectory {
    path: PathBuf,
    device: u64,
    inode: u64,
    cleaned: bool,
}

#[cfg(unix)]
impl PublicCaDirectory {
    pub(crate) fn create() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let base = PathBuf::from("/tmp");
        #[cfg(not(target_os = "linux"))]
        let base = env::temp_dir();
        Self::create_in(&base)
    }

    fn create_in(base: &Path) -> io::Result<Self> {
        let pid = std::process::id();
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut last_error = None;
        for _ in 0..16 {
            let sequence = CA_RUNTIME_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("hypershell-gateway-ca-{pid}-{stamp}-{sequence}"));
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o755);
            match builder.create(&path) {
                Ok(()) => {
                    let initialized = (|| {
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
                        let metadata = fs::symlink_metadata(&path)?;
                        if !metadata.file_type().is_dir() {
                            return Err(io::Error::other(
                                "managed proxy CA runtime path is not a directory",
                            ));
                        }
                        Ok((metadata.dev(), metadata.ino()))
                    })();
                    return match initialized {
                        Ok((device, inode)) => Ok(Self {
                            path,
                            device,
                            inode,
                            cleaned: false,
                        }),
                        Err(error) => {
                            let _ = fs::remove_dir(&path);
                            Err(error)
                        }
                    };
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    last_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "cannot allocate managed proxy CA runtime directory",
            )
        }))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn cleanup(&mut self) -> io::Result<()> {
        if self.cleaned {
            return Ok(());
        }
        let metadata = fs::symlink_metadata(&self.path)?;
        if !metadata.file_type().is_dir()
            || metadata.dev() != self.device
            || metadata.ino() != self.inode
        {
            return Err(io::Error::other(
                "managed proxy CA runtime directory identity changed",
            ));
        }
        for name in [PROXY_CA_FILE, PROXY_CA_BUNDLE_FILE] {
            match fs::remove_file(self.path.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        fs::remove_dir(&self.path)?;
        self.cleaned = true;
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for PublicCaDirectory {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

#[cfg(unix)]
pub(crate) fn write_public_ca_files(
    directory: &Path,
    proxy_ca_pem: &[u8],
) -> io::Result<(PathBuf, PathBuf)> {
    let proxy_ca_pem = canonicalize_ca_pem(proxy_ca_pem).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "managed proxy CA does not contain a PEM certificate",
        )
    })?;

    let certificate = directory.join(PROXY_CA_FILE);
    let bundle = directory.join(PROXY_CA_BUNDLE_FILE);
    write_public_file(&certificate, &proxy_ca_pem)?;
    let combined = combined_ca_bundle(&proxy_ca_pem);
    if let Err(error) = write_public_file(&bundle, &combined) {
        let _ = fs::remove_file(&certificate);
        return Err(error);
    }
    Ok((certificate, bundle))
}

#[cfg(unix)]
fn combined_ca_bundle(proxy_ca_pem: &[u8]) -> Vec<u8> {
    client_ca_bundle_from(platform_ca_bundle(), proxy_ca_pem)
}

#[cfg(any(unix, test))]
fn client_ca_bundle_from(mut bundle: Vec<u8>, proxy_ca_pem: &[u8]) -> Vec<u8> {
    bundle.extend_from_slice(proxy_ca_pem);
    bundle
}

// The AppContainer cannot read arbitrary controller paths. Transfer only
// canonical public certificates in the gateway's read-only bootstrap file.
#[cfg(windows)]
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UpstreamCaBundle(String);

#[cfg(windows)]
static CONTROLLER_CA: std::sync::OnceLock<UpstreamCaBundle> = std::sync::OnceLock::new();

#[cfg(windows)]
impl UpstreamCaBundle {
    pub fn from_controller() -> io::Result<Self> {
        String::from_utf8(upstream_ca_bundle()?)
            .map(Self)
            .map_err(io::Error::other)
    }

    pub fn install(self) -> io::Result<()> {
        CONTROLLER_CA
            .set(self)
            .map_err(|_| io::Error::other("gateway CA already installed"))
    }
}

pub(crate) fn upstream_ca_bundle() -> io::Result<Vec<u8>> {
    #[cfg(windows)]
    if let Some(bundle) = CONTROLLER_CA.get() {
        return Ok(bundle.0.as_bytes().to_vec());
    }
    let bundle = platform_ca_bundle();
    let files = env_ca_paths(&UPSTREAM_CA_ENV_KEYS);
    let directories = env_ca_paths(&UPSTREAM_CA_DIR_ENV_KEYS);
    if bundle.len() > MAX_UPSTREAM_CA_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("upstream CA bundle exceeds {MAX_UPSTREAM_CA_BYTES} bytes"),
        ));
    }
    if files.is_empty() && directories.is_empty() {
        return Ok(bundle);
    }
    append_upstream_sources(bundle, &files, &directories)
}

pub(crate) fn has_explicit_upstream_ca_config() -> bool {
    !env_ca_paths(&UPSTREAM_CA_ENV_KEYS).is_empty()
        || !env_ca_paths(&UPSTREAM_CA_DIR_ENV_KEYS).is_empty()
}

pub(crate) fn validate_upstream_ca_config() -> io::Result<()> {
    let files = env_ca_paths(&UPSTREAM_CA_ENV_KEYS);
    let directories = env_ca_paths(&UPSTREAM_CA_DIR_ENV_KEYS);
    if files.is_empty() && directories.is_empty() {
        return Ok(());
    }
    append_upstream_sources(Vec::new(), &files, &directories).map(|_| ())
}

fn platform_ca_bundle() -> Vec<u8> {
    #[cfg(unix)]
    let system = SYSTEM_CA_BUNDLES.iter().map(PathBuf::from);
    #[cfg(windows)]
    let system = std::iter::empty();
    platform_ca_bundle_from(system, env_ca_paths(&INHERITED_CA_ENV_KEYS))
}

fn platform_ca_bundle_from(
    system_bundles: impl IntoIterator<Item = PathBuf>,
    inherited_bundles: impl IntoIterator<Item = PathBuf>,
) -> Vec<u8> {
    let mut bundle = Vec::new();
    if let Some(system) = system_bundles
        .into_iter()
        .find_map(|path| read_ca_bundle(&path, MAX_SYSTEM_CA_BYTES))
    {
        bundle.extend_from_slice(&system);
    }
    for path in inherited_bundles {
        if let Some(inherited) = read_ca_bundle(&path, MAX_INHERITED_CA_BYTES) {
            bundle.extend_from_slice(&inherited);
        }
    }
    bundle
}

fn env_ca_paths(keys: &[&str]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for key in keys {
        let Some(value) = env::var_os(key).filter(|value| !value.is_empty()) else {
            continue;
        };
        let path = PathBuf::from(value);
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
}

fn append_upstream_sources(
    mut bundle: Vec<u8>,
    files: &[PathBuf],
    directories: &[PathBuf],
) -> io::Result<Vec<u8>> {
    if bundle.len() > MAX_UPSTREAM_CA_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("upstream CA bundle exceeds {MAX_UPSTREAM_CA_BYTES} bytes"),
        ));
    }
    for path in files {
        let bytes = read_ca_bundle(path, MAX_INHERITED_CA_BYTES).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "configured upstream CA file does not contain a PEM certificate: {}",
                    path.display()
                ),
            )
        })?;
        append_bounded(&mut bundle, &bytes)?;
    }
    for directory in directories {
        let entries = fs::read_dir(directory).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot read upstream CA directory {}: {error}",
                    directory.display()
                ),
            )
        })?;
        let mut candidates = Vec::new();
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if fs::metadata(&path).is_ok_and(|metadata| metadata.is_file()) {
                candidates.push(path);
                if candidates.len() > MAX_UPSTREAM_CA_DIR_FILES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "upstream CA directory contains more than {MAX_UPSTREAM_CA_DIR_FILES} files: {}",
                            directory.display()
                        ),
                    ));
                }
            }
        }
        candidates.sort();
        let mut matched = false;
        for path in candidates {
            if let Some(bytes) = read_ca_bundle(&path, MAX_INHERITED_CA_BYTES) {
                append_bounded(&mut bundle, &bytes)?;
                matched = true;
            }
        }
        if !matched {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "configured upstream CA directory contains no PEM certificates: {}",
                    directory.display()
                ),
            ));
        }
    }
    if !contains_certificate(&bundle) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no upstream CA certificates are available",
        ));
    }
    Ok(bundle)
}

fn append_bounded(destination: &mut Vec<u8>, pem: &[u8]) -> io::Result<()> {
    if destination.len().saturating_add(pem.len()) > MAX_UPSTREAM_CA_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("upstream CA bundle exceeds {MAX_UPSTREAM_CA_BYTES} bytes"),
        ));
    }
    destination.extend_from_slice(pem);
    Ok(())
}

fn read_ca_bundle(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > max_bytes {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    canonicalize_ca_pem(&bytes)
}

fn canonicalize_ca_pem(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    let mut reader = BufReader::new(bytes);
    for item in rustls_pemfile::read_all(&mut reader) {
        let Ok(rustls_pemfile::Item::X509Certificate(certificate)) = item else {
            continue;
        };
        let der = certificate.as_ref();
        let Ok((remaining, _)) = x509_parser::parse_x509_certificate(der) else {
            continue;
        };
        if !remaining.is_empty() {
            continue;
        }
        if !seen.insert(der.to_vec()) {
            continue;
        }
        append_canonical_certificate(&mut output, der);
    }
    (!output.is_empty()).then_some(output)
}

fn append_canonical_certificate(destination: &mut Vec<u8>, der: &[u8]) {
    destination.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
    let encoded = STANDARD.encode(der);
    for chunk in encoded.as_bytes().chunks(64) {
        destination.extend_from_slice(chunk);
        destination.push(b'\n');
    }
    destination.extend_from_slice(b"-----END CERTIFICATE-----\n");
}

fn contains_certificate(bytes: &[u8]) -> bool {
    bytes
        .windows(b"-----BEGIN CERTIFICATE-----".len())
        .any(|window| window == b"-----BEGIN CERTIFICATE-----")
        && bytes
            .windows(b"-----END CERTIFICATE-----".len())
            .any(|window| window == b"-----END CERTIFICATE-----")
}

#[cfg(unix)]
fn write_public_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    drop(file);
    fs::set_permissions(path, fs::Permissions::from_mode(0o444))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificate_and_key(label: &str) -> (Vec<u8>, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, label);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        (
            certificate.pem().into_bytes(),
            key.serialize_pem().into_bytes(),
        )
    }

    #[test]
    fn canonical_bundle_keeps_only_valid_unique_certificate_blocks() {
        let (certificate, key) = certificate_and_key("mixed-ca");
        let canonical = canonicalize_ca_pem(&certificate).unwrap();
        let mut mixed = Vec::new();
        mixed.extend_from_slice(b"private note that must not escape\n");
        mixed.extend_from_slice(&certificate);
        mixed.extend_from_slice(&certificate);
        mixed.extend_from_slice(b"\n");
        mixed.extend_from_slice(&key);
        mixed.extend_from_slice(b"\n");
        mixed.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        mixed.extend_from_slice(b"trailing private note\n");

        let normalized = canonicalize_ca_pem(&mixed).unwrap();
        assert_eq!(normalized, canonical);
        for forbidden in [
            b"PRIVATE KEY".as_slice(),
            b"private note".as_slice(),
            b"trailing private note".as_slice(),
        ] {
            assert!(!normalized
                .windows(forbidden.len())
                .any(|window| window == forbidden));
        }
        let certificates = rustls_pemfile::certs(&mut BufReader::new(normalized.as_slice()))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(certificates.len(), 1);
        assert!(x509_parser::parse_x509_certificate(certificates[0].as_ref()).is_ok());
    }

    #[test]
    fn canonical_bundle_rejects_certificate_blocks_with_trailing_bytes() {
        let (certificate, _) = certificate_and_key("trailing-data");
        let der = rustls_pemfile::certs(&mut BufReader::new(certificate.as_slice()))
            .next()
            .unwrap()
            .unwrap();
        let mut malformed = der.to_vec();
        malformed.extend_from_slice(b"not-part-of-the-certificate");
        let mut pem = b"-----BEGIN CERTIFICATE-----\n".to_vec();
        let encoded = STANDARD.encode(malformed);
        for chunk in encoded.as_bytes().chunks(64) {
            pem.extend_from_slice(chunk);
            pem.push(b'\n');
        }
        pem.extend_from_slice(b"-----END CERTIFICATE-----\n");

        assert!(canonicalize_ca_pem(&pem).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn public_files_are_read_only_and_complete() {
        let root = crate::test_support::TempDir::new().unwrap();
        let (proxy_ca, _) = certificate_and_key("proxy-ca");
        let expected = canonicalize_ca_pem(&proxy_ca).unwrap();
        let (certificate, bundle) = write_public_ca_files(root.path(), &proxy_ca).unwrap();
        assert_eq!(fs::read(&certificate).unwrap(), expected);
        assert!(contains_certificate(&fs::read(&bundle).unwrap()));
        for path in [&certificate, &bundle] {
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o444, "{}", path.display());
        }
    }

    #[cfg(unix)]
    #[test]
    fn public_file_writer_rejects_non_certificate_input() {
        let root = crate::test_support::TempDir::new().unwrap();
        let error = write_public_ca_files(root.path(), b"not a certificate").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!root.path().join(PROXY_CA_FILE).exists());
        assert!(!root.path().join(PROXY_CA_BUNDLE_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn public_ca_directory_is_removed_with_its_public_files() {
        let root = crate::test_support::TempDir::new().unwrap();
        let mut directory = PublicCaDirectory::create_in(root.path()).unwrap();
        let mode = fs::metadata(directory.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        let (proxy_ca, _) = certificate_and_key("proxy-ca");
        let (certificate, bundle) = write_public_ca_files(directory.path(), &proxy_ca).unwrap();
        assert!(certificate.is_file());
        assert!(bundle.is_file());
        directory.cleanup().unwrap();
        assert!(!certificate.exists());
        assert!(!bundle.exists());
        assert!(!directory.path().exists());
    }

    #[test]
    fn upstream_bundle_merges_inherited_and_explicit_sources_without_proxy_ca() {
        let (system_cert, _) = certificate_and_key("system");
        let (inherited_cert, inherited_key) = certificate_and_key("inherited");
        let (explicit_cert, _) = certificate_and_key("explicit");
        let (directory_cert, _) = certificate_and_key("directory");
        let (proxy_cert, _) = certificate_and_key("proxy");
        let system = canonicalize_ca_pem(&system_cert).unwrap();
        let inherited = canonicalize_ca_pem(&inherited_cert).unwrap();
        let explicit = canonicalize_ca_pem(&explicit_cert).unwrap();
        let directory = canonicalize_ca_pem(&directory_cert).unwrap();
        let proxy = canonicalize_ca_pem(&proxy_cert).unwrap();

        let root = crate::test_support::TempDir::new().unwrap();
        let system_path = root.path().join("system.pem");
        let inherited_path = root.path().join("inherited.pem");
        let explicit_path = root.path().join("explicit.pem");
        let extra_dir = root.path().join("extra");
        fs::write(&system_path, &system).unwrap();
        let mut inherited_mixed = b"private key and comments must be discarded\n".to_vec();
        inherited_mixed.extend_from_slice(&inherited_cert);
        inherited_mixed.push(b'\n');
        inherited_mixed.extend_from_slice(&inherited_key);
        fs::write(&inherited_path, inherited_mixed).unwrap();
        fs::write(&explicit_path, &explicit).unwrap();
        fs::create_dir(&extra_dir).unwrap();
        fs::write(extra_dir.join("ca.pem"), &directory).unwrap();
        fs::write(extra_dir.join("README"), b"not a certificate").unwrap();

        let base = platform_ca_bundle_from([system_path], [inherited_path]);
        let client_bundle = client_ca_bundle_from(base.clone(), &proxy);
        let bundle = append_upstream_sources(base, &[explicit_path], &[extra_dir]).unwrap();
        for expected in [&system, &inherited, &explicit, &directory] {
            assert!(
                bundle
                    .windows(expected.len())
                    .any(|window| window == expected),
                "upstream bundle is missing an expected certificate"
            );
        }
        assert!(client_bundle
            .windows(proxy.len())
            .any(|window| window == proxy));
        assert!(!bundle.windows(proxy.len()).any(|window| window == proxy));
        assert!(!bundle
            .windows(b"PRIVATE KEY".len())
            .any(|window| window == b"PRIVATE KEY"));
    }

    #[test]
    fn upstream_bundle_rejects_missing_explicit_ca_file() {
        let root = crate::test_support::TempDir::new().unwrap();
        let (certificate, _) = certificate_and_key("base");
        let canonical = canonicalize_ca_pem(&certificate).unwrap();
        let error = append_upstream_sources(canonical, &[root.path().join("missing.pem")], &[])
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn upstream_bundle_rejects_certificate_free_explicit_file() {
        let root = crate::test_support::TempDir::new().unwrap();
        let invalid = root.path().join("invalid.pem");
        fs::write(&invalid, b"not a certificate\n").unwrap();
        let error = append_upstream_sources(Vec::new(), &[invalid], &[]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
