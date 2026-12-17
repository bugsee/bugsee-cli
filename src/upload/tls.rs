//! Extra TLS trust roots for the shared HTTP client.
//!
//! The client always trusts the bundled webpki roots. Behind a TLS-intercepting
//! corporate proxy the proxy's CA is only in the OS trust store or in a bundle
//! named by `SSL_CERT_FILE` / `SSL_CERT_DIR`, so those are added on top. Every
//! failure to load one of them is a warning, never an error: the CLI carries on
//! with the roots it does have.
//!
//! Precedence: when `SSL_CERT_FILE` / `SSL_CERT_DIR` yield at least one usable
//! certificate, those are used INSTEAD of the OS store (as `rustls-native-certs`
//! does); if they yield none, the CLI warns and uses the OS store. The bundled
//! roots always stay.

use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

/// Largest certificate file read; real CA bundles are well under 1 MiB.
const MAX_PEM_BYTES: u64 = 16 * 1024 * 1024;

/// Certificates to add beyond the bundled roots, plus the problems met finding them.
#[derive(Default, Clone)]
pub struct ExtraRoots {
    pub certs: Vec<reqwest::Certificate>,
    pub warnings: Vec<String>,
    /// DER of every certificate already taken, so duplicates (a hashed CA directory
    /// holds each root under several names) are added once.
    seen: std::collections::HashSet<Vec<u8>>,
    /// Certificates offered, duplicates included (tells "no certificates" from "all seen").
    offered: usize,
}

impl ExtraRoots {
    /// Keep `der` only if rustls accepts it as a trust anchor. reqwest checks that
    /// at `build()` time and fails the whole client on one bad root, so a rejected
    /// certificate has to be dropped here, with a warning, before it gets there.
    fn push_der(&mut self, der: CertificateDer<'static>, origin: &str) {
        self.offered += 1;
        if !self.seen.insert(der.as_ref().to_vec()) {
            return;
        }
        let mut probe = rustls::RootCertStore::empty();
        if let Err(e) = probe.add(der.clone()) {
            self.warnings.push(format!(
                "a certificate in {origin} was rejected ({e}); skipping it"
            ));
            return;
        }
        match reqwest::Certificate::from_der(der.as_ref()) {
            Ok(c) => self.certs.push(c),
            Err(e) => self.warnings.push(format!(
                "a certificate in {origin} was rejected ({e}); skipping it"
            )),
        }
    }
}

/// Roots named by `SSL_CERT_FILE` (one PEM bundle) and `SSL_CERT_DIR` (a
/// `PATH`-style list of directories of PEM files). Unset or empty values are skipped.
pub fn env_roots(ssl_cert_file: Option<&OsStr>, ssl_cert_dir: Option<&OsStr>) -> ExtraRoots {
    let mut out = ExtraRoots::default();
    if let Some(file) = ssl_cert_file.filter(|v| !v.is_empty()) {
        let path = Path::new(file);
        let origin = format!("SSL_CERT_FILE {}", path.display());
        match read_pem_file(path) {
            Ok((certs, bad)) if certs.is_empty() && bad.is_empty() => out.warnings.push(format!(
                "{origin} contains no PEM certificates; ignoring it"
            )),
            Ok(read) => take_pem(read, &origin, &mut out),
            Err(why) => out
                .warnings
                .push(format!("{origin} could not be used ({why}); ignoring it")),
        }
    }
    if let Some(dirs) = ssl_cert_dir.filter(|v| !v.is_empty()) {
        for dir in std::env::split_paths(dirs).filter(|d| !d.as_os_str().is_empty()) {
            load_dir(&dir, &mut out);
        }
    }
    out
}

/// Certificates found in a PEM file, plus a description of each block that failed to
/// parse (a damaged block that has its END line must not cost the good certificates around it; a block truncated before its END line is merged with the next one by the PEM reader and loses it too). `Err` only
/// when the file itself cannot be read.
type PemRead = (Vec<CertificateDer<'static>>, Vec<String>);

fn read_pem_file(path: &Path) -> Result<PemRead, String> {
    // Bounded read: a mis-set SSL_CERT_DIR may point at a directory of large files.
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_PEM_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_PEM_BYTES {
        return Err(format!("larger than {} MiB", MAX_PEM_BYTES / (1024 * 1024)));
    }
    let (mut certs, mut bad) = (Vec::new(), Vec::new());
    for item in CertificateDer::pem_slice_iter(&bytes) {
        match item {
            Ok(c) => certs.push(c),
            Err(e) => bad.push(e.to_string()),
        }
    }
    Ok((certs, bad))
}

/// Add what `read_pem_file` found to `out`, warning about each unusable block.
fn take_pem(read: PemRead, origin: &str, out: &mut ExtraRoots) {
    let (certs, bad) = read;
    for why in bad {
        out.warnings.push(format!(
            "a PEM block in {origin} could not be parsed ({why}); skipping it"
        ));
    }
    for c in certs {
        out.push_der(c, origin);
    }
}

fn load_dir(dir: &Path, out: &mut ExtraRoots) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            out.warnings.push(format!(
                "SSL_CERT_DIR entry {} could not be read ({e}); ignoring it",
                dir.display()
            ));
            return;
        }
    };
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    let (seen_before, warnings_before) = (out.offered, out.warnings.len());
    for path in paths.into_iter().filter(|p| p.is_file()) {
        // A hashed CA directory holds the same certificate under several names and
        // may hold non-certificate files (no PEM certificate in them is not an error).
        let origin = format!("{} in SSL_CERT_DIR", path.display());
        match read_pem_file(&path) {
            Ok(read) => take_pem(read, &origin, out),
            Err(why) => out
                .warnings
                .push(format!("{origin} could not be used ({why}); skipping it")),
        }
    }
    if out.offered == seen_before && out.warnings.len() == warnings_before {
        out.warnings.push(format!(
            "SSL_CERT_DIR entry {} contains no PEM certificates; ignoring it",
            dir.display()
        ));
    }
}

/// The OS trust store. Per-certificate and per-store errors become warnings.
/// Only called when neither `SSL_CERT_*` variable is set (the library would
/// otherwise read those instead of the store).
fn native_roots() -> ExtraRoots {
    let loaded = rustls_native_certs::load_native_certs();
    let mut out = ExtraRoots::default();
    for err in loaded.errors {
        out.warnings
            .push(format!("could not read the OS trust store: {err}"));
    }
    for cert in loaded.certs {
        out.push_der(cert, "the OS trust store");
    }
    out
}

/// Add `roots` to `builder`, handing the warnings to `warn`.
pub fn apply_roots(
    mut builder: reqwest::ClientBuilder,
    roots: &ExtraRoots,
    warn: &mut dyn FnMut(&str),
) -> reqwest::ClientBuilder {
    for w in &roots.warnings {
        warn(w);
    }
    for cert in &roots.certs {
        builder = builder.add_root_certificate(cert.clone());
    }
    builder
}

/// What the `SSL_CERT_*` variables contribute, decided before any thread exists.
#[derive(Clone)]
pub struct Prepared {
    env: ExtraRoots,
    /// True when the variables gave no usable certificate, so the OS store is loaded.
    use_os_store: bool,
}

/// Read `SSL_CERT_FILE` / `SSL_CERT_DIR`. They replace the OS store only when they
/// yield at least one usable certificate; a stale value (a leftover path from
/// another tool) warns and falls back to the OS store, so it cannot take down a
/// working proxy setup. On fallback both variables are REMOVED from the process
/// environment: `rustls-native-certs` reads them itself and would otherwise load
/// them again instead of the store. Call before any thread exists (mutating the
/// environment is not thread-safe).
pub fn prepare_env(
    get: impl Fn(&str) -> Option<std::ffi::OsString>,
    mut remove: impl FnMut(&str),
) -> Prepared {
    let env = env_roots(
        get("SSL_CERT_FILE").as_deref(),
        get("SSL_CERT_DIR").as_deref(),
    );
    let use_os_store = env.certs.is_empty();
    if use_os_store {
        for name in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
            if get(name).is_some() {
                remove(name);
            }
        }
    }
    Prepared { env, use_os_store }
}

/// The extra roots for `prepared`: the env certificates, or the OS store (plus the
/// env warnings) when the env gave none.
pub fn assemble(prepared: &Prepared, load_os_store: impl FnOnce() -> ExtraRoots) -> ExtraRoots {
    if !prepared.use_os_store {
        return prepared.env.clone();
    }
    let mut roots = load_os_store();
    roots.warnings.splice(0..0, prepared.env.warnings.clone());
    roots
}

static PREPARED: OnceLock<Prepared> = OnceLock::new();

fn real_prepare() -> Prepared {
    prepare_env(|n| std::env::var_os(n), |n| std::env::remove_var(n))
}

/// [`prepare_env`] on the real process environment; `main` calls it while still
/// single-threaded. Idempotent.
pub fn prepare_process_env() {
    PREPARED.get_or_init(real_prepare);
}

/// Add the extra roots to `builder`. They are assembled (and any warning logged)
/// once per process: the OS store walk is slow and several commands build more
/// than one client.
pub fn with_extra_roots(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    static ROOTS: OnceLock<ExtraRoots> = OnceLock::new();
    let roots = ROOTS.get_or_init(|| {
        let roots = assemble(PREPARED.get_or_init(real_prepare), native_roots);
        for w in &roots.warnings {
            tracing::warn!("Bugsee: {w}");
        }
        roots
    });
    apply_roots(builder, roots, &mut |_| {})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct TestCa {
        ca_pem: String,
        server_config: Arc<rustls::ServerConfig>,
    }

    /// A fresh CA and a leaf for 127.0.0.1 signed by it.
    fn test_ca() -> TestCa {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "bugsee-cli test CA");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca.pem();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        let leaf = leaf_params
            .signed_by(&leaf_key, &rcgen::Issuer::new(ca_params, ca_key))
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
            )
            .unwrap();
        TestCa {
            ca_pem,
            server_config: Arc::new(config),
        }
    }

    /// Serve `ok` over TLS on an ephemeral loopback port; returns the URL.
    async fn serve(config: Arc<rustls::ServerConfig>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        format!("https://127.0.0.1:{port}/")
    }

    fn client_with(roots: ExtraRoots) -> reqwest::Client {
        apply_roots(reqwest::Client::builder().no_proxy(), &roots, &mut |_| {})
            .build()
            .unwrap()
    }

    /// The user-visible failure for an untrusted server certificate: the cause and the remedy, not
    /// just "error sending request", and never the URL it was sent to.
    #[tokio::test]
    async fn an_untrusted_certificate_error_names_the_cause_and_the_remedy() {
        let ca = test_ca();
        let url = serve(ca.server_config.clone()).await;
        let url = format!("{url}v2/apps/k3ytoken/builds?X-Amz-Signature=sigsig");
        let client = client_with(env_roots(None, None));
        let policy = crate::upload::http::RetryPolicy {
            max_attempts: 1,
            ..Default::default()
        };
        let err = crate::upload::http::send_with_retry(policy, "probe", true, || client.get(&url))
            .await
            .expect_err("an unknown CA must fail");
        assert!(matches!(err, crate::error::Error::UploadTransport(_)));
        let shown = err.to_string();
        assert!(shown.starts_with("upload failed: probe: "), "{shown}");
        assert!(shown.contains("UnknownIssuer"), "{shown}");
        assert!(shown.contains("SSL_CERT_FILE"), "{shown}");
        assert!(shown.contains("SSL_CERT_DIR"), "{shown}");
        for secret in ["k3ytoken", "sigsig", "X-Amz", "/v2/apps"] {
            assert!(
                !shown.contains(secret),
                "a secret survived into the error text"
            );
        }
    }

    #[tokio::test]
    async fn custom_ca_is_rejected_without_the_bundle_and_accepted_with_it() {
        let ca = test_ca();
        let url = serve(ca.server_config.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("ca.pem");
        std::fs::write(&bundle, &ca.ca_pem).unwrap();

        let without = client_with(env_roots(None, None)).get(&url).send().await;
        let err = format!(
            "{:?}",
            without.expect_err("an unknown CA must not be trusted by default")
        );
        assert!(err.contains("UnknownIssuer"), "{err}");

        let with_file = client_with(env_roots(Some(bundle.as_os_str()), None));
        let resp = with_file.get(&url).send().await.unwrap();
        assert_eq!(resp.text().await.unwrap(), "ok");

        // Same CA through SSL_CERT_DIR, next to junk that must not break loading.
        std::fs::write(dir.path().join("README"), "not a certificate").unwrap();
        let with_dir = client_with(env_roots(None, Some(dir.path().as_os_str())));
        assert_eq!(
            with_dir
                .get(&url)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "ok"
        );
    }

    #[test]
    fn unreadable_ca_file_warns_and_yields_no_certs() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.pem");
        let r = env_roots(Some(missing.as_os_str()), None);
        assert!(r.certs.is_empty());
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("SSL_CERT_FILE"));
        assert!(r.warnings[0].contains("nope.pem"));
        assert!(r.warnings[0].contains("could not be used"));
    }

    #[test]
    fn invalid_ca_file_warns_and_yields_no_certs() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad.pem");
        std::fs::write(
            &bad,
            "-----BEGIN CERTIFICATE-----\n!!!notbase64!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let r = env_roots(Some(bad.as_os_str()), None);
        assert!(r.certs.is_empty());
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("bad.pem"));

        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "just text").unwrap();
        let r = env_roots(Some(empty.as_os_str()), None);
        assert!(r.certs.is_empty());
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("contains no PEM certificates"));
    }

    #[test]
    fn a_bad_file_does_not_stop_a_good_one_in_the_same_dir() {
        let ca = test_ca();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("a-bad.pem"),
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("b-good.pem"), &ca.ca_pem).unwrap();
        let r = env_roots(None, Some(dir.path().as_os_str()));
        assert_eq!(r.certs.len(), 1);
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("a-bad.pem"));
    }

    #[test]
    fn subdirectories_are_skipped_and_warnings_come_in_name_order() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("subdir")).unwrap();
        let bad = "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n";
        std::fs::write(dir.path().join("b.pem"), bad).unwrap();
        std::fs::write(dir.path().join("a.pem"), bad).unwrap();
        let r = env_roots(None, Some(dir.path().as_os_str()));
        assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("a.pem") && r.warnings[1].contains("b.pem"));
    }

    /// Valid PEM framing and base64, but not an X.509 certificate: reqwest accepts it
    /// as a `Certificate` and then fails `build()`, which must not happen.
    #[test]
    fn a_malformed_certificate_is_dropped_with_a_warning_and_the_client_still_builds() {
        let dir = tempfile::tempdir().unwrap();
        let junk = dir.path().join("junk.pem");
        std::fs::write(
            &junk,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let r = env_roots(Some(junk.as_os_str()), None);
        assert!(r.certs.is_empty());
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("rejected") && r.warnings[0].contains("junk.pem"));
        client_with(r);
    }

    #[test]
    fn a_damaged_block_keeps_the_good_certificates_in_the_same_file() {
        let ca = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("mixed.pem");
        let bad = "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n";
        std::fs::write(&bundle, format!("{bad}{}", ca.ca_pem)).unwrap();
        let r = env_roots(Some(bundle.as_os_str()), None);
        assert_eq!(r.certs.len(), 1, "{:?}", r.warnings);
        assert_eq!(r.warnings.len(), 1);
    }

    #[test]
    fn a_dir_without_any_pem_certificate_warns() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.der"), [0u8, 1, 2]).unwrap();
        let r = env_roots(None, Some(dir.path().as_os_str()));
        assert!(r.certs.is_empty());
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("contains no PEM certificates"));
    }

    fn env_of<'a>(
        pairs: &'a [(&'a str, std::ffi::OsString)],
    ) -> impl Fn(&str) -> Option<std::ffi::OsString> + 'a {
        move |n| pairs.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone())
    }

    #[test]
    fn usable_env_certs_replace_the_os_store() {
        let ca = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("ca.pem");
        std::fs::write(&bundle, &ca.ca_pem).unwrap();
        let pairs = [("SSL_CERT_FILE", bundle.clone().into_os_string())];
        let mut removed = Vec::new();
        let prepared = prepare_env(env_of(&pairs), |n| removed.push(n.to_string()));
        assert!(removed.is_empty(), "a working bundle keeps the variables");
        let loaded = std::cell::Cell::new(false);
        let roots = assemble(&prepared, || {
            loaded.set(true);
            ExtraRoots::default()
        });
        assert!(!loaded.get(), "the OS store must be skipped");
        assert_eq!(roots.certs.len(), 1);
    }

    #[test]
    fn a_stale_env_falls_back_to_the_os_store_keeping_the_warning_and_clearing_the_vars() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("gone.pem");
        let pairs = [
            ("SSL_CERT_FILE", gone.into_os_string()),
            ("SSL_CERT_DIR", std::ffi::OsString::new()),
        ];
        let mut removed = Vec::new();
        let prepared = prepare_env(env_of(&pairs), |n| removed.push(n.to_string()));
        assert_eq!(removed, ["SSL_CERT_FILE", "SSL_CERT_DIR"]);
        let roots = assemble(&prepared, || ExtraRoots {
            certs: vec![],
            warnings: vec!["os".into()],
            ..ExtraRoots::default()
        });
        assert_eq!(roots.warnings.len(), 2, "{:?}", roots.warnings);
        assert!(
            roots.warnings[0].contains("SSL_CERT_FILE"),
            "env warning first"
        );
        assert_eq!(roots.warnings[1], "os");
    }

    #[test]
    fn unset_env_loads_the_os_store_and_removes_nothing() {
        let mut removed = Vec::new();
        let prepared = prepare_env(|_| None, |n| removed.push(n.to_string()));
        assert!(removed.is_empty());
        let roots = assemble(&prepared, || ExtraRoots {
            certs: vec![],
            warnings: vec!["os".into()],
            ..ExtraRoots::default()
        });
        assert_eq!(roots.warnings, ["os"]);
    }

    #[test]
    fn an_oversized_file_is_rejected_without_being_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big.pem");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(MAX_PEM_BYTES + 1).unwrap();
        let r = env_roots(Some(big.as_os_str()), None);
        assert!(r.certs.is_empty());
        assert_eq!(r.warnings.len(), 1);
        assert!(
            r.warnings[0].contains("larger than 16 MiB"),
            "{:?}",
            r.warnings
        );
        // Exactly at the cap is read (and merely holds no certificate).
        let edge = dir.path().join("edge.pem");
        std::fs::File::create(&edge)
            .unwrap()
            .set_len(MAX_PEM_BYTES)
            .unwrap();
        let r = env_roots(Some(edge.as_os_str()), None);
        assert!(!r.warnings[0].contains("larger than"), "{:?}", r.warnings);
    }

    #[test]
    fn rejected_certs_and_one_usable_one_stale_env_pick_the_right_source() {
        // A PEM whose only certificate rustls rejects: falls back and clears.
        let dir = tempfile::tempdir().unwrap();
        let junk = dir.path().join("junk.pem");
        std::fs::write(
            &junk,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let pairs = [("SSL_CERT_FILE", junk.into_os_string())];
        let mut removed = Vec::new();
        let prepared = prepare_env(env_of(&pairs), |n| removed.push(n.to_string()));
        assert_eq!(removed, ["SSL_CERT_FILE"]);
        assert_eq!(assemble(&prepared, ExtraRoots::default).warnings.len(), 1);

        // FILE usable, DIR stale: keep both variables, never load the OS store.
        let ca = test_ca();
        let good = dir.path().join("good.pem");
        std::fs::write(&good, &ca.ca_pem).unwrap();
        let pairs = [
            ("SSL_CERT_FILE", good.into_os_string()),
            ("SSL_CERT_DIR", dir.path().join("gone").into_os_string()),
        ];
        let mut removed = Vec::new();
        let prepared = prepare_env(env_of(&pairs), |n| removed.push(n.to_string()));
        assert!(removed.is_empty());
        let roots = assemble(&prepared, || panic!("the OS store must not load"));
        assert_eq!(roots.certs.len(), 1);
        assert_eq!(roots.warnings.len(), 1);
    }

    #[test]
    fn a_dir_listed_twice_does_not_claim_to_hold_no_certificates() {
        let ca = test_ca();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.pem"), &ca.ca_pem).unwrap();
        let both = std::env::join_paths([dir.path(), dir.path()]).unwrap();
        let r = env_roots(None, Some(both.as_os_str()));
        assert_eq!(r.certs.len(), 1);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    }

    #[test]
    fn duplicate_certificates_are_added_once() {
        let ca = test_ca();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.pem"), &ca.ca_pem).unwrap();
        std::fs::write(dir.path().join("b.pem"), &ca.ca_pem).unwrap();
        let r = env_roots(None, Some(dir.path().as_os_str()));
        assert_eq!(r.certs.len(), 1);
        assert!(r.warnings.is_empty());
    }

    #[test]
    fn missing_dir_warns_and_unset_or_empty_values_are_silent() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("gone");
        let r = env_roots(None, Some(gone.as_os_str()));
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("SSL_CERT_DIR"));

        let r = env_roots(Some(OsStr::new("")), Some(OsStr::new("")));
        assert!(r.certs.is_empty() && r.warnings.is_empty());
        let r = env_roots(None, None);
        assert!(r.certs.is_empty() && r.warnings.is_empty());
    }

    #[test]
    fn apply_roots_forwards_every_warning() {
        let roots = ExtraRoots {
            certs: vec![],
            warnings: vec!["one".into(), "two".into()],
            ..ExtraRoots::default()
        };
        let mut seen = Vec::new();
        let _ = apply_roots(reqwest::Client::builder(), &roots, &mut |w| {
            seen.push(w.to_string())
        });
        assert_eq!(seen, ["one", "two"]);
    }

    /// The OS store loads without panicking and the full builder still builds
    /// a client (CI runners differ in what their store holds).
    #[test]
    fn with_extra_roots_builds_a_client() {
        // Not `with_extra_roots`: it would run `real_prepare`, which may remove env
        // vars while the other test threads run.
        let roots = assemble(&prepare_env(|_| None, |_| {}), native_roots);
        apply_roots(reqwest::Client::builder(), &roots, &mut |_| {})
            .build()
            .unwrap();
    }
}
