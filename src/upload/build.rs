//! Build upload (single-PUT) — the design's "Artefact" upload class.
//!
//! Registers the build (`POST /v2/apps/<token>/builds`) and PUTs the build
//! artefact to the presigned URL the registration returns. One registration
//! also yields the signed sidecar endpoints, so when `--deps`/`--timings` are
//! supplied they ship in the SAME flow (pre-signed mode) — no second
//! registration: in the build-info bundle when the server offers it, else as
//! gzipped per-sidecar uploads (the server's bundle kill switch may be off).
//!
//! The producer (Gradle plugin) owns *what* to upload (the metadata body, which
//! files); the CLI owns *how* (ZIP packing, zstd, the registration handshake,
//! presigned PUTs, retries, telemetry). All network I/O flows through
//! [`crate::upload::http`].
//!
//! Chunked artefact upload (large `.aab`/`.apk`) is a separate path — see
//! [`crate::upload::chunked`]. This module is the single-PUT case only.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::compress::{self, Strategy, ZipEntry};
use crate::error::{Error, Result};
use crate::upload::http::{self, RetryPolicy};
use crate::upload::redact;
use crate::upload::{build_info, chunked};

/// Outcome of a build upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Artefact PUT to the presigned URL; carries the server's build id.
    /// The build IS registered (and the artefact shipped, when requested).
    /// `sidecar_failures` lists sidecars (deps/timings) that did not land —
    /// a sidecar problem never un-registers the build; callers surface it as a
    /// warning, not as a failed registration.
    Uploaded {
        build_id: String,
        sidecar_failures: Vec<SidecarFailure>,
    },
    /// `--dry-run`: artefact ZIP packed but no network I/O performed.
    DryRun,
}

/// A supplied sidecar that did not upload after the build was registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarFailure {
    /// `"dependencies"` or `"timings"`.
    pub sidecar: &'static str,
    pub reason: String,
}

/// Parameters for a single-PUT build upload.
pub struct Params<'a> {
    pub endpoint: &'a str,
    pub app_token: &'a str,
    /// Registration metadata JSON — the POST body for `/v2/apps/<token>/builds`.
    pub payload_json: &'a Path,
    /// The build artefact (`.aab`/`.apk`/`.ipa`). STORED verbatim in the upload
    /// ZIP (already a compressed container). Only read when `request_artifact_upload`
    /// is set; ignored on the register-only path.
    pub artifact: &'a Path,
    /// Whether to ship the artefact bytes. `true` (the Gradle/`upload build`
    /// default) packs + PUTs the artefact ZIP and asks the server to sign an
    /// artefact endpoint. `false` (the iOS build-info / size-baseline path)
    /// registers the build record WITHOUT shipping bytes — the producer's
    /// payload still carries `artifact_size`/`uuid`, and the build-info bundle
    /// (deps/timings) rides the same registration. This is what guarantees a
    /// build record even for a no-dependency project.
    pub request_artifact_upload: bool,
    /// Optional R8/ProGuard `mapping.txt`, packed (zstd) alongside the artefact.
    pub mapping: Option<&'a Path>,
    /// Optional build-info sidecars — when present, they are uploaded from the
    /// same registration: via the bundle endpoint, or the per-sidecar endpoints.
    pub deps: Option<&'a Path>,
    pub timings: Option<&'a Path>,
    /// Compression strategy for the mapping entry + the build-info bundle.
    pub strategy: Strategy,
    /// Upload the artefact via the chunked protocol (`/builds/chunked`) instead
    /// of a single PUT — for large artefacts. Both paths produce the same build
    /// record + build-info handling.
    pub chunked: bool,
    /// Pack the upload ZIP but skip all network I/O.
    pub dry_run: bool,
    /// In `--dry-run`, write the packed upload ZIP here for inspection.
    pub out: Option<&'a Path>,
}

/// Endpoints the registration POST returns. Empty strings mean "not signed"
/// (the corresponding `request_*_upload` flag was off or the feature is gated).
#[derive(Debug, Default)]
struct Registration {
    build_id: String,
    artifact_endpoint: String,
    build_info_endpoint: String,
    dependencies_endpoint: String,
    timings_endpoint: String,
}

/// The signed endpoints a registration returned for the build-info sidecars.
#[derive(Debug, Default)]
struct SidecarEndpoints {
    build_info: String,
    dependencies: String,
    timings: String,
}

#[derive(Debug, Deserialize)]
struct ErrorPayload {
    #[serde(default, rename = "type")]
    error_type: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

pub async fn run(params: Params<'_>, policy: RetryPolicy) -> Result<Outcome> {
    run_reporting(params, policy).await.0
}

/// [`run`] that also reports whether the build got registered before the run ended, so a caller can
/// tell "registered, a later step failed" from "never registered" when the result is an `Err`.
/// Set to `Some(id)` (`id` is empty when the server returned no build id) once a registration was
/// acknowledged: on the single-PUT path after the registration POST, on the chunked path once the
/// final `/builds/chunked` submit answered 2xx (even with an unusable body). `None` means "no
/// registration was acknowledged", not "none exists": a non-2xx or a transport failure on the
/// registering request may still have created the build. Read it on `Err` only.
pub async fn run_reporting(
    params: Params<'_>,
    policy: RetryPolicy,
) -> (Result<Outcome>, Option<String>) {
    let mut registered = None;
    let result = run_inner(params, policy, &mut registered).await;
    (result, registered)
}

async fn run_inner(
    params: Params<'_>,
    policy: RetryPolicy,
    registered: &mut Option<String>,
) -> Result<Outcome> {
    let want_build_info = params.deps.is_some() || params.timings.is_some();

    // 1. Pack the upload ZIP — ONLY when shipping artefact bytes. The
    //    register-only path (request_artifact_upload = false) never reads the
    //    artefact; it just registers the build record + drives the build-info
    //    bundle. `zip_path` is otherwise unused.
    let tmpdir = tempfile::tempdir()?;
    let zip_path: PathBuf = match (params.dry_run, params.out) {
        (true, Some(out)) => out.to_path_buf(),
        _ => tmpdir.path().join("upload.zip"),
    };
    if params.request_artifact_upload {
        if !params.artifact.is_file() {
            return Err(Error::InputNotFound(format!(
                "artifact does not exist or is not a file: {}",
                params.artifact.display()
            )));
        }
        let artifact_name = params
            .artifact
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::ConfigInvalid("artifact path has no usable file name".into()))?;
        let mut entries = vec![ZipEntry::stored(artifact_name, params.artifact)];
        if let Some(m) = params.mapping {
            if !m.is_file() {
                return Err(Error::InputNotFound(format!(
                    "mapping does not exist or is not a file: {}",
                    m.display()
                )));
            }
            entries.push(ZipEntry::compressed("mapping.txt", m));
        }
        let zip_size = compress::pack_entries(&entries, &zip_path, params.strategy)?;
        tracing::info!(zip_size, artifact = %artifact_name, "packed build upload ZIP");
    }

    if params.dry_run {
        tracing::info!(
            request_artifact_upload = params.request_artifact_upload,
            path = params.out.map(|p| p.display().to_string()),
            "dry-run: skipping registration + upload"
        );
        return Ok(Outcome::DryRun);
    }

    let client = http::build_client()?;

    // Registration metadata, built once and shared by both transports: the
    // producer's JSON + the `request_*_upload` flags the CLI owns.
    let metadata = build_metadata(&params, want_build_info).await?;

    // 2. Register the build and learn the build id + the signed sidecar endpoints.
    //    When shipping, also upload the artefact (chunked or single-PUT). Both
    //    transports yield the same facts, so step 3 is identical for either.
    let (build_id, endpoints) = if !params.request_artifact_upload {
        // Register-only: a single POST creates the build record (with the
        // producer's uuid / artifact_size); no artefact bytes ship.
        let reg = register_single(
            &client,
            policy,
            params.endpoint,
            params.app_token,
            &metadata,
            registered,
        )
        .await?;
        reg.into_parts()
    } else if params.chunked {
        let out = chunked::upload(
            &client,
            policy,
            params.endpoint,
            params.app_token,
            &zip_path,
            &metadata,
            registered,
        )
        .await?;
        (
            out.build_id,
            SidecarEndpoints {
                build_info: out.build_info_endpoint,
                dependencies: out.dependencies_endpoint,
                timings: out.timings_endpoint,
            },
        )
    } else {
        let reg = register_single(
            &client,
            policy,
            params.endpoint,
            params.app_token,
            &metadata,
            registered,
        )
        .await?;
        // From here the build exists server-side, whatever the artefact step does.
        *registered = Some(reg.build_id.clone());
        if reg.artifact_endpoint.is_empty() {
            return Err(Error::UploadServer {
                status: 0,
                message: "registration returned no artefact `endpoint` \
                          (was request_artifact_upload set?)"
                    .into(),
            });
        }
        // PUT the artefact ZIP. Idempotent overwrite of the same S3 key, so a
        // retriable 5xx is safe to retry.
        // Streamed from disk: the artefact is an IPA/APK/AAB (hundreds of MB), and
        // reading it whole and cloning it per attempt held two copies in memory.
        let body_len = http::file_len(&zip_path).await?;
        tracing::debug!(endpoint = %http::redact_url(&reg.artifact_endpoint), body_len, "PUT artefact");
        let put = http::put_file(
            &client,
            policy,
            "artefact PUT",
            &reg.artifact_endpoint,
            &zip_path,
            Some("application/octet-stream"),
        )
        .await?;
        if !put.status().is_success() {
            let s = put.status().as_u16();
            let text = put.text().await.unwrap_or_default();
            return Err(Error::UploadServer {
                status: s,
                message: http::storage_error_message(&text),
            });
        }
        reg.into_parts()
    };
    tracing::info!(
        %build_id,
        request_artifact_upload = params.request_artifact_upload,
        chunked = params.chunked,
        "build registered"
    );

    // 3. Sidecars (deps/timings), from the SAME registration — no second build
    //    registration. The server decides the transport (its global
    //    `buildInfoBundleEnabled` kill switch): when it signs the bundle
    //    endpoint everything rides one zstd ZIP; when it does not, it signs the
    //    per-sidecar endpoints instead (we asked for both) and each file is
    //    gzipped and PUT individually. A sidecar the user supplied that the
    //    server offered NO endpoint for is reported with a warning — never
    //    dropped silently.
    // A sidecar failure NEVER fails the run: the build is registered (and the
    // artefact shipped), so it is reported on the outcome + as a warning.
    let sidecar_failures = if want_build_info {
        upload_sidecars(&client, policy, &params, &build_id, &endpoints).await
    } else {
        Vec::new()
    };

    Ok(Outcome::Uploaded {
        build_id,
        sidecar_failures,
    })
}

impl Registration {
    fn into_parts(self) -> (String, SidecarEndpoints) {
        (
            self.build_id,
            SidecarEndpoints {
                build_info: self.build_info_endpoint,
                dependencies: self.dependencies_endpoint,
                timings: self.timings_endpoint,
            },
        )
    }
}

/// Ship the supplied deps/timings sidecars over whichever transport the server
/// offered: the bundle when `build_info` is signed, otherwise the legacy
/// per-sidecar endpoints, otherwise a loud warning. Never errors: returns the
/// sidecars that did NOT land (no endpoint offered, or the PUT failed) — the
/// build is already registered by then.
async fn upload_sidecars(
    client: &reqwest::Client,
    policy: RetryPolicy,
    params: &Params<'_>,
    build_id: &str,
    endpoints: &SidecarEndpoints,
) -> Vec<SidecarFailure> {
    if !endpoints.build_info.is_empty() {
        let mut bi_entries: Vec<build_info::Entry> = Vec::new();
        if let Some(d) = params.deps {
            bi_entries.push(build_info::Entry {
                name: "dependencies.json".into(),
                source: d.to_path_buf(),
            });
        }
        if let Some(t) = params.timings {
            bi_entries.push(build_info::Entry {
                name: "timings.json".into(),
                source: t.to_path_buf(),
            });
        }
        let bi = build_info::Params {
            endpoint: params.endpoint,
            app_token: Some(params.app_token),
            payload_json: None,
            upload_url: Some(endpoints.build_info.as_str()),
            entries: &bi_entries,
            strategy: params.strategy,
            out: None,
            dry_run: false,
        };
        match build_info::run(bi, policy).await {
            Ok(_) => {
                tracing::info!("build-info bundle uploaded (same registration)");
                return Vec::new();
            }
            // The bundle failed in transit: the per-sidecar endpoints (signed
            // alongside it) are the soak fallback, so the statuses the server set
            // to `uploading` do not stay stuck. Nothing to fall back to = failure.
            Err(e) if has_fallback(params, endpoints) => {
                tracing::warn!(
                    %build_id, error = %e,
                    "build-info bundle upload failed; falling back to per-sidecar endpoints"
                );
            }
            Err(e) => {
                tracing::warn!(
                    %build_id, error = %e,
                    "build registered, but the build-info bundle upload failed: \
                     deps/timings were NOT uploaded"
                );
                return [("dependencies", params.deps), ("timings", params.timings)]
                    .into_iter()
                    .filter(|(_, src)| src.is_some())
                    .map(|(sidecar, _)| SidecarFailure {
                        sidecar,
                        reason: e.to_string(),
                    })
                    .collect();
            }
        }
    } else {
        tracing::info!(
            "server did not offer the build-info bundle endpoint (bundle disabled \
             server-side); trying the per-sidecar upload endpoints"
        );
    }
    let mut failures = Vec::new();
    for (label, source, endpoint) in [
        ("dependencies", params.deps, endpoints.dependencies.as_str()),
        ("timings", params.timings, endpoints.timings.as_str()),
    ] {
        let Some(source) = source else { continue };
        if endpoint.is_empty() {
            tracing::warn!(
                %build_id,
                sidecar = label,
                "build registered, but the {label} sidecar was NOT uploaded: the server \
                 offered neither a build-info bundle endpoint nor a `{label}` upload \
                 endpoint"
            );
            failures.push(SidecarFailure {
                sidecar: label,
                reason: "the server offered no upload endpoint for it".into(),
            });
            continue;
        }
        // One failed sidecar must not stop the others from being tried.
        match put_legacy_sidecar(client, policy, label, source, endpoint).await {
            Ok(()) => tracing::info!(sidecar = label, "sidecar uploaded (per-sidecar endpoint)"),
            Err(e) => {
                tracing::warn!(
                    %build_id, sidecar = label, error = %e,
                    "build registered, but the {label} sidecar upload failed"
                );
                failures.push(SidecarFailure {
                    sidecar: label,
                    reason: e.to_string(),
                });
            }
        }
    }
    failures
}

/// Whether EVERY supplied sidecar has a per-sidecar endpoint to fall back to (a partial
/// fallback would swallow the bundle error while still losing a sidecar).
fn has_fallback(params: &Params<'_>, endpoints: &SidecarEndpoints) -> bool {
    (params.deps.is_none() || !endpoints.dependencies.is_empty())
        && (params.timings.is_none() || !endpoints.timings.is_empty())
}

/// Gzip `source` and PUT it to a legacy per-sidecar presigned endpoint (the
/// worker's `dependencies`/`timings` handlers expect a gzipped JSON blob,
/// `Content-Type: application/octet-stream`).
async fn put_legacy_sidecar(
    client: &reqwest::Client,
    policy: RetryPolicy,
    label: &str,
    source: &Path,
    endpoint: &str,
) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let gz_path = tmp.path().join(format!("{label}.json.gz"));
    let (src, dst) = (source.to_path_buf(), gz_path.clone());
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let mut input = std::fs::File::open(src)?;
        let mut enc = flate2::write::GzEncoder::new(
            std::fs::File::create(dst)?,
            flate2::Compression::default(),
        );
        std::io::copy(&mut input, &mut enc)?;
        enc.finish()?;
        Ok(())
    })
    .await
    .map_err(|e| match e.try_into_panic() {
        // Re-raise so `main` classifies the panic by phase (a request already went out).
        Ok(payload) => std::panic::resume_unwind(payload),
        Err(e) => Error::UploadTransport(format!("gzip {label} sidecar: {e}")),
    })??;
    let what = format!("{label} sidecar PUT");
    let resp = http::put_file(
        client,
        policy,
        &what,
        endpoint,
        &gz_path,
        Some("application/octet-stream"),
    )
    .await?;
    if !resp.status().is_success() {
        let s = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        return Err(Error::UploadServer {
            status: s,
            message: http::storage_error_message(&text),
        });
    }
    Ok(())
}

/// Build the registration metadata body: the producer's JSON plus the
/// `request_*_upload` flags the CLI owns (whether it is uploading an artefact;
/// and, per sidecar present, the build-info bundle plus the per-sidecar
/// dependencies/timings uploads). Shared by both transports.
async fn build_metadata(params: &Params<'_>, want_build_info: bool) -> Result<Map<String, Value>> {
    let raw = tokio::fs::read(params.payload_json).await?;
    let mut body: Map<String, Value> = serde_json::from_slice(&raw).map_err(|e| {
        Error::InputInvalid(format!(
            "--payload-json is not a JSON object: {e} (path: {})",
            params.payload_json.display()
        ))
    })?;
    body.insert(
        "request_artifact_upload".into(),
        Value::Bool(params.request_artifact_upload),
    );
    if want_build_info {
        body.insert("request_build_info_upload".into(), Value::Bool(true));
        // Also ask for the per-sidecar endpoints, exactly as the Android producer
        // does: the server's global bundle kill switch may refuse the bundle, in
        // which case these are the only way the sidecars can land. With the bundle
        // on, the worker's bundle job flips the per-component statuses itself.
        if params.deps.is_some() {
            body.insert("request_dependencies_upload".into(), Value::Bool(true));
        }
        if params.timings.is_some() {
            body.insert("request_timings_upload".into(), Value::Bool(true));
        }
    }
    Ok(body)
}

/// POST the metadata to `/v2/apps/<token>/builds` and read back the signed
/// endpoints + `build_id` (single-PUT path).
///
/// Not retried on a retriable HTTP status (a 5xx means the server saw it —
/// status-retry could double-register); IS retried on transport errors, which
/// is safe because the appserver dedups on the build `uuid` (replace-then-create).
async fn register_single(
    client: &reqwest::Client,
    policy: RetryPolicy,
    endpoint: &str,
    app_token: &str,
    metadata: &Map<String, Value>,
    registered: &mut Option<String>,
) -> Result<Registration> {
    let url = build_info::builds_url(endpoint, app_token);
    tracing::debug!(url = %http::redact_url(&url), "POST build registration");
    let resp = http::send_with_retry(policy, "build registration POST", false, || {
        client
            .post(&url)
            .header(http::TELEMETRY_HEADER, http::TELEMETRY_VALUE)
            .json(metadata)
    })
    .await?;

    let status = resp.status();
    if status.is_success() {
        // A 2xx means the server may have created the build, whatever the body turns out to hold
        // (same rule as the chunked submit); only an in-band rejection below takes that back.
        *registered = Some(String::new());
    }
    let text = resp.text().await.map_err(|e| {
        Error::UploadTransport(format!(
            "reading registration response: {}",
            e.without_url()
        ))
    })?;
    if !status.is_success() {
        return Err(Error::UploadServer {
            status: status.as_u16(),
            message: redact::body_preview(&text, 512, &[app_token]),
        });
    }

    let value: Value = serde_json::from_str(&text).map_err(|e| Error::UploadServer {
        status: status.as_u16(),
        message: format!(
            "registration response was not valid JSON: {e} — body preview: {}",
            redact::body_preview(&text, 200, &[app_token])
        ),
    })?;
    // Tolerate the v2 `{ ok, result: {...} }` envelope and the flat shape.
    let result = value
        .get("result")
        .filter(|r| r.is_object())
        .unwrap_or(&value);

    // A signed artefact endpoint (or build_id) means success.
    let str_field = |k: &str| {
        result
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let reg = Registration {
        build_id: str_field("build_id"),
        artifact_endpoint: str_field("endpoint"),
        build_info_endpoint: str_field("build_info_upload_endpoint"),
        dependencies_endpoint: str_field("dependencies_upload_endpoint"),
        timings_endpoint: str_field("timings_upload_endpoint"),
    };
    if !reg.artifact_endpoint.is_empty() || !reg.build_id.is_empty() {
        return Ok(reg);
    }

    // No usable fields: a rejection reported in-band registered nothing.
    if let Some(err) = in_band_rejection(&value, result, status.as_u16(), app_token) {
        *registered = None;
        return Err(err);
    }
    Err(Error::UploadServer {
        status: status.as_u16(),
        message: "registration response had neither `endpoint` nor `build_id`".into(),
    })
}

/// The appserver reports errors in-band: HTTP 2xx with `{"ok":false,"error":{"type","message"}}`
/// (at the top level, or inside the `result` envelope). Returns the typed error for such a body, or
/// `None` when the body does not say it was rejected. `ApplicationNotFoundError` is a rejected app
/// token; anything else carries the redacted type and message. Shared by the single-PUT and the
/// chunked registration so both answer the same body the same way.
pub(crate) fn in_band_rejection(
    value: &Value,
    result: &Value,
    status: u16,
    app_token: &str,
) -> Option<Error> {
    // The body saying `ok:true` is an acceptance whatever else it carries.
    let ok_at = |v: &Value| v.get("ok").and_then(Value::as_bool);
    if ok_at(value) == Some(true) || ok_at(result) == Some(true) {
        return None;
    }
    // `"error": null` (or false / "" / {}) is "no error" and must not mask a real error in the
    // other position.
    let real = |e: &&Value| {
        !(e.is_null()
            || e.as_bool() == Some(false)
            || e.as_str() == Some("")
            || e.as_object().is_some_and(|o| o.is_empty())
            || e.as_array().is_some_and(|a| a.is_empty()))
    };
    let err = value
        .get("error")
        .filter(real)
        .or_else(|| result.get("error").filter(real));
    let Some(err) = err else {
        if ok_at(value) == Some(false) || ok_at(result) == Some(false) {
            return Some(Error::UploadServer {
                status,
                message: "server returned ok=false without an error".into(),
            });
        }
        return None;
    };
    // `error` is normally `{type, message}`; a bare string is taken as the message.
    let payload = match err.as_str() {
        Some(m) => ErrorPayload {
            error_type: None,
            message: Some(m.to_string()),
        },
        None => serde_json::from_value::<ErrorPayload>(err.clone()).unwrap_or(ErrorPayload {
            error_type: None,
            message: None,
        }),
    };
    let kind = payload.error_type.as_deref().unwrap_or("unknown");
    if kind == "ApplicationNotFoundError" {
        return Some(Error::AppTokenRejected);
    }
    let msg = payload.message.unwrap_or_else(|| "(no message)".into());
    Some(Error::UploadServer {
        status,
        message: format!(
            "server returned error: type={} message={}",
            redact::body_preview(kind, 64, &[app_token]),
            redact::body_preview(&msg, 512, &[app_token])
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use wiremock::matchers::{body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use zip::ZipArchive;

    fn write(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        p
    }

    /// `registered` after a registration POST, per answer: a 2xx with an unusable body may have
    /// created the build; an in-band rejection took nothing; a non-2xx never did.
    #[tokio::test]
    async fn register_single_reports_registration_per_answer() {
        let cases: [(ResponseTemplate, Option<&str>); 8] = [
            (
                ResponseTemplate::new(200).set_body_string("<html/>"),
                Some(""),
            ),
            (
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"result": {}})),
                Some(""),
            ),
            (
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"ok": true, "result": {"error": {"type": "X"}}}),
                ),
                Some(""),
            ),
            (
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": false})),
                None,
            ),
            (
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"error": {"type": "ApplicationNotFoundError"}}),
                ),
                None,
            ),
            (
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"error": null, "result": {"error": {"type": "Q"}}}),
                ),
                None,
            ),
            (
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"result": {"build_id": "b7"}})),
                Some("b7"),
            ),
            (
                ResponseTemplate::new(502).set_body_string("bad gateway"),
                None,
            ),
        ];
        for (resp, want) in cases {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v2/apps/TKN/builds"))
                .respond_with(resp)
                .mount(&server)
                .await;
            let client = http::build_client().unwrap();
            let mut registered = None;
            let r = register_single(
                &client,
                RetryPolicy::none(),
                &server.uri(),
                "TKN",
                &Map::new(),
                &mut registered,
            )
            .await;
            if want == Some("b7") {
                // The id is recorded by `run_inner`; here only the 2xx marker is set.
                assert_eq!(r.unwrap().build_id, "b7");
                assert_eq!(registered.as_deref(), Some(""));
                continue;
            }
            assert_eq!(registered.as_deref(), want);
        }
    }

    #[test]
    fn in_band_rejection_reads_a_string_error_as_the_message() {
        let v = serde_json::json!({"ok": false, "error": "Quota exceeded api_key=zzzzzzzzzz"});
        let e = in_band_rejection(&v, &v, 200, "TKN").unwrap();
        let m = e.to_string();
        assert!(
            m.contains("Quota exceeded") && !m.contains("zzzzzzzzzz"),
            "{m}"
        );
        let ok = serde_json::json!({"ok": true, "error": {"type": "X"}});
        assert!(in_band_rejection(&ok, &ok, 200, "TKN").is_none());
        for empty in [
            serde_json::json!(false),
            serde_json::json!(""),
            serde_json::json!({}),
        ] {
            let v = serde_json::json!({"error": empty});
            assert!(in_band_rejection(&v, &v, 200, "TKN").is_none(), "{v}");
        }
        let nested = serde_json::json!({"result": {"ok": false}});
        assert!(in_band_rejection(&nested, &nested["result"], 200, "TKN").is_some());
    }

    fn base_params<'a>(endpoint: &'a str, payload: &'a Path, artifact: &'a Path) -> Params<'a> {
        Params {
            endpoint,
            app_token: "TKN",
            payload_json: payload,
            artifact,
            request_artifact_upload: true,
            mapping: None,
            deps: None,
            timings: None,
            strategy: Strategy::Zstd(11),
            chunked: false,
            dry_run: false,
            out: None,
        }
    }

    #[tokio::test]
    async fn dry_run_packs_zip_without_network() {
        let tmp = tempfile::tempdir().unwrap();
        let artifact = write(tmp.path(), "app.aab", b"PK\x03\x04 fake aab");
        let mapping = write(tmp.path(), "mapping.txt", b"a -> b\n");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        let out = tmp.path().join("upload.zip");

        let mut params = base_params("http://127.0.0.1:1", &payload, &artifact);
        params.mapping = Some(&mapping);
        params.dry_run = true;
        params.out = Some(&out);

        // No mock server — a network call would fail. dry-run must not make one.
        let outcome = run(params, RetryPolicy::none()).await.unwrap();
        assert_eq!(outcome, Outcome::DryRun);

        let mut zip = ZipArchive::new(std::fs::File::open(&out).unwrap()).unwrap();
        assert_eq!(
            zip.by_name("app.aab").unwrap().compression(),
            zip::CompressionMethod::Stored
        );
        assert_eq!(
            zip.by_name("mapping.txt").unwrap().compression(),
            zip::CompressionMethod::Zstd
        );
    }

    #[tokio::test]
    async fn registers_then_puts_artefact() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let artifact = write(tmp.path(), "app.aab", b"PK\x03\x04 fake aab bytes");
        let mapping = write(tmp.path(), "mapping.txt", &b"x -> y\n".repeat(50));
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc","version":"1.0"}"#);
        let put_url = format!("{}/artefact-put", server.uri());

        Mock::given(method("POST"))
            .and(path("/v2/apps/TKN/builds"))
            .and(header("X-Bugsee-Uploader", "cli"))
            .and(body_partial_json(serde_json::json!({
                "request_artifact_upload": true, "uuid": "abc"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true, "result": { "build_id": "b1", "endpoint": put_url }
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/artefact-put"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let uri = server.uri();
        let mut params = base_params(&uri, &payload, &artifact);
        params.mapping = Some(&mapping);
        let outcome = run(params, RetryPolicy::fast(3)).await.unwrap();
        assert_eq!(
            outcome,
            Outcome::Uploaded {
                build_id: "b1".into(),
                sidecar_failures: vec![]
            }
        );

        // The PUT body is the upload ZIP: artefact STORED + mapping zstd.
        let received = server.received_requests().await.unwrap();
        let put = received
            .iter()
            .find(|r| r.url.path() == "/artefact-put")
            .unwrap();
        let mut zip = ZipArchive::new(std::io::Cursor::new(put.body.clone())).unwrap();
        assert_eq!(
            zip.by_name("app.aab").unwrap().compression(),
            zip::CompressionMethod::Stored
        );
        let mut map = zip.by_name("mapping.txt").unwrap();
        assert_eq!(map.compression(), zip::CompressionMethod::Zstd);
        let mut got = Vec::new();
        map.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"x -> y\n".repeat(50));
    }

    /// The artefact PUT streams the ZIP from disk: a large artefact (bigger than
    /// the 64 KiB stream chunk) must arrive whole with an exact `Content-Length`
    /// (no chunked body, which a presigned S3 PUT rejects), and a retried attempt
    /// must re-send the complete body.
    #[tokio::test]
    async fn artefact_put_streams_with_exact_length_and_retries_whole() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..300_001u32).map(|i| (i % 251) as u8).collect();
        let artifact = write(tmp.path(), "app.aab", &data);
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc","version":"1.0"}"#);
        let put_url = format!("{}/artefact-put", server.uri());

        Mock::given(method("POST"))
            .and(path("/v2/apps/TKN/builds"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true, "result": { "build_id": "b1", "endpoint": put_url }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/artefact-put"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/artefact-put"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let uri = server.uri();
        let params = base_params(&uri, &payload, &artifact);
        run(params, RetryPolicy::fast(3)).await.unwrap();

        let received = server.received_requests().await.unwrap();
        let puts: Vec<_> = received
            .iter()
            .filter(|r| r.url.path() == "/artefact-put")
            .collect();
        assert_eq!(puts.len(), 2, "one 503 then one success");
        for put in &puts {
            assert_eq!(
                put.headers
                    .get("content-length")
                    .map(|v| v.to_str().unwrap().to_owned()),
                Some(put.body.len().to_string())
            );
            assert!(put.headers.get("transfer-encoding").is_none());
            assert_eq!(
                put.headers.get("content-type").unwrap(),
                "application/octet-stream"
            );
            let mut zip = ZipArchive::new(std::io::Cursor::new(put.body.clone())).unwrap();
            let mut got = Vec::new();
            zip.by_name("app.aab")
                .unwrap()
                .read_to_end(&mut got)
                .unwrap();
            assert_eq!(got, data, "the artefact survives the stream intact");
        }
        assert_eq!(puts[0].body, puts[1].body, "retry re-sends the same bytes");
    }

    #[tokio::test]
    async fn uploads_build_info_bundle_from_same_registration() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let artifact = write(tmp.path(), "app.aab", b"PK\x03\x04 aab");
        let deps = write(tmp.path(), "deps.json", br#"{"deps":["a"]}"#);
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        let art_url = format!("{}/art", server.uri());
        let bi_url = format!("{}/buildinfo", server.uri());

        // One registration returns BOTH endpoints; deps present so the CLI must
        // inject request_build_info_upload too.
        Mock::given(method("POST"))
            .and(path("/v2/apps/TKN/builds"))
            .and(body_partial_json(serde_json::json!({
                "request_artifact_upload": true, "request_build_info_upload": true
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": { "build_id": "b2", "endpoint": art_url, "build_info_upload_endpoint": bi_url }
            })))
            .expect(1) // exactly ONE registration — no second POST for build-info
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/art"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/buildinfo"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let uri = server.uri();
        let mut params = base_params(&uri, &payload, &artifact);
        params.deps = Some(&deps);
        let outcome = run(params, RetryPolicy::fast(3)).await.unwrap();
        assert_eq!(
            outcome,
            Outcome::Uploaded {
                build_id: "b2".into(),
                sidecar_failures: vec![]
            }
        );

        // build-info PUT body is a zstd ZIP with dependencies.json.
        let received = server.received_requests().await.unwrap();
        let bi = received
            .iter()
            .find(|r| r.url.path() == "/buildinfo")
            .unwrap();
        let mut zip = ZipArchive::new(std::io::Cursor::new(bi.body.clone())).unwrap();
        assert_eq!(
            zip.by_name("dependencies.json").unwrap().compression(),
            zip::CompressionMethod::Zstd
        );
    }

    #[tokio::test]
    async fn register_only_skips_artefact_put_but_still_bundles() {
        // request_artifact_upload = false: the build registers (carrying the
        // producer's payload), NO artefact PUT happens, but the build-info
        // bundle still ships from the same registration. This is the iOS
        // build-info / size-baseline path and what closes the no-deps gap.
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        // The artefact path is passed but must NOT be read (the file is absent).
        let absent_artifact = tmp.path().join("nonexistent.ipa");
        let deps = write(tmp.path(), "deps.json", br#"{"deps":["a"]}"#);
        let payload = write(
            tmp.path(),
            "p.json",
            br#"{"uuid":"abc","artifact_size":123}"#,
        );
        let bi_url = format!("{}/buildinfo", server.uri());

        // Registration: request_artifact_upload MUST be false; build-info true.
        Mock::given(method("POST"))
            .and(path("/v2/apps/TKN/builds"))
            .and(body_partial_json(serde_json::json!({
                "request_artifact_upload": false,
                "request_build_info_upload": true,
                "uuid": "abc",
                "artifact_size": 123
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": { "build_id": "b9", "build_info_upload_endpoint": bi_url }
            })))
            .expect(1)
            .mount(&server)
            .await;
        // The build-info bundle PUT happens; NO artefact PUT mock is mounted, so
        // any artefact PUT would surface as an unmatched request.
        Mock::given(method("PUT"))
            .and(path("/buildinfo"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let uri = server.uri();
        let mut params = base_params(&uri, &payload, &absent_artifact);
        params.request_artifact_upload = false;
        params.deps = Some(&deps);
        let outcome = run(params, RetryPolicy::fast(3)).await.unwrap();
        assert_eq!(
            outcome,
            Outcome::Uploaded {
                build_id: "b9".into(),
                sidecar_failures: vec![]
            }
        );

        // Exactly two requests: the registration POST + the build-info PUT. No
        // third request to any artefact URL.
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 2, "expected only register + build-info PUT");
        let paths: Vec<&str> = received.iter().map(|r| r.url.path()).collect();
        assert!(paths.contains(&"/v2/apps/TKN/builds"));
        assert!(paths.contains(&"/buildinfo"));
    }

    #[tokio::test]
    async fn register_only_with_no_sidecars_just_registers() {
        // The bare-minimum case that closes the no-deps-no-build-record gap: no
        // artefact bytes, no deps/timings — just a build registration POST.
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let absent_artifact = tmp.path().join("nope.ipa");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);

        Mock::given(method("POST"))
            .and(path("/v2/apps/TKN/builds"))
            .and(body_partial_json(serde_json::json!({
                "request_artifact_upload": false
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true, "result": { "build_id": "b10" }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let uri = server.uri();
        let mut params = base_params(&uri, &payload, &absent_artifact);
        params.request_artifact_upload = false;
        let outcome = run(params, RetryPolicy::fast(3)).await.unwrap();
        assert_eq!(
            outcome,
            Outcome::Uploaded {
                build_id: "b10".into(),
                sidecar_failures: vec![]
            }
        );
        // Exactly one request — the registration POST. No PUTs at all.
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].url.path(), "/v2/apps/TKN/builds");
    }

    #[tokio::test]
    async fn application_not_found_maps_to_app_token_rejected() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let artifact = write(tmp.path(), "app.aab", b"PK\x03\x04");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        // The REAL appserver returns the error at the TOP LEVEL (HTTP 200,
        // `res.error()` → `{ ok: false, error: {...} }`, no `result` wrapper).
        // `register_single` must still detect it via its `unwrap_or(&value)`
        // fallback — pinning the real wire shape, not the nested one.
        Mock::given(method("POST"))
            .and(path("/v2/apps/TKN/builds"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": false, "error": { "type": "ApplicationNotFoundError", "message": "no such app" }
            })))
            .mount(&server)
            .await;
        let uri = server.uri();
        let params = base_params(&uri, &payload, &artifact);
        let err = run(params, RetryPolicy::none()).await.unwrap_err();
        assert!(matches!(err, Error::AppTokenRejected), "got: {err:?}");
    }

    #[tokio::test]
    async fn missing_artifact_errors_before_network() {
        let tmp = tempfile::tempdir().unwrap();
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        let missing = tmp.path().join("nope.aab");
        let params = base_params("http://127.0.0.1:1", &payload, &missing);
        let err = run(params, RetryPolicy::none()).await.unwrap_err();
        assert!(matches!(err, Error::InputNotFound(_)), "got: {err:?}");
    }

    // --- bundle kill switch off: per-sidecar endpoints ---------------------

    /// The failed sidecars (name, status-code-in-reason) of a registered build.
    fn failures(o: Outcome) -> Vec<(&'static str, String)> {
        match o {
            Outcome::Uploaded {
                sidecar_failures, ..
            } => sidecar_failures
                .into_iter()
                .map(|f| (f.sidecar, f.reason))
                .collect(),
            Outcome::DryRun => panic!("not a dry run"),
        }
    }

    fn gunzip(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(bytes)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[tokio::test]
    async fn bundle_off_puts_gzipped_per_sidecar_endpoints() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let artifact = write(tmp.path(), "app.aab", b"PK\x03\x04 aab");
        let deps = write(tmp.path(), "deps.json", br#"{"deps":["a"]}"#);
        let timings = write(tmp.path(), "t.json", br#"{"total_ms":5}"#);
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);

        // Kill switch off: no build_info_upload_endpoint, per-sidecar ones instead.
        // The CLI must have asked for them.
        Mock::given(method("POST"))
            .and(path("/v2/apps/TKN/builds"))
            .and(body_partial_json(serde_json::json!({
                "request_build_info_upload": true,
                "request_dependencies_upload": true,
                "request_timings_upload": true
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "build_id": "b3",
                    "endpoint": format!("{}/art", server.uri()),
                    "dependencies_upload_endpoint": format!("{}/deps", server.uri()),
                    "timings_upload_endpoint": format!("{}/timings", server.uri())
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        for p in ["/art", "/deps", "/timings"] {
            Mock::given(method("PUT"))
                .and(path(p))
                .and(header("content-type", "application/octet-stream"))
                .respond_with(ResponseTemplate::new(200))
                .expect(1)
                .mount(&server)
                .await;
        }

        let uri = server.uri();
        let mut params = base_params(&uri, &payload, &artifact);
        params.deps = Some(&deps);
        params.timings = Some(&timings);
        let outcome = run(params, RetryPolicy::fast(3)).await.unwrap();
        assert_eq!(
            outcome,
            Outcome::Uploaded {
                build_id: "b3".into(),
                sidecar_failures: vec![]
            }
        );

        let received = server.received_requests().await.unwrap();
        let body = |p: &str| gunzip(&received.iter().find(|r| r.url.path() == p).unwrap().body);
        assert_eq!(body("/deps"), br#"{"deps":["a"]}"#);
        assert_eq!(body("/timings"), br#"{"total_ms":5}"#);
    }

    #[tokio::test]
    async fn only_requested_sidecar_flags_are_sent() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let deps = write(tmp.path(), "deps.json", b"{}");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"ok": true, "result": {"build_id": "b"}})),
            )
            .mount(&server)
            .await;
        let uri = server.uri();
        let mut params = base_params(&uri, &payload, Path::new(""));
        params.request_artifact_upload = false;
        params.deps = Some(&deps);
        run(params, RetryPolicy::none()).await.unwrap();
        let received = server.received_requests().await.unwrap();
        let body: Value = serde_json::from_slice(&received[0].body).unwrap();
        assert_eq!(body["request_build_info_upload"], true);
        assert_eq!(body["request_dependencies_upload"], true);
        assert!(body.get("request_timings_upload").is_none());
    }

    #[tokio::test]
    async fn bundle_off_and_no_sidecar_endpoint_warns_but_still_succeeds() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let deps = write(tmp.path(), "deps.json", b"{}");
        let timings = write(tmp.path(), "t.json", b"{}");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        // Server offers only the deps endpoint: timings has nowhere to go.
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "build_id": "b4",
                    "dependencies_upload_endpoint": format!("{}/deps", server.uri())
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/deps"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let uri = server.uri();
        let mut params = base_params(&uri, &payload, Path::new(""));
        params.request_artifact_upload = false;
        params.deps = Some(&deps);
        params.timings = Some(&timings);
        let outcome = run(params, RetryPolicy::none()).await.unwrap();
        assert_eq!(
            outcome,
            Outcome::Uploaded {
                build_id: "b4".into(),
                sidecar_failures: vec![SidecarFailure {
                    sidecar: "timings",
                    reason: "the server offered no upload endpoint for it".into()
                }]
            }
        );
    }

    #[tokio::test]
    async fn upload_sidecars_reports_skipped_when_server_offers_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let deps = write(tmp.path(), "deps.json", b"{}");
        let timings = write(tmp.path(), "t.json", b"{}");
        let payload = write(tmp.path(), "p.json", b"{}");
        let mut params = base_params("http://127.0.0.1:1", &payload, Path::new(""));
        params.deps = Some(&deps);
        params.timings = Some(&timings);
        let client = http::build_client().unwrap();
        let skipped = upload_sidecars(
            &client,
            RetryPolicy::none(),
            &params,
            "b5",
            &SidecarEndpoints::default(),
        )
        .await;
        assert_eq!(
            skipped.iter().map(|f| f.sidecar).collect::<Vec<_>>(),
            vec!["dependencies", "timings"]
        );

        // Only the sidecars the user supplied are reported.
        params.timings = None;
        let skipped = upload_sidecars(
            &client,
            RetryPolicy::none(),
            &params,
            "b5",
            &SidecarEndpoints::default(),
        )
        .await;
        assert_eq!(
            skipped.iter().map(|f| f.sidecar).collect::<Vec<_>>(),
            vec!["dependencies"]
        );
    }

    #[tokio::test]
    async fn sidecar_put_failure_is_reported_not_fatal() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let deps = write(tmp.path(), "deps.json", b"{}");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "build_id": "b6",
                    "dependencies_upload_endpoint": format!("{}/deps", server.uri())
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/deps"))
            .respond_with(ResponseTemplate::new(403).set_body_string(http::S3_SIG_BODY))
            .mount(&server)
            .await;
        let uri = server.uri();
        let mut params = base_params(&uri, &payload, Path::new(""));
        params.request_artifact_upload = false;
        params.deps = Some(&deps);
        let f = failures(run(params, RetryPolicy::none()).await.unwrap());
        assert_eq!(
            f.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            vec!["dependencies"]
        );
        assert!(f.iter().all(|(_, r)| r.contains("403")), "{f:?}");
        for (_, r) in &f {
            assert!(r.contains("SignatureDoesNotMatch"), "{r}");
            for leak in ["ASIA", "SECRETTOKEN", "deadbeef", "X-Amz", "abc123"] {
                assert!(!r.contains(leak), "{leak} leaked: {r}");
            }
        }
    }

    #[tokio::test]
    async fn bundle_on_wins_and_no_sidecar_put_happens() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let deps = write(tmp.path(), "deps.json", b"{}");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        let u = server.uri();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "build_id": "b7",
                    "build_info_upload_endpoint": format!("{u}/bundle"),
                    "dependencies_upload_endpoint": format!("{u}/deps")
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/bundle"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/deps"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let mut params = base_params(&u, &payload, Path::new(""));
        params.request_artifact_upload = false;
        params.deps = Some(&deps);
        let out = run(params, RetryPolicy::none()).await.unwrap();
        assert_eq!(
            out,
            Outcome::Uploaded {
                build_id: "b7".into(),
                sidecar_failures: vec![]
            }
        );
    }

    #[tokio::test]
    async fn failed_bundle_falls_back_to_per_sidecar_endpoints() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let deps = write(tmp.path(), "deps.json", b"{}");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        let u = server.uri();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "build_id": "b8",
                    "build_info_upload_endpoint": format!("{u}/bundle"),
                    "dependencies_upload_endpoint": format!("{u}/deps")
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/bundle"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/deps"))
            .and(header("content-type", "application/octet-stream"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let mut params = base_params(&u, &payload, Path::new(""));
        params.request_artifact_upload = false;
        params.deps = Some(&deps);
        let out = run(params, RetryPolicy::none()).await.unwrap();
        assert_eq!(
            out,
            Outcome::Uploaded {
                build_id: "b8".into(),
                sidecar_failures: vec![]
            }
        );
    }

    #[tokio::test]
    async fn failed_bundle_without_fallback_is_reported_not_fatal() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let deps = write(tmp.path(), "deps.json", b"{}");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        let u = server.uri();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {"build_id": "b9", "build_info_upload_endpoint": format!("{u}/bundle")}
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/bundle"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let mut params = base_params(&u, &payload, Path::new(""));
        params.request_artifact_upload = false;
        params.deps = Some(&deps);
        let f = failures(run(params, RetryPolicy::none()).await.unwrap());
        assert_eq!(
            f.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            vec!["dependencies"]
        );
        assert!(f.iter().all(|(_, r)| r.contains("500")), "{f:?}");
    }

    #[tokio::test]
    async fn partial_fallback_reports_the_bundle_failure() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let deps = write(tmp.path(), "deps.json", b"{}");
        let timings = write(tmp.path(), "t.json", b"{}");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        let u = server.uri();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "build_id": "b11",
                    "build_info_upload_endpoint": format!("{u}/bundle"),
                    "dependencies_upload_endpoint": format!("{u}/deps")
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/bundle"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let mut params = base_params(&u, &payload, Path::new(""));
        params.request_artifact_upload = false;
        params.deps = Some(&deps);
        params.timings = Some(&timings);
        // timings has no fallback endpoint -> no fallback; both sidecars reported failed.
        let f = failures(run(params, RetryPolicy::none()).await.unwrap());
        assert_eq!(
            f.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            vec!["dependencies", "timings"]
        );
        assert!(f.iter().all(|(_, r)| r.contains("500")), "{f:?}");
    }

    #[tokio::test]
    async fn chunked_bundle_off_maps_each_sidecar_to_its_endpoint() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let artifact = write(tmp.path(), "app.aab", b"PK\x03\x04 aab");
        let deps = write(tmp.path(), "deps.json", b"DEPS");
        let timings = write(tmp.path(), "t.json", b"TIMINGS");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        let u = server.uri();
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/chunk-options"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": { "chunk_size": 1048576, "max_chunks": 100 }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v2/apps/TKN/builds/chunks/check"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true, "result": { "missing": [], "upload_urls": {} }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v2/apps/TKN/builds/chunked"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "build_id": "b12",
                    "dependencies_upload_endpoint": format!("{u}/deps"),
                    "timings_upload_endpoint": format!("{u}/timings")
                }
            })))
            .mount(&server)
            .await;
        for p in ["/deps", "/timings"] {
            Mock::given(method("PUT"))
                .and(path(p))
                .and(header("content-type", "application/octet-stream"))
                .respond_with(ResponseTemplate::new(200))
                .expect(1)
                .mount(&server)
                .await;
        }
        let mut params = base_params(&u, &payload, &artifact);
        params.chunked = true;
        params.deps = Some(&deps);
        params.timings = Some(&timings);
        run(params, RetryPolicy::none()).await.unwrap();
        let received = server.received_requests().await.unwrap();
        let body = |p: &str| gunzip(&received.iter().find(|r| r.url.path() == p).unwrap().body);
        assert_eq!(body("/deps"), b"DEPS");
        assert_eq!(body("/timings"), b"TIMINGS");
    }

    #[tokio::test]
    async fn one_failed_sidecar_does_not_stop_the_other() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let deps = write(tmp.path(), "deps.json", b"{}");
        let timings = write(tmp.path(), "t.json", b"{}");
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        let u = server.uri();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "build_id": "b10",
                    "dependencies_upload_endpoint": format!("{u}/deps"),
                    "timings_upload_endpoint": format!("{u}/timings")
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/deps"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/timings"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let mut params = base_params(&u, &payload, Path::new(""));
        params.request_artifact_upload = false;
        params.deps = Some(&deps);
        params.timings = Some(&timings);
        let f = failures(run(params, RetryPolicy::none()).await.unwrap());
        assert_eq!(
            f.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            vec!["dependencies"]
        );
        assert!(f.iter().all(|(_, r)| r.contains("403")), "{f:?}");
    }

    #[tokio::test]
    async fn no_sidecars_sends_no_sidecar_flags() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let payload = write(tmp.path(), "p.json", br#"{"uuid":"abc"}"#);
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"ok": true, "result": {"build_id": "b"}})),
            )
            .mount(&server)
            .await;
        let u = server.uri();
        let mut params = base_params(&u, &payload, Path::new(""));
        params.request_artifact_upload = false;
        run(params, RetryPolicy::none()).await.unwrap();
        let received = server.received_requests().await.unwrap();
        let body: Value = serde_json::from_slice(&received[0].body).unwrap();
        for k in [
            "request_build_info_upload",
            "request_dependencies_upload",
            "request_timings_upload",
        ] {
            assert!(body.get(k).is_none(), "{k}");
        }
    }
}
