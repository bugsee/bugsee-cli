//! `bugsee-cli upload` — the unified build-time upload command tree.
//!
//! Phase A lands the `build-info` class (the per-build metadata bundle:
//! dependencies + timings + future sidecars). The `symbols` and `artefact`
//! classes are added in later passes; until then symbol uploads continue
//! through `debug-files upload`.

use clap::Subcommand;
use std::path::{Path, PathBuf};

use crate::compress;
use crate::error::{config_invalid, input_not_found};
use crate::upload::build;
use crate::upload::build_info::{self, Entry, Params};
use crate::upload::http::RetryPolicy;

const DEFAULT_ENDPOINT: &str = "https://api.bugsee.com";

#[derive(Subcommand, Debug)]
pub enum UploadCommand {
    /// Bundle per-build metadata sidecars (dependencies.json, timings.json,
    /// future *.json) into one zstd ZIP and upload with a single PUT.
    BuildInfo {
        /// Registration metadata JSON — the POST body for
        /// `/v2/apps/<token>/builds`. The CLI injects
        /// `request_build_info_upload: true` before POSTing. Required unless
        /// --upload-url is given.
        #[arg(long)]
        payload_json: Option<PathBuf>,

        /// Path to dependencies.json (packed as the `dependencies.json` entry).
        #[arg(long)]
        deps: Option<PathBuf>,

        /// Path to timings.json (packed as the `timings.json` entry).
        #[arg(long)]
        timings: Option<PathBuf>,

        /// Additional sidecar entry as `NAME=PATH` (repeatable). The bundle is
        /// additive; the worker tolerates unknown entry names.
        #[arg(long, value_name = "NAME=PATH")]
        sidecar: Vec<String>,

        /// PUT directly to this presigned URL and skip the registration POST.
        /// Use when the producer already registered the build and received the
        /// build-info upload URL in that response.
        #[arg(long)]
        upload_url: Option<String>,

        /// Disable Zstd compression (diagnostic only — default is Zstd level 11).
        #[arg(long)]
        no_zstd: bool,

        /// Zstd level (1..=22). Defaults to 11; values below 9 are rejected.
        #[arg(long)]
        zstd_level: Option<i64>,

        /// With --dry-run, write the would-be-uploaded ZIP to this path.
        #[arg(long)]
        out: Option<PathBuf>,

        /// Pack the bundle but skip all network I/O. Combine with --out to
        /// inspect the exact bytes that would be uploaded.
        #[arg(long)]
        dry_run: bool,
    },

    /// Register a build and upload its artefact in one flow: POST the metadata
    /// to /v2/apps/<token>/builds, then upload the normalized upload ZIP
    /// (artefact STORED + optional zstd mapping) — single-PUT, or via the
    /// chunked protocol with --chunked (for large artefacts). When
    /// --deps/--timings are given, they ship from the same registration (no
    /// second POST): in the build-info bundle when the server offers it,
    /// otherwise as gzipped per-sidecar uploads (also if the bundle upload
    /// fails, provided the server signed an endpoint for every sidecar). A
    /// sidecar that still does not upload is reported with a warning but never
    /// fails a registered build (the build id is printed, the exit code is 0).
    Build {
        /// Registration metadata JSON — the POST body for
        /// `/v2/apps/<token>/builds`. The CLI injects `request_artifact_upload`
        /// (and `request_build_info_upload` plus `request_dependencies_upload` /
        /// `request_timings_upload` for the sidecars that are present).
        #[arg(long)]
        payload_json: PathBuf,

        /// Build artefact (`.aab`/`.apk`/`.ipa`), STORED verbatim in the ZIP.
        ///
        /// OPTIONAL. Without it the build is REGISTERED and no bytes are shipped — which is the
        /// normal case on every platform that does not opt into size analysis, and the only case a
        /// web build can express (it has no single artefact to ship). The payload still carries the
        /// producer's `uuid`, `version` and the rest, and `--deps`/`--timings` still travel, because
        /// the build-info bundle is a separate upload from the artefact.
        #[arg(long)]
        artifact: Option<PathBuf>,

        /// Optional R8/ProGuard mapping.txt, zstd-packed alongside the artefact.
        #[arg(long)]
        mapping: Option<PathBuf>,

        /// Optional dependencies.json sidecar (build-info bundle component, or a
        /// per-sidecar upload when the server does not offer the bundle).
        #[arg(long)]
        deps: Option<PathBuf>,

        /// Optional timings.json sidecar (build-info bundle component, or a
        /// per-sidecar upload when the server does not offer the bundle).
        #[arg(long)]
        timings: Option<PathBuf>,

        /// Disable Zstd compression (diagnostic only — default is Zstd level 11).
        #[arg(long)]
        no_zstd: bool,

        /// Zstd level (1..=22). Defaults to 11; values below 9 are rejected.
        #[arg(long)]
        zstd_level: Option<i64>,

        /// Upload the artefact via the chunked protocol (for large artefacts)
        /// instead of a single PUT.
        #[arg(long)]
        chunked: bool,

        /// With --dry-run, write the would-be-uploaded artefact ZIP to this path.
        #[arg(long)]
        out: Option<PathBuf>,

        /// Pack the upload ZIP but skip registration + all network I/O.
        #[arg(long)]
        dry_run: bool,

        /// Print a machine-readable outcome on stdout (one JSON object) instead of the bare build id:
        /// `{"build_registered":bool,"build_id":str|null,"sidecar_failures":[{"sidecar","reason"}],
        /// "dry_run":bool}` (`sidecar` is `"dependencies"` or `"timings"`). A sidecar (deps/timings)
        /// failure after a successful registration still exits 0 -- the build IS registered -- and is
        /// listed here, so a caller never has to parse stderr nor retry (a second registration POST can
        /// double-register). When the artefact PUT fails after registration (the default single-PUT path) the
        /// object is still printed, with `build_registered` true, the `build_id` and an extra
        /// `"error":str`, and the exit code stays non-zero. An error before registration prints nothing.
        /// With `--chunked` the build-creating submit is the last request, so the object is printed
        /// when it answered 2xx with an unusable body (the build may exist: `build_registered` true,
        /// `build_id` null when none came back) -- the same rule as the default single-PUT registration. An
        /// error the server reports in-band (HTTP 200 with `ok:false` / an `error`) created nothing on
        /// either path: nothing is printed, `ApplicationNotFoundError` exits 21, anything else 30. A failure in any earlier chunked step (options, check,
        /// chunk PUTs) registered nothing and prints nothing; a refused (non-2xx) or transport-failed
        /// submit prints nothing either, which does not prove the build was never created.
        #[arg(long)]
        json: bool,
    },
}

pub async fn dispatch(
    cmd: UploadCommand,
    endpoint: Option<String>,
    app_token: Option<String>,
) -> anyhow::Result<()> {
    match cmd {
        UploadCommand::BuildInfo {
            payload_json,
            deps,
            timings,
            sidecar,
            upload_url,
            no_zstd,
            zstd_level,
            out,
            dry_run,
        } => {
            let strategy = compress::resolve_strategy(no_zstd, zstd_level)?;

            // Assemble entries in a stable order: deps, timings, then sidecars
            // in CLI order. Names double as ZIP entry names the worker dispatches on.
            let mut entries: Vec<Entry> = Vec::new();
            if let Some(source) = deps {
                entries.push(Entry {
                    name: "dependencies.json".into(),
                    source,
                });
            }
            if let Some(source) = timings {
                entries.push(Entry {
                    name: "timings.json".into(),
                    source,
                });
            }
            for spec in &sidecar {
                let (name, source) = parse_sidecar(spec)?;
                entries.push(Entry { name, source });
            }

            if entries.is_empty() {
                return Err(config_invalid(
                    "nothing to upload: pass at least one of --deps / --timings / --sidecar",
                ));
            }

            // Reject duplicate entry names — the worker keys per-asset processing
            // on the entry name, so a collision would silently drop a sidecar.
            for i in 0..entries.len() {
                for j in (i + 1)..entries.len() {
                    if entries[i].name == entries[j].name {
                        return Err(config_invalid(format!(
                            "duplicate bundle entry name: {}",
                            entries[i].name
                        )));
                    }
                }
            }

            // Every source must exist and be a regular file.
            for e in &entries {
                if !e.source.is_file() {
                    return Err(input_not_found(format!(
                        "bundle entry source does not exist or is not a file: {} (entry: {})",
                        e.source.display(),
                        e.name
                    )));
                }
            }

            if out.is_some() && !dry_run {
                return Err(config_invalid("--out is only valid with --dry-run"));
            }

            let endpoint = endpoint.unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());

            let params = Params {
                endpoint: &endpoint,
                app_token: app_token.as_deref(),
                payload_json: payload_json.as_deref(),
                upload_url: upload_url.as_deref(),
                entries: &entries,
                strategy,
                out: out.as_deref(),
                dry_run,
            };
            build_info::run(params, RetryPolicy::default()).await?;
            Ok(())
        }

        UploadCommand::Build {
            payload_json,
            artifact,
            mapping,
            deps,
            timings,
            no_zstd,
            zstd_level,
            chunked,
            out,
            dry_run,
            json,
        } => {
            let strategy = compress::resolve_strategy(no_zstd, zstd_level)?;
            if out.is_some() && !dry_run {
                return Err(config_invalid("--out is only valid with --dry-run"));
            }
            let app_token = app_token.as_deref().ok_or_else(|| {
                config_invalid("--app-token (or BUGSEE_APP_TOKEN) is required for `upload build`")
            })?;
            // Fail fast on missing optional sidecars (artefact itself is checked
            // in build::run); a missing file the producer named is a real error,
            // not a silently-skipped upload.
            for (label, p) in [
                ("--mapping", &mapping),
                ("--deps", &deps),
                ("--timings", &timings),
            ] {
                if let Some(path) = p {
                    if !path.is_file() {
                        return Err(input_not_found(format!(
                            "{label} does not exist or is not a file: {}",
                            path.display()
                        )));
                    }
                }
            }
            // Flags that only describe how ARTEFACT bytes travel, or what rides inside the
            // artefact ZIP, are contradictions without one. Rejected rather than ignored: silently
            // dropping a `--mapping` costs symbolication, and a caller who passed `--chunked` is
            // telling us they expect bytes to move.
            if artifact.is_none() {
                for (flag, present) in [
                    ("--mapping", mapping.is_some()),
                    ("--chunked", chunked),
                    ("--out", out.is_some()),
                ] {
                    if present {
                        return Err(config_invalid(format!(
                            "{flag} needs --artifact: without an artefact the build is only \
                             registered and no bytes are packed or sent"
                        )));
                    }
                }
            }
            let endpoint = endpoint.unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());
            let params = build::Params {
                endpoint: &endpoint,
                app_token,
                payload_json: &payload_json,
                // Read only when bytes ship; `build::run` never touches it otherwise.
                artifact: artifact.as_deref().unwrap_or(Path::new("")),
                request_artifact_upload: artifact.is_some(),
                mapping: mapping.as_deref(),
                deps: deps.as_deref(),
                timings: timings.as_deref(),
                strategy,
                chunked,
                dry_run,
                out: out.as_deref(),
            };
            let (result, registered) = build::run_reporting(params, RetryPolicy::default()).await;
            let outcome = match result {
                Ok(o) => o,
                Err(e) => {
                    // The build IS registered: say so on stdout (it carries the build id) so the
                    // caller can tell this from "never registered". The exit stays non-zero.
                    if json {
                        if let Some(id) = &registered {
                            println!("{}", render_failed_build_json(id, &e));
                        }
                    }
                    return Err(e.into());
                }
            };
            // stdout carries the build id (or, with --json, the full outcome) so the producer
            // can correlate.
            if let Some(line) = render_build_outcome(&outcome, json) {
                println!("{line}");
            }
            Ok(())
        }
    }
}

/// What `upload build` prints on stdout. Plain mode keeps the historical bare build id (nothing for
/// `--dry-run`); `--json` always prints one object -- field names are a public contract.
fn render_build_outcome(outcome: &build::Outcome, json: bool) -> Option<String> {
    match (outcome, json) {
        (build::Outcome::Uploaded { build_id, .. }, false) => Some(build_id.clone()),
        (build::Outcome::DryRun, false) => None,
        (
            build::Outcome::Uploaded {
                build_id,
                sidecar_failures,
            },
            true,
        ) => Some(
            serde_json::json!({
                "build_registered": true,
                // Empty = the server acknowledged without an id: null, as in the failure object.
                "build_id": if build_id.is_empty() { None } else { Some(build_id.as_str()) },
                "sidecar_failures": sidecar_failures
                    .iter()
                    .map(|f| serde_json::json!({ "sidecar": f.sidecar, "reason": f.reason }))
                    .collect::<Vec<_>>(),
                "dry_run": false,
            })
            .to_string(),
        ),
        (build::Outcome::DryRun, true) => Some(
            serde_json::json!({
                "build_registered": false,
                "build_id": null,
                "sidecar_failures": [],
                "dry_run": true,
            })
            .to_string(),
        ),
    }
}

/// The `--json` object for a run that failed AFTER the build registered. Same fields as the success
/// object, plus `error` (the failure's message); `sidecar_failures` is empty because the sidecars
/// were never reached.
fn render_failed_build_json(build_id: &str, error: &crate::error::Error) -> String {
    serde_json::json!({
        "build_registered": true,
        // An empty id means the server accepted the registration without returning one.
        "build_id": if build_id.is_empty() { None } else { Some(build_id) },
        "sidecar_failures": [],
        "dry_run": false,
        "error": error.to_string(),
    })
    .to_string()
}

/// Parse a `NAME=PATH` sidecar spec. The name must be a clean filename (no path
/// separators / `..`) since it becomes a ZIP entry name the worker dispatches on.
fn parse_sidecar(spec: &str) -> anyhow::Result<(String, PathBuf)> {
    let (name, path) = spec
        .split_once('=')
        .ok_or_else(|| config_invalid(format!("--sidecar must be NAME=PATH, got: {spec}")))?;
    let name = name.trim();
    if name.is_empty() {
        return Err(config_invalid(format!(
            "--sidecar name is empty in: {spec}"
        )));
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(config_invalid(format!(
            "--sidecar name must be a plain filename (no path separators): {name}"
        )));
    }
    if path.is_empty() {
        return Err(config_invalid(format!(
            "--sidecar path is empty in: {spec}"
        )));
    }
    Ok((name.to_string(), PathBuf::from(path)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uploaded(failures: Vec<build::SidecarFailure>) -> build::Outcome {
        build::Outcome::Uploaded {
            build_id: "b1".into(),
            sidecar_failures: failures,
        }
    }

    #[test]
    fn plain_outcome_is_the_bare_build_id_or_nothing() {
        assert_eq!(
            render_build_outcome(&uploaded(vec![]), false).as_deref(),
            Some("b1")
        );
        assert_eq!(render_build_outcome(&build::Outcome::DryRun, false), None);
    }

    #[test]
    fn json_outcome_reports_registration_and_sidecar_failures() {
        let f = build::SidecarFailure {
            sidecar: "timings",
            reason: "boom".into(),
        };
        let v: serde_json::Value =
            serde_json::from_str(&render_build_outcome(&uploaded(vec![f]), true).unwrap()).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"build_registered": true, "build_id": "b1",
                "sidecar_failures": [{"sidecar": "timings", "reason": "boom"}], "dry_run": false})
        );
        let anon: serde_json::Value = serde_json::from_str(
            &render_build_outcome(
                &build::Outcome::Uploaded {
                    build_id: String::new(),
                    sidecar_failures: vec![],
                },
                true,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(anon["build_id"], serde_json::Value::Null);
        assert_eq!(anon["build_registered"], true);
        let clean: serde_json::Value =
            serde_json::from_str(&render_build_outcome(&uploaded(vec![]), true).unwrap()).unwrap();
        assert_eq!(clean["sidecar_failures"], serde_json::json!([]));
    }

    #[test]
    fn failed_json_keeps_the_registration_and_carries_the_error() {
        let e = crate::error::Error::UploadServer {
            status: 500,
            message: "boom".into(),
        };
        let v: serde_json::Value =
            serde_json::from_str(&render_failed_build_json("b1", &e)).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"build_registered": true, "build_id": "b1",
                "sidecar_failures": [], "dry_run": false, "error": e.to_string()})
        );
        let no_id: serde_json::Value =
            serde_json::from_str(&render_failed_build_json("", &e)).unwrap();
        assert_eq!(no_id["build_id"], serde_json::Value::Null);
        assert_eq!(no_id["build_registered"], true);
    }

    #[test]
    fn json_dry_run_is_not_registered() {
        let v: serde_json::Value =
            serde_json::from_str(&render_build_outcome(&build::Outcome::DryRun, true).unwrap())
                .unwrap();
        assert_eq!(
            v,
            serde_json::json!({"build_registered": false, "build_id": null,
                "sidecar_failures": [], "dry_run": true})
        );
    }

    #[test]
    fn parse_sidecar_accepts_clean_name() {
        let (name, path) = parse_sidecar("vcs.json=/tmp/vcs.json").unwrap();
        assert_eq!(name, "vcs.json");
        assert_eq!(path, PathBuf::from("/tmp/vcs.json"));
    }

    #[test]
    fn parse_sidecar_allows_equals_in_path() {
        // split_once stops at the first '=', so query-ish paths survive.
        let (name, path) = parse_sidecar("a.json=/tmp/x=y.json").unwrap();
        assert_eq!(name, "a.json");
        assert_eq!(path, PathBuf::from("/tmp/x=y.json"));
    }

    #[test]
    fn parse_sidecar_rejects_missing_separator() {
        assert!(parse_sidecar("vcs.json").is_err());
    }

    #[test]
    fn parse_sidecar_rejects_path_traversal_and_separators() {
        assert!(parse_sidecar("../evil=/tmp/x").is_err());
        assert!(parse_sidecar("a/b.json=/tmp/x").is_err());
        assert!(parse_sidecar("a\\b.json=/tmp/x").is_err());
    }

    #[test]
    fn parse_sidecar_rejects_empty_sides() {
        assert!(parse_sidecar("=/tmp/x").is_err());
        assert!(parse_sidecar("a.json=").is_err());
    }
}
