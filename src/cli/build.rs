//! `bugsee-cli build` — format-agnostic build-size commands.
//!
//! `build baseline` prints the previous build's size baseline; `build
//! size-check` also evaluates the `BUGSEE_SIZE_CHECK_*` thresholds against a
//! freshly measured artefact size and prints a machine-readable verdict. Both
//! go through the CLI's shared HTTP stack (proxy env vars, retry of
//! 408/429/5xx and transport errors), which is the reason they exist: build
//! tools that are not Xcode (the JavaScript bundler plugins first) would
//! otherwise query the endpoint with a plain `fetch` and lose all of that.
//!
//! The evaluator is the one `xcode post-action` uses (`size_check.rs`).
//!
//! ## Exit-code contract
//!
//! | code | meaning                                                              |
//! |------|----------------------------------------------------------------------|
//! | 0    | `pass`, `warn` or `skipped` (including a baseline outage, by default) |
//! | 40   | `fail` — a configured FAIL threshold was crossed                     |
//! | 2    | usage error (clap)                                                   |
//! | 20   | invalid input / missing token, package id, format or artefact size   |
//! | 21   | `--fail-on-error` only: app token rejected                           |
//! | 30/31| `--fail-on-error` only: server error / network failure               |
//!
//! An outage is NEVER a failure unless `--fail-on-error` is given: it reports
//! `skipped` / `baseline_unavailable` and exits 0.

use std::collections::HashMap;

use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::json;

use crate::cli::size_check::{
    self, Assessment, Baseline, BaselineQuery, Lookup, Prepared, Thresholds, Verdict,
};
use crate::error::{config_invalid, Error};
use crate::upload::http::RetryPolicy;

const DEFAULT_ENDPOINT: &str = "https://api.bugsee.com";

#[derive(Subcommand, Debug)]
pub enum BuildCommand {
    /// Print the previous build's size baseline for a package: the server's
    /// `{ "build": {...} | null }` answer on stdout. `build` is `null` when
    /// there is no eligible baseline yet. An unreachable server prints
    /// `{ "build": null, "unavailable": "<reason>" }` and exits 0 — pass
    /// `--fail-on-error` to exit with the failure's code instead.
    #[command(after_long_help = BASELINE_HELP)]
    Baseline(BaselineArgs),

    /// Compare a freshly measured artefact size with the previous build's and
    /// report a verdict. Works for every artefact format (`js`, `apk`, `aab`,
    /// `ipa`, ...). The thresholds are the `BUGSEE_SIZE_CHECK_*` variables
    /// (or the flags below); with none configured the check is `skipped`.
    #[command(after_long_help = SIZE_CHECK_HELP)]
    SizeCheck(SizeCheckArgs),
}

const BASELINE_HELP: &str = "\
Exit codes:
  0   baseline printed, none exists, or the server was unreachable (default)
  20  invalid input (missing --app-token / --package-id / --format)
  21  with --fail-on-error: app token rejected
  30  with --fail-on-error: server error (non-2xx, an error body or a malformed answer)
  31  with --fail-on-error: network failure after retries

The HTTP stack honours HTTP_PROXY / HTTPS_PROXY / NO_PROXY, trusts the bundled roots
plus the OS certificate store (replaced by the PEM roots in SSL_CERT_FILE /
SSL_CERT_DIR when those yield a certificate) and retries 408,
429, 5xx and transport errors. At most 2 attempts are made; with
30 s connect and 120 s request timeouts a hung host can hold the command for up to
~4 minutes before it reports `baseline_unavailable`.";

const SIZE_CHECK_HELP: &str = "\
Environment variables (a flag overrides its variable; a variable that is zero,
negative or malformed disables that gate, while a malformed flag is exit 20):
  BUGSEE_SIZE_CHECK_WARNING_PCT    warn when growth reaches this percent (a value below 1e-12 is ignored)
  BUGSEE_SIZE_CHECK_FAIL_PCT       fail when growth reaches this percent (a value below 1e-12 is ignored)
  BUGSEE_SIZE_CHECK_WARNING_BYTES  warn when growth reaches this many bytes
  BUGSEE_SIZE_CHECK_FAIL_BYTES     fail when growth reaches this many bytes
BUGSEE_SIZE_CHECK_ENABLED is not consulted: running this command is the opt-in.
Growth is compared inclusively; a shrunk or unchanged artefact always passes.

Verdicts (stdout JSON with --json; the human line always goes to stderr):
  pass     within every threshold
  warn     a warning threshold was crossed (`warning:` line on stderr)
  fail     a fail threshold was crossed
  skipped  nothing to compare; `reason` is one of
             no_thresholds         no gate configured
             no_baseline           first build, nothing to compare with
             baseline_has_no_size  the baseline build has no recorded size
             baseline_unavailable  the server could not be asked (outage)

Exit codes:
  0   pass, warn or skipped (an outage is skipped, never a failure)
  40  fail
  20  invalid input (missing --app-token / --package-id / --format,
      --artifact-size missing or zero, malformed threshold flag)
  21  with --fail-on-error: app token rejected
  30  with --fail-on-error: server error (non-2xx, an error body or a malformed answer)
  31  with --fail-on-error: network failure after retries

The HTTP stack honours HTTP_PROXY / HTTPS_PROXY / NO_PROXY, trusts the bundled roots
plus the OS certificate store (replaced by the PEM roots in SSL_CERT_FILE /
SSL_CERT_DIR when those yield a certificate) and retries 408,
429, 5xx and transport errors. At most 2 attempts are made; with
30 s connect and 120 s request timeouts a hung host can hold the command for up to
~4 minutes before it reports `baseline_unavailable`.";

/// What identifies the baseline, shared by both subcommands.
#[derive(Args, Debug)]
pub struct LookupArgs {
    /// Package identifier the build was registered under (bundle id,
    /// application id, package name).
    #[arg(long)]
    package_id: Option<String>,

    /// Artefact format the baseline was measured in (`js`, `apk`, `aab`,
    /// `ipa`, ...). Only builds of the same format are compared.
    #[arg(long)]
    format: Option<String>,

    /// Build configuration (`Release`, `production`, ...). Not sent when
    /// omitted.
    #[arg(long)]
    build_configuration: Option<String>,

    /// A build uuid the server must never return as the baseline — pass the
    /// uuid this build registers (or already registered) under, so a re-run
    /// cannot compare with itself. Sent only when given.
    #[arg(long)]
    exclude_uuid: Option<String>,

    /// Exit with the failure's code (21 / 30 / 31) when the baseline cannot be
    /// fetched, instead of reporting it and exiting 0.
    #[arg(long)]
    fail_on_error: bool,
}

#[derive(Args, Debug)]
pub struct BaselineArgs {
    #[command(flatten)]
    lookup: LookupArgs,
}

#[derive(Args, Debug)]
pub struct SizeCheckArgs {
    #[command(flatten)]
    lookup: LookupArgs,

    /// Size in bytes of the artefact being checked (must be greater than 0).
    #[arg(long)]
    artifact_size: Option<u64>,

    /// Warn when growth reaches this percent (overrides
    /// BUGSEE_SIZE_CHECK_WARNING_PCT). Zero or negative disables the gate;
    /// a positive value below 1e-12 is rejected (exit 20).
    #[arg(long, allow_hyphen_values = true)]
    warning_pct: Option<String>,

    /// Fail when growth reaches this percent (overrides
    /// BUGSEE_SIZE_CHECK_FAIL_PCT). Zero or negative disables the gate;
    /// a positive value below 1e-12 is rejected (exit 20).
    #[arg(long, allow_hyphen_values = true)]
    fail_pct: Option<String>,

    /// Warn when growth reaches this many bytes (overrides
    /// BUGSEE_SIZE_CHECK_WARNING_BYTES). Zero or negative disables the gate.
    #[arg(long, allow_hyphen_values = true)]
    warning_bytes: Option<String>,

    /// Fail when growth reaches this many bytes (overrides
    /// BUGSEE_SIZE_CHECK_FAIL_BYTES). Zero or negative disables the gate.
    #[arg(long, allow_hyphen_values = true)]
    fail_bytes: Option<String>,

    /// Print the verdict as JSON on stdout (nothing else goes to stdout). The
    /// human-readable line goes to stderr either way. `verdict` is the
    /// authority: `delta_pct` is a raw float (10000 -> 12900 reads
    /// 28.999999999999996) while the gates compare in exact integer math.
    #[arg(long)]
    json: bool,
}

/// A validated lookup request.
struct Request<'a> {
    app_token: &'a str,
    endpoint: String,
    package_id: &'a str,
    format: &'a str,
    build_configuration: &'a str,
    exclude_uuid: Option<&'a str>,
    fail_on_error: bool,
}

fn required<'a>(v: &'a Option<String>, what: &str) -> anyhow::Result<&'a str> {
    match v.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(config_invalid(format!("{what} is required"))),
    }
}

fn request<'a>(
    a: &'a LookupArgs,
    endpoint: Option<String>,
    app_token: &'a Option<String>,
) -> anyhow::Result<Request<'a>> {
    let exclude_uuid = match a.exclude_uuid.as_deref() {
        None => None,
        // The server answers a blank uuid with 400; refuse it here instead of
        // turning a producer bug into a silent `baseline_unavailable`.
        Some(u) if u.trim().is_empty() => {
            return Err(config_invalid("--exclude-uuid must not be blank"))
        }
        Some(u) => Some(u.trim()),
    };
    Ok(Request {
        app_token: required(app_token, "--app-token (or BUGSEE_APP_TOKEN)")?,
        endpoint: endpoint.unwrap_or_else(|| DEFAULT_ENDPOINT.to_string()),
        package_id: required(&a.package_id, "--package-id")?,
        format: required(&a.format, "--format")?,
        build_configuration: a
            .build_configuration
            .as_deref()
            .map(str::trim)
            .unwrap_or(""),
        exclude_uuid,
        fail_on_error: a.fail_on_error,
    })
}

impl Request<'_> {
    async fn lookup(&self, policy: RetryPolicy) -> Lookup {
        size_check::lookup_baseline(
            &self.endpoint,
            self.app_token,
            &BaselineQuery {
                package_id: self.package_id,
                format: self.format,
                build_configuration: self.build_configuration,
                exclude_uuid: self.exclude_uuid,
            },
            policy,
        )
        .await
    }
}

pub async fn dispatch(
    cmd: BuildCommand,
    endpoint: Option<String>,
    app_token: Option<String>,
) -> anyhow::Result<()> {
    run(
        cmd,
        endpoint,
        app_token,
        &super::env_map(),
        size_check::advisory_policy(),
    )
    .await
}

async fn run(
    cmd: BuildCommand,
    endpoint: Option<String>,
    app_token: Option<String>,
    env: &HashMap<String, String>,
    policy: RetryPolicy,
) -> anyhow::Result<()> {
    match cmd {
        BuildCommand::Baseline(args) => {
            let req = request(&args.lookup, endpoint, &app_token)?;
            let out = match req.lookup(policy).await {
                Lookup::Response { build } => json!({ "build": build }),
                Lookup::Unavailable(e) if req.fail_on_error => return Err(e.into()),
                Lookup::Unavailable(e) => {
                    tracing::warn!(error = %e, "Bugsee: baseline lookup failed");
                    json!({ "build": null, "unavailable": e.to_string() })
                }
            };
            println!("{out}");
            Ok(())
        }
        BuildCommand::SizeCheck(args) => {
            let req = request(&args.lookup, endpoint, &app_token)?;
            let artifact_size =
                match args.artifact_size {
                    Some(n) if n > 0 && n <= i64::MAX as u64 => n,
                    _ => return Err(config_invalid(
                        "--artifact-size is required and must be between 1 and 9223372036854775807",
                    )),
                };
            let thresholds = thresholds_from(&args, env)?;
            let verdict = if thresholds.is_empty() {
                Outcome::skipped(
                    "no_thresholds",
                    "Bugsee size check skipped — no threshold configured",
                )
            } else {
                match req.lookup(policy).await {
                    Lookup::Unavailable(e) if req.fail_on_error => return Err(e.into()),
                    Lookup::Unavailable(e) => Outcome::skipped(
                        "baseline_unavailable",
                        format!("Bugsee size check skipped — baseline unavailable: {e}"),
                    ),
                    Lookup::Response { build: None } => Outcome::skipped(
                        "no_baseline",
                        "Bugsee size check skipped — no baseline build yet",
                    ),
                    Lookup::Response { build: Some(b) } => match Baseline::from_build(&b) {
                        None => Outcome::skipped(
                            "baseline_has_no_size",
                            "Bugsee size check skipped — the baseline build has no recorded size",
                        ),
                        Some(baseline) => {
                            let prepared = Prepared::new(thresholds, baseline.clone());
                            Outcome::evaluated(prepared.assess(artifact_size), baseline)
                        }
                    },
                }
            };
            let report = Report {
                verdict: verdict.name,
                reason: verdict.reason,
                message: &verdict.message,
                artifact_size,
                baseline: verdict.baseline.as_ref(),
                delta_bytes: verdict.delta_bytes,
                delta_pct: verdict.delta_pct,
                triggered_by: verdict.triggered_by.as_deref(),
                thresholds,
            };
            if args.json {
                println!("{}", serde_json::to_string(&report)?);
            }
            if verdict.name == "fail" {
                // `main` prefixes `error: ` and exits 40.
                return Err(Error::SizeCheckFailed(verdict.message).into());
            }
            eprintln!("{}", verdict.message);
            Ok(())
        }
    }
}

/// Env thresholds with the flags laid over them, through the same resolver the
/// post-action uses. A flag that is not a number is a usage error rather than a
/// silently disabled gate.
fn thresholds_from(a: &SizeCheckArgs, env: &HashMap<String, String>) -> anyhow::Result<Thresholds> {
    let mut env = env.clone();
    for (flag, key, integer, value) in [
        (
            "--warning-pct",
            "BUGSEE_SIZE_CHECK_WARNING_PCT",
            false,
            &a.warning_pct,
        ),
        (
            "--fail-pct",
            "BUGSEE_SIZE_CHECK_FAIL_PCT",
            false,
            &a.fail_pct,
        ),
        (
            "--warning-bytes",
            "BUGSEE_SIZE_CHECK_WARNING_BYTES",
            true,
            &a.warning_bytes,
        ),
        (
            "--fail-bytes",
            "BUGSEE_SIZE_CHECK_FAIL_BYTES",
            true,
            &a.fail_bytes,
        ),
    ] {
        if let Some(v) = value {
            let ok = if integer {
                v.trim().parse::<i64>().is_ok()
            } else {
                v.trim().parse::<f64>().is_ok_and(f64::is_finite)
            };
            if !ok {
                return Err(config_invalid(format!(
                    "{flag} must be a {}number, got: {v}",
                    if integer { "whole " } else { "" }
                )));
            }
            if !integer && size_check::is_sub_resolution_pct(v) {
                return Err(config_invalid(format!(
                    "{flag} must not be a positive value below 1e-12 percent, got: {v}"
                )));
            }
            env.insert(key.to_string(), v.clone());
        }
    }
    Ok(size_check::resolve_thresholds(&env))
}

struct Outcome {
    name: &'static str,
    reason: Option<&'static str>,
    message: String,
    baseline: Option<Baseline>,
    delta_bytes: Option<i64>,
    delta_pct: Option<f64>,
    triggered_by: Option<String>,
}

impl Outcome {
    fn skipped(reason: &'static str, message: impl Into<String>) -> Self {
        Outcome {
            name: "skipped",
            reason: Some(reason),
            message: message.into(),
            baseline: None,
            delta_bytes: None,
            delta_pct: None,
            triggered_by: None,
        }
    }

    fn evaluated(a: Assessment, baseline: Baseline) -> Self {
        Outcome {
            name: match a.verdict {
                Verdict::Pass => "pass",
                Verdict::Warn => "warn",
                Verdict::Fail => "fail",
            },
            reason: None,
            message: a.line,
            baseline: Some(baseline),
            delta_bytes: Some(a.delta_bytes),
            delta_pct: Some(a.delta_pct),
            triggered_by: a.triggered_by,
        }
    }
}

/// The `--json` document. Field names are a public contract.
#[derive(Serialize)]
struct Report<'a> {
    verdict: &'static str,
    reason: Option<&'static str>,
    message: &'a str,
    artifact_size: u64,
    baseline: Option<&'a Baseline>,
    delta_bytes: Option<i64>,
    delta_pct: Option<f64>,
    triggered_by: Option<&'a str>,
    thresholds: Thresholds,
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn lookup_args(exclude: Option<&str>, fail_on_error: bool) -> LookupArgs {
        LookupArgs {
            package_id: Some("com.example.web".into()),
            format: Some("js".into()),
            build_configuration: Some("production".into()),
            exclude_uuid: exclude.map(str::to_string),
            fail_on_error,
        }
    }

    fn size_args(artifact: Option<u64>, fail_pct: Option<&str>) -> SizeCheckArgs {
        SizeCheckArgs {
            lookup: lookup_args(None, false),
            artifact_size: artifact,
            warning_pct: None,
            fail_pct: fail_pct.map(str::to_string),
            warning_bytes: None,
            fail_bytes: None,
            json: false,
        }
    }

    async fn serve(body: serde_json::Value) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .and(query_param("package_id", "com.example.web"))
            .and(query_param("format", "js"))
            .and(query_param("build_configuration", "production"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        server
    }

    async fn run_size(
        server: &MockServer,
        args: SizeCheckArgs,
        env: &[(&str, &str)],
    ) -> anyhow::Result<()> {
        let env = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        run(
            BuildCommand::SizeCheck(args),
            Some(server.uri()),
            Some("TKN".into()),
            &env,
            RetryPolicy::fast(2),
        )
        .await
    }

    fn baseline_body(size: u64) -> serde_json::Value {
        json!({ "ok": true, "result": { "build": { "artifact_size": size, "version": "1.0", "build": "7" } } })
    }

    fn code(e: &anyhow::Error) -> i32 {
        crate::error::classify(e).as_i32()
    }

    #[tokio::test]
    async fn size_check_pass_warn_fail_follow_the_thresholds() {
        let server = serve(baseline_body(1000)).await;
        // +5% under a 10% fail gate: pass.
        run_size(&server, size_args(Some(1050), Some("10")), &[])
            .await
            .unwrap();
        // +10% exactly reaches the inclusive gate: fail, exit 40.
        let err = run_size(&server, size_args(Some(1100), Some("10")), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&err), 40);
        assert!(err.to_string().contains("fail threshold 10%"), "{err}");
        // A warning gate alone warns and exits 0 (verdict pinned in the binary tests).
        let mut a = size_args(Some(1100), None);
        a.warning_bytes = Some("50".into());
        run_size(&server, a, &[]).await.unwrap();
    }

    #[tokio::test]
    async fn size_check_rejects_a_sub_resolution_pct_flag() {
        let server = serve(baseline_body(1000)).await;
        for v in ["1e-13", "0.0000000000001", "1e-999"] {
            let err = run_size(&server, size_args(Some(1001), Some(v)), &[])
                .await
                .unwrap_err();
            assert_eq!(code(&err), 20, "{err}");
            assert!(err.to_string().contains("--fail-pct"), "{err}");
        }
        // Zero still disables the gate; the minimum still works.
        run_size(&server, size_args(Some(1001), Some("0")), &[])
            .await
            .unwrap();
        // A genuine zero, however spelled, still disables the gate.
        run_size(&server, size_args(Some(1001), Some("0e-999")), &[])
            .await
            .unwrap();
        // The env var below the minimum is ignored (gate off), not a failure.
        run_size(
            &server,
            size_args(Some(1001), None),
            &[("BUGSEE_SIZE_CHECK_FAIL_PCT", "1e-13")],
        )
        .await
        .unwrap();
        let err = run_size(&server, size_args(Some(1001), Some("1e-12")), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&err), 40, "{err}");
        let mut a = size_args(Some(1001), None);
        a.warning_pct = Some("1e-13".into());
        let err = run_size(&server, a, &[]).await.unwrap_err();
        assert_eq!(code(&err), 20, "{err}");
        assert!(err.to_string().contains("--warning-pct"), "{err}");
    }

    #[tokio::test]
    async fn size_check_reads_thresholds_from_env_and_flags_override() {
        let server = serve(baseline_body(1000)).await;
        let env = [("BUGSEE_SIZE_CHECK_FAIL_PCT", "10")];
        let err = run_size(&server, size_args(Some(1200), None), &env)
            .await
            .unwrap_err();
        assert_eq!(code(&err), 40);
        // The flag wins over the variable.
        run_size(&server, size_args(Some(1200), Some("50")), &env)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn no_thresholds_skips_without_asking_the_server() {
        // A dead endpoint would make a lookup fail; no request means no outage.
        let r = run(
            BuildCommand::SizeCheck(size_args(Some(10), None)),
            Some("http://127.0.0.1:1".into()),
            Some("TKN".into()),
            &HashMap::new(),
            RetryPolicy::none(),
        )
        .await;
        assert!(r.is_ok());
    }

    #[tokio::test]
    async fn invalid_input_is_a_config_error() {
        let server = serve(baseline_body(1000)).await;
        for args in [
            size_args(None, Some("10")),
            size_args(Some(0), Some("10")),
            size_args(Some(i64::MAX as u64 + 1), Some("10")),
            size_args(Some(u64::MAX), Some("10")),
            size_args(Some(5), Some("abc")),
            {
                let mut a = size_args(Some(5), Some("10"));
                a.fail_bytes = Some("1.5".into());
                a
            },
            {
                let mut a = size_args(Some(5), Some("10"));
                a.lookup.package_id = Some("  ".into());
                a
            },
            {
                let mut a = size_args(Some(5), Some("10"));
                a.lookup.format = None;
                a
            },
            {
                let mut a = size_args(Some(5), Some("10"));
                a.lookup.exclude_uuid = Some(" ".into());
                a
            },
        ] {
            let err = run_size(&server, args, &[]).await.unwrap_err();
            assert_eq!(code(&err), 20, "{err}");
        }
        // No token.
        let err = run(
            BuildCommand::Baseline(BaselineArgs {
                lookup: lookup_args(None, false),
            }),
            Some(server.uri()),
            None,
            &HashMap::new(),
            RetryPolicy::none(),
        )
        .await
        .unwrap_err();
        assert_eq!(code(&err), 20);
        // None of that reached the server.
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn exclude_uuid_is_sent_only_when_given() {
        let server = serve(baseline_body(1000)).await;
        run(
            BuildCommand::Baseline(BaselineArgs {
                lookup: lookup_args(None, false),
            }),
            Some(server.uri()),
            Some("TKN".into()),
            &HashMap::new(),
            RetryPolicy::none(),
        )
        .await
        .unwrap();
        run(
            BuildCommand::Baseline(BaselineArgs {
                lookup: lookup_args(Some(" abc-123 "), false),
            }),
            Some(server.uri()),
            Some("TKN".into()),
            &HashMap::new(),
            RetryPolicy::none(),
        )
        .await
        .unwrap();
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].url.query_pairs().all(|(k, _)| k != "exclude_uuid"));
        let sent: Vec<_> = reqs[1]
            .url
            .query_pairs()
            .filter(|(k, _)| k == "exclude_uuid")
            .map(|(_, v)| v.into_owned())
            .collect();
        assert_eq!(sent, vec!["abc-123"]);
    }

    async fn outage_run(
        status: u16,
        body: serde_json::Value,
        fail_on_error: bool,
    ) -> anyhow::Result<()> {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&server)
            .await;
        let mut a = size_args(Some(2000), Some("10"));
        a.lookup.fail_on_error = fail_on_error;
        run_size(&server, a, &[]).await
    }

    #[tokio::test]
    async fn outage_skips_by_default_and_fails_only_on_request() {
        assert!(outage_run(503, json!({}), false).await.is_ok());
        assert!(outage_run(404, json!({}), false).await.is_ok());
        assert_eq!(
            code(&outage_run(503, json!({}), true).await.unwrap_err()),
            30
        );
        let rejected = json!({ "ok": false, "error": { "type": "ApplicationNotFoundError" } });
        assert_eq!(
            code(&outage_run(404, rejected, true).await.unwrap_err()),
            21
        );
        // A 200 that is not a baseline answer is an outage too.
        assert!(outage_run(200, json!({ "ok": true }), false).await.is_ok());
        assert_eq!(
            code(
                &outage_run(200, json!({ "ok": true }), true)
                    .await
                    .unwrap_err()
            ),
            30
        );
    }

    #[tokio::test]
    async fn transport_outage_skips_and_strict_mode_exits_31() {
        for (strict, want) in [(false, None), (true, Some(31))] {
            let mut a = size_args(Some(2000), Some("10"));
            a.lookup.fail_on_error = strict;
            let r = run(
                BuildCommand::SizeCheck(a),
                Some("http://127.0.0.1:1".into()),
                Some("TKN".into()),
                &HashMap::new(),
                RetryPolicy::fast(2),
            )
            .await;
            assert_eq!(r.err().map(|e| code(&e)), want);
        }
    }

    #[tokio::test]
    async fn first_build_and_legacy_baseline_skip() {
        for body in [
            json!({ "ok": true, "result": { "build": null } }),
            json!({ "ok": true, "result": { "build": { "version": "1.0" } } }),
        ] {
            let server = serve(body).await;
            run_size(&server, size_args(Some(2000), Some("10")), &[])
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn retries_a_transient_5xx_before_judging() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .respond_with(ResponseTemplate::new(200).set_body_json(baseline_body(1000)))
            .mount(&server)
            .await;
        // Succeeds on the retry, so the verdict is a real fail, not a skip.
        let err = run_size(&server, size_args(Some(2000), Some("10")), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&err), 40);
    }
}
