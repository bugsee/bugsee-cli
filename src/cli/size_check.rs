//! In-build artefact size-check — the Rust port of the iOS BugseeAgent's
//! `prepare_size_check` / `_evaluate_size_check` / `run_size_check`.
//!
//! When `BUGSEE_SIZE_CHECK_ENABLED` is set and at least one threshold is
//! configured, the post-action fetches the previous build's `artifact_size`
//! from `/v2/apps/<token>/builds/baseline` and compares it to the freshly
//! packaged `.ipa`. Growth past a WARNING threshold prints a `warning:` line;
//! growth past a FAIL threshold prints an `error:` line and exits non-zero
//! (`ExitCode::SizeCheckFailed`) — the one place the post-action deliberately
//! fails the build.
//!
//! The baseline is fetched BEFORE the build is registered so the lookup can
//! never pick up the in-flight build as its own baseline (the server's baseline
//! filter requires `status='ready'`, but propagation is async — fetching
//! pre-register sidesteps the race entirely).
//!
//! Every infrastructure problem (master switch off, no thresholds, no
//! package_id, baseline lookup failure, first build) degrades to "skip" — the
//! size-check never fails a build on infra trouble, only on real growth.

use std::collections::HashMap;

use serde::Serialize;
use serde_json::Value;

use crate::error::Error;
use crate::upload::build_info::builds_url;
use crate::upload::http::{self, RetryPolicy};

/// Configured growth thresholds. Each gate is independently optional; a `0` /
/// unset / malformed value disables that gate (mirrors the agent + the Android
/// plugin). All-`None` means "no active gate" → skip.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Thresholds {
    pub warning_pct: Option<f64>,
    pub fail_pct: Option<f64>,
    pub warning_bytes: Option<u64>,
    pub fail_bytes: Option<u64>,
}

impl Thresholds {
    pub fn is_empty(&self) -> bool {
        self.warning_pct.is_none()
            && self.fail_pct.is_none()
            && self.warning_bytes.is_none()
            && self.fail_bytes.is_none()
    }
}

/// The previous build's size baseline for this `(app, package_id, format,
/// configuration)`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Baseline {
    pub artifact_size: u64,
    pub version: Option<String>,
    pub build: Option<String>,
}

/// A prepared check: the active thresholds + the resolved baseline. Produced by
/// [`prepare`] before registration; consumed by [`Prepared::decide`] after.
#[derive(Debug, Clone)]
pub struct Prepared {
    thresholds: Thresholds,
    baseline: Baseline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Warn,
    Fail,
}

/// The full outcome of one evaluation: the verdict, the formatted log line and
/// the numbers behind it (what `build size-check --json` reports).
#[derive(Debug, Clone, PartialEq)]
pub struct Assessment {
    pub verdict: Verdict,
    pub line: String,
    /// The gate that fired (`fail threshold 10%`), `None` for a pass.
    pub triggered_by: Option<String>,
    pub delta_bytes: i64,
    pub delta_pct: f64,
}

fn env_truthy(env: &HashMap<String, String>, key: &str) -> bool {
    match env.get(key).map(|s| s.trim().to_ascii_lowercase()) {
        Some(v) => matches!(v.as_str(), "1" | "true" | "yes" | "on"),
        None => false,
    }
}

/// Parse a positive, finite float env var; `None` when unset / empty / malformed
/// / `<= 0` / non-finite / below [`MIN_PCT`] (that one with a warning). Mirrors the agent's `parse_float` (which rejects NaN
/// and ±Inf so a threshold can't be silently un-triggerable).
fn parse_pos_float(env: &HashMap<String, String>, key: &str) -> Option<f64> {
    let raw = env.get(key)?;
    if raw.is_empty() {
        return None;
    }
    if is_sub_resolution_pct(raw) {
        // Below the gate's resolution it would truncate to 0% and fire on any
        // growth; treat it like any other unusable value (gate disabled), loudly.
        tracing::warn!("{key}={raw} is below the minimum {MIN_PCT} percent; ignoring it");
        return None;
    }
    let v: f64 = raw.trim().parse().ok()?;
    (v.is_finite() && v > 0.0).then_some(v)
}

/// Parse a positive integer env var; `None` when unset / empty / malformed /
/// `<= 0`. Mirrors the agent's `parse_int`.
fn parse_pos_int(env: &HashMap<String, String>, key: &str) -> Option<u64> {
    let raw = env.get(key)?;
    if raw.is_empty() {
        return None;
    }
    // The agent parses with Python `int()` (base 10, sign allowed); a negative
    // or zero value disables the gate. `i64` then filter > 0 matches that.
    let v: i64 = raw.trim().parse().ok()?;
    if v > 0 {
        Some(v as u64)
    } else {
        None
    }
}

/// Read the `BUGSEE_SIZE_CHECK_*` threshold env vars.
pub fn resolve_thresholds(env: &HashMap<String, String>) -> Thresholds {
    Thresholds {
        warning_pct: parse_pos_float(env, "BUGSEE_SIZE_CHECK_WARNING_PCT"),
        fail_pct: parse_pos_float(env, "BUGSEE_SIZE_CHECK_FAIL_PCT"),
        warning_bytes: parse_pos_int(env, "BUGSEE_SIZE_CHECK_WARNING_BYTES"),
        fail_bytes: parse_pos_int(env, "BUGSEE_SIZE_CHECK_FAIL_BYTES"),
    }
}

/// Compact byte renderer mirroring the front-end's (and the Android plugin's),
/// so users read one set of numbers across the stack. Negative values keep their
/// sign; the unit is chosen by magnitude.
pub fn format_bytes(n: i64) -> String {
    let abs_n = n.unsigned_abs();
    if abs_n < 1024 {
        format!("{n} B")
    } else if abs_n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else if abs_n < 1024 * 1024 * 1024 {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", n as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Percent renderer: whole numbers print without a decimal, else one decimal
/// place. Mirrors the agent's `_format_pct`.
pub fn format_pct(p: f64) -> String {
    if p == p.trunc() {
        format!("{}%", p as i64)
    } else {
        format!("{p:.1}%")
    }
}

/// Fractional decimal digits [`reaches_pct`] honours.
const MAX_FRAC_DIGITS: usize = 12;

/// Smallest percent threshold the gate can represent (`10^-MAX_FRAC_DIGITS`).
/// A smaller positive value would truncate to 0 and fire on any growth, so
/// callers reject it instead.
pub const MIN_PCT: f64 = 1e-12;

/// Whether `raw` is a positive number below [`MIN_PCT`], including one that
/// underflows `f64` to 0.0 (`1e-999`): a nonzero mantissa distinguishes it from
/// a genuine zero (`0`, `0e-999`), which disables the threshold. A negative
/// value (`-1e-999` included) is never sub-resolution; it disables as before.
pub fn is_sub_resolution_pct(raw: &str) -> bool {
    let t = raw.trim();
    if t.starts_with('-') {
        return false;
    }
    match t.parse::<f64>() {
        Ok(v) if v.is_finite() && v < MIN_PCT => t
            .split(['e', 'E'])
            .next()
            .is_some_and(|m| m.bytes().any(|b| (b'1'..=b'9').contains(&b))),
        _ => false,
    }
}

/// Inclusive percent gate: `delta_bytes * 100 >= pct * baseline`, evaluated in
/// exact integer math on the threshold's shortest decimal form. Comparing the
/// derived `delta / base * 100` rounds (29% of 10000 -> 12900 gives
/// 28.999999999999996), and so does an f64 product for a fractional threshold
/// (0.27 * 1640000 = 442800.00000000006). Rust's `f64` Display is the shortest
/// decimal that round-trips, i.e. exactly what the user configured, so it is
/// split into an integer numerator and a power-of-ten denominator and compared
/// as u128. Up to 12 fractional digits are honoured (further digits are
/// truncated); a threshold too large to represent saturates and never fires.
fn reaches_pct(delta_bytes: i64, baseline_size: u64, pct: f64) -> bool {
    let text = pct.to_string();
    let (int_part, frac_part) = text.split_once('.').unwrap_or((text.as_str(), ""));
    let frac = &frac_part[..frac_part.len().min(MAX_FRAC_DIGITS)];
    let digits = format!("{int_part}{frac}");
    let numerator = digits.parse::<u128>().unwrap_or(u128::MAX);
    let denominator = 10u128.pow(frac.len() as u32);
    let lhs = (delta_bytes as u128).saturating_mul(100 * denominator);
    let rhs = numerator.saturating_mul(baseline_size as u128);
    lhs >= rhs
}

/// Pure threshold evaluation. Returns `(verdict, triggered_by, delta_bytes,
/// delta_pct)`. A shrunk or flat artefact always PASSes (the feature is a growth
/// alarm). FAIL wins over WARN; percent is checked before bytes within a
/// severity so the log names the more familiar number. Port of
/// `_evaluate_size_check`.
fn evaluate(
    local_size: u64,
    baseline_size: u64,
    t: &Thresholds,
) -> (Verdict, Option<String>, i64, f64) {
    if baseline_size == 0 {
        return (Verdict::Pass, None, 0, 0.0);
    }
    let delta_bytes = local_size as i64 - baseline_size as i64;
    let delta_pct = (delta_bytes as f64 / baseline_size as f64) * 100.0;
    if delta_bytes <= 0 {
        return (Verdict::Pass, None, delta_bytes, delta_pct);
    }
    let delta_bytes_u = delta_bytes as u64;

    if let Some(fp) = t.fail_pct {
        if reaches_pct(delta_bytes, baseline_size, fp) {
            return (
                Verdict::Fail,
                Some(format!("fail threshold {}", format_pct(fp))),
                delta_bytes,
                delta_pct,
            );
        }
    }
    if let Some(fb) = t.fail_bytes {
        if delta_bytes_u >= fb {
            return (
                Verdict::Fail,
                Some(format!("fail threshold {}", format_bytes(fb as i64))),
                delta_bytes,
                delta_pct,
            );
        }
    }
    if let Some(wp) = t.warning_pct {
        if reaches_pct(delta_bytes, baseline_size, wp) {
            return (
                Verdict::Warn,
                Some(format!("warning threshold {}", format_pct(wp))),
                delta_bytes,
                delta_pct,
            );
        }
    }
    if let Some(wb) = t.warning_bytes {
        if delta_bytes_u >= wb {
            return (
                Verdict::Warn,
                Some(format!("warning threshold {}", format_bytes(wb as i64))),
                delta_bytes,
                delta_pct,
            );
        }
    }
    (Verdict::Pass, None, delta_bytes, delta_pct)
}

impl Prepared {
    /// Evaluate the freshly built artefact against the prepared baseline and
    /// return the verdict plus the fully-formatted log line. PASS → the bare
    /// summary; WARN → `warning: <summary> — exceeds <gate>`; FAIL → `<summary>
    /// — exceeds <gate>` (the caller wraps the FAIL line in
    /// `Error::SizeCheckFailed`, and `main` prepends `error: `). Port of
    /// `run_size_check`'s formatting.
    pub fn decide(&self, local_size: u64) -> (Verdict, String) {
        let a = self.assess(local_size);
        (a.verdict, a.line)
    }

    /// [`Self::decide`] plus the numbers behind the verdict.
    pub fn assess(&self, local_size: u64) -> Assessment {
        let (verdict, triggered_by, delta_bytes, delta_pct) =
            evaluate(local_size, self.baseline.artifact_size, &self.thresholds);

        let baseline_label = match (&self.baseline.version, &self.baseline.build) {
            (Some(v), Some(b)) if !v.is_empty() && !b.is_empty() => format!("version {v} ({b})"),
            (Some(v), _) if !v.is_empty() => format!("version {v}"),
            (_, Some(b)) if !b.is_empty() => format!("({b})"),
            _ => "previous build".to_string(),
        };

        // Positive deltas get an explicit `+`; negative ones already carry `-`.
        let pct = format_pct(delta_pct);
        let bytes = format_bytes(delta_bytes);
        let delta_pct_signed = if delta_bytes >= 0 {
            format!("+{pct}")
        } else {
            pct
        };
        let delta_bytes_signed = if delta_bytes >= 0 {
            format!("+{bytes}")
        } else {
            bytes
        };

        let summary = format!(
            "Bugsee size check: {} → {} ({}, {}) vs {}",
            format_bytes(self.baseline.artifact_size as i64),
            format_bytes(local_size as i64),
            delta_pct_signed,
            delta_bytes_signed,
            baseline_label,
        );

        let line = match verdict {
            Verdict::Pass => summary,
            Verdict::Warn => format!(
                "warning: {summary} — exceeds {}",
                triggered_by.as_deref().unwrap_or_default()
            ),
            Verdict::Fail => format!(
                "{summary} — exceeds {}",
                triggered_by.as_deref().unwrap_or_default()
            ),
        };
        Assessment {
            verdict,
            line,
            triggered_by,
            delta_bytes,
            delta_pct,
        }
    }
}

impl Prepared {
    /// Build a prepared check from resolved parts (the `build size-check`
    /// subcommand resolves its own thresholds and baseline).
    pub fn new(thresholds: Thresholds, baseline: Baseline) -> Self {
        Self {
            thresholds,
            baseline,
        }
    }
}

/// What to ask `GET /v2/apps/<token>/builds/baseline` for.
#[derive(Debug, Clone, Copy)]
pub struct BaselineQuery<'a> {
    pub package_id: &'a str,
    /// The artefact format the baseline was measured in (`ipa`, `apk`, `aab`,
    /// `js`, ...). The size-check only ever compares like with like.
    pub format: &'a str,
    /// Empty = not sent (the server then ignores the configuration).
    pub build_configuration: &'a str,
    /// A build uuid the server must never return as the baseline. Sent ONLY
    /// when given (appserver `exclude_uuid`): a re-run of a build that already
    /// registered under this uuid must not compare with itself.
    pub exclude_uuid: Option<&'a str>,
}

/// The outcome of one baseline lookup.
#[derive(Debug)]
pub enum Lookup {
    /// The server answered. `build` is the baseline build object, or `None` for
    /// `{ build: null }` (no eligible baseline yet).
    Response { build: Option<Value> },
    /// The server could not be asked or did not give a usable answer (transport
    /// failure after retries, non-2xx, malformed payload). Carries the typed
    /// error so a caller that opted into strictness can fail with the right
    /// exit code.
    Unavailable(Error),
}

impl Baseline {
    /// Read the size baseline out of a server build object. `None` when it has
    /// no positive `artifact_size`: a legacy build without one is not compared
    /// (a different methodology).
    pub fn from_build(build: &Value) -> Option<Baseline> {
        // `as_f64()` on a JSON number is always finite, so `<= 0.0` is exhaustive.
        let artifact_size = build.get("artifact_size").and_then(Value::as_f64)?;
        // Positive whole number that fits an i64 (the delta math is signed): a
        // fractional or absurd server value is "no usable baseline", not a gate.
        if artifact_size < 1.0 || artifact_size.fract() != 0.0 || artifact_size >= i64::MAX as f64 {
            return None;
        }
        let str_field = |k: &str| {
            build
                .get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        Some(Baseline {
            artifact_size: artifact_size as u64,
            version: str_field("version"),
            build: str_field("build"),
        })
    }
}

/// GET the baseline through the shared HTTP client: proxy env vars, retry of
/// 408/429/5xx and transport errors. Never panics and never fails the process;
/// every problem is a [`Lookup::Unavailable`] the caller decides about.
pub async fn lookup_baseline(
    endpoint: &str,
    app_token: &str,
    q: &BaselineQuery<'_>,
    policy: RetryPolicy,
) -> Lookup {
    let url = format!("{}/baseline", builds_url(endpoint, app_token));
    let mut query: Vec<(&str, &str)> = vec![("package_id", q.package_id), ("format", q.format)];
    if !q.build_configuration.is_empty() {
        query.push(("build_configuration", q.build_configuration));
    }
    if let Some(uuid) = q.exclude_uuid {
        query.push(("exclude_uuid", uuid));
    }

    let client = match http::build_client() {
        Ok(c) => c,
        Err(e) => return Lookup::Unavailable(e),
    };
    let resp = match http::send_with_retry(policy, "size-check baseline lookup", true, || {
        client
            .get(&url)
            .header(http::TELEMETRY_HEADER, http::TELEMETRY_VALUE)
            .query(&query)
    })
    .await
    {
        Ok(r) => r,
        Err(e) => return Lookup::Unavailable(e),
    };
    let status = resp.status();
    let text = match resp.text().await {
        Ok(t) => t,
        Err(e) => {
            return Lookup::Unavailable(Error::UploadTransport(format!("{}", e.without_url())))
        }
    };
    let parsed: Option<Value> = serde_json::from_str(&text).ok();
    // Tolerate the `{ ok, result: {...} }` envelope and the flat shape.
    let result = parsed
        .as_ref()
        .map(|p| p.get("result").filter(|r| r.is_object()).unwrap_or(p));

    // The real appserver reports errors as HTTP 200 with the error at the TOP
    // LEVEL (`{ ok: false, error: { type } }`, no `result`), so look for it
    // whatever the status, in both the top-level and the enveloped position.
    let error_type = parsed
        .as_ref()
        // `"error": null` is "no error" (as `Option` elsewhere), and must not
        // mask a real error in the other position, so filter each separately.
        .and_then(|p| p.get("error").filter(|e| !e.is_null()))
        .or_else(|| result.and_then(|r| r.get("error").filter(|e| !e.is_null())))
        .map(|e| e.get("type").and_then(Value::as_str).unwrap_or("unknown"));
    if !status.is_success() || error_type.is_some() {
        let kind = error_type;
        return Lookup::Unavailable(if kind == Some("ApplicationNotFoundError") {
            Error::AppTokenRejected
        } else {
            Error::UploadServer {
                status: status.as_u16(),
                // Status and reason class only: the body is a server's (or a proxy's) text and may
                // echo the request URL, app token included. Never printed, at any log level.
                message: "baseline lookup failed (non-2xx or error response)".into(),
            }
        });
    }
    match result.and_then(|r| r.get("build")) {
        Some(b) if b.is_object() => Lookup::Response {
            build: Some(b.clone()),
        },
        // `{ build: null }` — no eligible baseline yet (first build).
        Some(Value::Null) => Lookup::Response { build: None },
        _ => Lookup::Unavailable(Error::UploadServer {
            status: status.as_u16(),
            // Reason class only, as above: no body text.
            message: "baseline response could not be parsed (no usable `build` field)".into(),
        }),
    }
}

/// The one-line notice printed when the baseline could not be used.
fn baseline_skip_notice(e: &Error) -> String {
    // One line: a proxy's HTML error page in the body preview must not span several.
    let detail: String = e
        .to_string()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!("Bugsee size check skipped: baseline unavailable ({detail})")
}

/// Post-action wrapper: `Some` only for a usable baseline; every other outcome
/// is `None` (skip) — the build never fails on infra trouble.
async fn fetch_baseline(
    endpoint: &str,
    app_token: &str,
    package_id: &str,
    build_configuration: &str,
    build_uuid: &str,
    policy: RetryPolicy,
) -> Option<Baseline> {
    // The server answers a blank `exclude_uuid` with 400, so send it only when
    // there is one. The build being registered must not be its own baseline.
    let build_uuid = build_uuid.trim();
    let q = BaselineQuery {
        package_id,
        format: "ipa",
        build_configuration,
        exclude_uuid: (!build_uuid.is_empty()).then_some(build_uuid),
    };
    match lookup_baseline(endpoint, app_token, &q, policy).await {
        Lookup::Response { build: Some(b) } => Baseline::from_build(&b),
        Lookup::Response { build: None } => None,
        Lookup::Unavailable(e) => {
            tracing::debug!(error = %e, "Bugsee: size-check baseline lookup failed; skipping check");
            // Spec (upload-flows.md, Size check): an unreachable server, a non-2xx answer or an
            // unparseable body is a skip WITH a notice, so it is not mistaken for a first build.
            // stderr, like the verdict lines: visible in Xcode's Run-Script log. Exit unchanged.
            eprintln!("{}", baseline_skip_notice(&e));
            None
        }
    }
}

/// Resolve the size-check config and fetch the baseline. Returns `Some(Prepared)`
/// only when the check is active AND a baseline exists; `None` for every skip
/// condition (master switch off, no thresholds, no `package_id`, lookup failed /
/// first build). Run BEFORE the build is registered. Port of `prepare_size_check`.
pub async fn prepare(
    env: &HashMap<String, String>,
    endpoint: &str,
    app_token: &str,
    package_id: Option<&str>,
    build_configuration: &str,
    build_uuid: &str,
) -> Option<Prepared> {
    prepare_with(
        env,
        endpoint,
        app_token,
        package_id,
        build_configuration,
        build_uuid,
        advisory_policy(),
    )
    .await
}

/// Two attempts, not the default four: an advisory check must not stall a
/// build for minutes on a hung or black-holed host (each attempt can take up
/// to the 120 s request timeout). Shared by `xcode post-action` and `build`.
pub fn advisory_policy() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 2,
        ..RetryPolicy::default()
    }
}

async fn prepare_with(
    env: &HashMap<String, String>,
    endpoint: &str,
    app_token: &str,
    package_id: Option<&str>,
    build_configuration: &str,
    build_uuid: &str,
    policy: RetryPolicy,
) -> Option<Prepared> {
    if !env_truthy(env, "BUGSEE_SIZE_CHECK_ENABLED") {
        return None;
    }
    let thresholds = resolve_thresholds(env);
    if thresholds.is_empty() {
        tracing::info!("Bugsee: size-check enabled but no thresholds configured; skipping");
        return None;
    }
    let package_id = match package_id {
        Some(p) if !p.is_empty() => p,
        _ => {
            tracing::info!("Bugsee: size-check skipped — no package_id resolved from Info.plist");
            return None;
        }
    };
    let baseline = match fetch_baseline(
        endpoint,
        app_token,
        package_id,
        build_configuration,
        build_uuid,
        policy,
    )
    .await
    {
        Some(b) => b,
        None => {
            tracing::info!("Bugsee: size-check skipped — no baseline available");
            return None;
        }
    };
    Some(Prepared {
        thresholds,
        baseline,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn env_of(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn thresholds(fail_pct: Option<f64>, fail_bytes: Option<u64>) -> Thresholds {
        Thresholds {
            warning_pct: None,
            fail_pct,
            warning_bytes: None,
            fail_bytes,
        }
    }

    fn prepared(t: Thresholds, baseline_size: u64) -> Prepared {
        Prepared {
            thresholds: t,
            baseline: Baseline {
                artifact_size: baseline_size,
                version: Some("1.0".into()),
                build: Some("42".into()),
            },
        }
    }

    // ── Threshold parsing ───────────────────────────────────────────

    #[test]
    fn thresholds_reject_zero_negative_nonfinite_malformed() {
        let env = env_of(&[
            ("BUGSEE_SIZE_CHECK_WARNING_PCT", "0"),    // zero → disabled
            ("BUGSEE_SIZE_CHECK_FAIL_PCT", "inf"),     // non-finite → disabled
            ("BUGSEE_SIZE_CHECK_WARNING_BYTES", "-5"), // negative → disabled
            ("BUGSEE_SIZE_CHECK_FAIL_BYTES", "abc"),   // malformed → disabled
        ]);
        let t = resolve_thresholds(&env);
        assert_eq!(t, Thresholds::default());
        assert!(t.is_empty());
    }

    #[test]
    fn thresholds_parse_valid_values() {
        let env = env_of(&[
            ("BUGSEE_SIZE_CHECK_WARNING_PCT", "5.5"),
            ("BUGSEE_SIZE_CHECK_FAIL_PCT", "10"),
            ("BUGSEE_SIZE_CHECK_WARNING_BYTES", "1048576"),
            ("BUGSEE_SIZE_CHECK_FAIL_BYTES", "5242880"),
        ]);
        let t = resolve_thresholds(&env);
        assert_eq!(t.warning_pct, Some(5.5));
        assert_eq!(t.fail_pct, Some(10.0));
        assert_eq!(t.warning_bytes, Some(1_048_576));
        assert_eq!(t.fail_bytes, Some(5_242_880));
        assert!(!t.is_empty());
    }

    // ── Formatting ──────────────────────────────────────────────────

    #[test]
    fn format_bytes_units_and_sign() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(1024 * 1024 + 1024 * 512), "1.5 MB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024 / 2), "1.50 GB");
        assert_eq!(format_bytes(-2048), "-2.0 KB");
    }

    #[test]
    fn format_pct_whole_vs_fractional() {
        assert_eq!(format_pct(20.0), "20%");
        assert_eq!(format_pct(20.5), "20.5%");
        assert_eq!(format_pct(-5.0), "-5%");
    }

    // ── Evaluation ──────────────────────────────────────────────────

    #[test]
    fn shrunk_or_flat_always_passes() {
        let t = thresholds(Some(1.0), Some(1));
        assert_eq!(evaluate(900, 1000, &t).0, Verdict::Pass); // shrunk
        assert_eq!(evaluate(1000, 1000, &t).0, Verdict::Pass); // flat
    }

    #[test]
    fn zero_baseline_passes() {
        let t = thresholds(Some(1.0), Some(1));
        assert_eq!(evaluate(1_000_000, 0, &t).0, Verdict::Pass);
    }

    #[test]
    fn pct_gate_is_inclusive_at_exact_boundary() {
        // 10000 -> 12900 is exactly +29%, but the float percentage is
        // 28.999999999999996.
        let (hi, lo) = (std::hint::black_box(12900.0_f64), 10000.0_f64);
        assert!((hi - lo) / lo * 100.0 < 29.0);
        let t = thresholds(Some(29.0), None);
        assert_eq!(evaluate(12900, 10000, &t).0, Verdict::Fail); // at
        assert_eq!(evaluate(12899, 10000, &t).0, Verdict::Pass); // just below
        assert_eq!(evaluate(12901, 10000, &t).0, Verdict::Fail); // just above
        let w = Thresholds {
            warning_pct: Some(29.0),
            ..thresholds(None, None)
        };
        assert_eq!(evaluate(12900, 10000, &w).0, Verdict::Warn);
        assert_eq!(evaluate(12899, 10000, &w).0, Verdict::Pass);
    }

    #[test]
    fn bytes_gate_is_inclusive_at_boundary() {
        let t = thresholds(None, Some(2900));
        assert_eq!(evaluate(12900, 10000, &t).0, Verdict::Fail);
        assert_eq!(evaluate(12899, 10000, &t).0, Verdict::Pass);
        assert_eq!(evaluate(12901, 10000, &t).0, Verdict::Fail);
    }

    #[test]
    fn fractional_pct_exact_boundary_is_inclusive() {
        // f64 product 0.27 * 1640000 = 442800.00000000006 would miss delta 4428.
        let t = thresholds(Some(0.27), None);
        assert_eq!(evaluate(1_644_428, 1_640_000, &t).0, Verdict::Fail);
        assert_eq!(evaluate(1_644_427, 1_640_000, &t).0, Verdict::Pass);
        assert_eq!(evaluate(1_644_429, 1_640_000, &t).0, Verdict::Fail);
    }

    #[test]
    fn fractional_pct_whose_scaled_value_is_just_below_an_integer() {
        // 2.01 * 1e6 = 2009999.9999999998 in f64; truncating would gate at 2.009999%.
        let t = thresholds(Some(2.01), None);
        let base = 1_000_000_000;
        assert_eq!(evaluate(base + 20_100_000, base, &t).0, Verdict::Fail);
        assert_eq!(evaluate(base + 20_099_999, base, &t).0, Verdict::Pass);
    }

    #[test]
    fn fractional_pct_keeps_full_configured_precision() {
        // 1.0000006% of 1e9 = 10_000_006 bytes exactly.
        let t = thresholds(Some(1.0000006), None);
        let base = 1_000_000_000;
        assert_eq!(evaluate(base + 10_000_006, base, &t).0, Verdict::Fail);
        assert_eq!(evaluate(base + 10_000_005, base, &t).0, Verdict::Pass);
    }

    #[test]
    fn tiny_pct_threshold_digits_beyond_twelve_are_truncated_not_panicking() {
        let t = thresholds(Some(1e-300), None);
        assert_eq!(evaluate(11, 10, &t).0, Verdict::Fail);
    }

    #[test]
    fn huge_pct_threshold_never_triggers_and_does_not_overflow() {
        let t = thresholds(Some(1e300), None);
        assert_eq!(evaluate(1_000_000, 1, &t).0, Verdict::Pass);
    }

    #[test]
    fn fractional_pct_gate_boundary() {
        let t = thresholds(Some(0.5), None);
        assert_eq!(evaluate(10050, 10000, &t).0, Verdict::Fail);
        assert_eq!(evaluate(10049, 10000, &t).0, Verdict::Pass);
    }

    #[test]
    fn flat_shrunk_and_zero_base_pass_with_pct_gate() {
        let t = thresholds(Some(0.1), None);
        assert_eq!(evaluate(5000, 10000, &t).0, Verdict::Pass);
        assert_eq!(evaluate(10000, 10000, &t).0, Verdict::Pass);
        assert_eq!(evaluate(5000, 0, &t).0, Verdict::Pass);
    }

    #[test]
    fn sub_resolution_env_pct_is_ignored_not_zero() {
        // 1e-13 used to truncate to 0% and fire on any growth.
        let env = env_of(&[
            ("BUGSEE_SIZE_CHECK_FAIL_PCT", "0.0000000000001"),
            ("BUGSEE_SIZE_CHECK_WARNING_PCT", "1e-20"),
        ]);
        let t = resolve_thresholds(&env);
        assert_eq!(t.fail_pct, None);
        assert_eq!(t.warning_pct, None);
        assert_eq!(evaluate(1001, 1000, &t).0, Verdict::Pass);
        // An underflow to 0.0 is sub-resolution too; a genuine zero is not.
        for (raw, sub) in [
            ("1e-999", true),
            ("+1e-999", true),
            ("0.0001e-999", true),
            ("0", false),
            ("0.0", false),
            ("0e-999", false),
            ("-1e-999", false),
            ("-5", false),
            ("1e-12", false),
            ("inf", false),
            ("abc", false),
        ] {
            assert_eq!(is_sub_resolution_pct(raw), sub, "{raw}");
        }
        let env = env_of(&[("BUGSEE_SIZE_CHECK_FAIL_PCT", "1e-999")]);
        assert_eq!(resolve_thresholds(&env).fail_pct, None);
        // The smallest representable value is still honoured.
        let env = env_of(&[("BUGSEE_SIZE_CHECK_FAIL_PCT", "0.000000000001")]);
        assert_eq!(resolve_thresholds(&env).fail_pct, Some(1e-12));
    }

    #[test]
    fn fail_pct_triggers_fail() {
        // +20% growth vs a 10% fail threshold.
        let t = thresholds(Some(10.0), None);
        let (v, label, db, dp) = evaluate(1200, 1000, &t);
        assert_eq!(v, Verdict::Fail);
        assert_eq!(label.as_deref(), Some("fail threshold 10%"));
        assert_eq!(db, 200);
        assert!((dp - 20.0).abs() < 1e-9);
    }

    #[test]
    fn fail_wins_over_warning() {
        let t = Thresholds {
            warning_pct: Some(5.0),
            fail_pct: Some(10.0),
            warning_bytes: None,
            fail_bytes: None,
        };
        assert_eq!(evaluate(1200, 1000, &t).0, Verdict::Fail);
    }

    #[test]
    fn warning_when_below_fail() {
        // +7% growth: above the 5% warning, below the 10% fail.
        let t = Thresholds {
            warning_pct: Some(5.0),
            fail_pct: Some(10.0),
            warning_bytes: None,
            fail_bytes: None,
        };
        let (v, label, _, _) = evaluate(1070, 1000, &t);
        assert_eq!(v, Verdict::Warn);
        assert_eq!(label.as_deref(), Some("warning threshold 5%"));
    }

    #[test]
    fn bytes_gate_triggers_when_no_pct() {
        let t = thresholds(None, Some(100));
        let (v, label, _, _) = evaluate(1150, 1000, &t);
        assert_eq!(v, Verdict::Fail);
        assert_eq!(label.as_deref(), Some("fail threshold 100 B"));
    }

    #[test]
    fn growth_below_all_thresholds_passes() {
        let t = thresholds(Some(50.0), Some(1_000_000));
        assert_eq!(evaluate(1010, 1000, &t).0, Verdict::Pass); // +1%, +10B
    }

    #[test]
    fn fail_bytes_precedes_warning_pct_when_both_fire() {
        // +50% (200B) growth: warning_pct(5%) AND fail_bytes(100B) both cross.
        // FAIL wins over WARN, and the gate ORDER (fail_bytes before any
        // warning) means the label names the FAIL bytes gate. Pins precedence.
        let t = Thresholds {
            warning_pct: Some(5.0),
            fail_pct: None,
            warning_bytes: None,
            fail_bytes: Some(100),
        };
        let (v, label, _, _) = evaluate(600, 400, &t);
        assert_eq!(v, Verdict::Fail);
        assert_eq!(label.as_deref(), Some("fail threshold 100 B"));
    }

    #[test]
    fn warning_pct_label_precedes_warning_bytes_when_both_fire() {
        // Both warning gates cross; percent is checked first, so the label must
        // name the pct gate (a reorder of the two WARN blocks would change this).
        let t = Thresholds {
            warning_pct: Some(5.0),
            fail_pct: None,
            warning_bytes: Some(100),
            fail_bytes: None,
        };
        let (v, label, _, _) = evaluate(600, 400, &t); // +50%, +200B
        assert_eq!(v, Verdict::Warn);
        assert_eq!(label.as_deref(), Some("warning threshold 5%"));
    }

    // ── decide() formatting ─────────────────────────────────────────

    #[test]
    fn decide_fail_line_has_no_error_prefix_but_names_gate() {
        let p = prepared(thresholds(Some(10.0), None), 1_000_000);
        let (v, line) = p.decide(1_300_000); // +30%
        assert_eq!(v, Verdict::Fail);
        // No `error:` prefix (main adds it); carries the signed deltas + gate.
        assert!(!line.starts_with("error:"), "line: {line}");
        assert!(line.contains("Bugsee size check:"));
        assert!(line.contains("(+30%, +"));
        assert!(line.contains("exceeds fail threshold 10%"));
        assert!(line.contains("vs version 1.0 (42)"));
    }

    #[test]
    fn decide_warn_line_has_warning_prefix() {
        let p = prepared(
            Thresholds {
                warning_pct: Some(5.0),
                fail_pct: Some(50.0),
                warning_bytes: None,
                fail_bytes: None,
            },
            1_000_000,
        );
        let (v, line) = p.decide(1_100_000); // +10%
        assert_eq!(v, Verdict::Warn);
        assert!(
            line.starts_with("warning: Bugsee size check:"),
            "line: {line}"
        );
        assert!(line.contains("exceeds warning threshold 5%"));
    }

    #[test]
    fn decide_pass_line_is_bare_summary() {
        let p = prepared(thresholds(Some(50.0), None), 1_000_000);
        let (v, line) = p.decide(900_000); // shrunk
        assert_eq!(v, Verdict::Pass);
        assert!(!line.starts_with("warning:") && !line.starts_with("error:"));
        // Negative delta renders without a leading '+'.
        assert!(line.contains("(-10%, -"), "line: {line}");
    }

    #[test]
    fn advisory_check_retries_twice_not_the_default_four() {
        assert_eq!(advisory_policy().max_attempts, 2);
    }

    #[tokio::test]
    async fn prepare_makes_exactly_two_attempts_against_a_failing_server() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .respond_with(ResponseTemplate::new(503))
            .expect(2)
            .mount(&server)
            .await;
        let env = env_of(&[
            ("BUGSEE_SIZE_CHECK_ENABLED", "1"),
            ("BUGSEE_SIZE_CHECK_FAIL_PCT", "10"),
        ]);
        let p = prepare(&env, &server.uri(), "TKN", Some("com.x"), "Release", "").await;
        assert!(p.is_none());
    }

    #[tokio::test]
    async fn a_null_error_key_on_a_success_is_not_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true, "error": null,
                "result": { "build": { "artifact_size": 1000 } }
            })))
            .mount(&server)
            .await;
        let q = BaselineQuery {
            package_id: "p",
            format: "js",
            build_configuration: "",
            exclude_uuid: None,
        };
        let l = lookup_baseline(&server.uri(), "TKN", &q, RetryPolicy::none()).await;
        assert!(matches!(l, Lookup::Response { build: Some(_) }), "{l:?}");
    }

    #[tokio::test]
    async fn a_null_top_level_error_does_not_mask_a_nested_one() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": false, "error": null,
                "result": { "error": { "type": "ApplicationNotFoundError" } }
            })))
            .mount(&server)
            .await;
        let q = BaselineQuery {
            package_id: "p",
            format: "js",
            build_configuration: "",
            exclude_uuid: None,
        };
        let l = lookup_baseline(&server.uri(), "TKN", &q, RetryPolicy::none()).await;
        assert!(
            matches!(l, Lookup::Unavailable(Error::AppTokenRejected)),
            "{l:?}"
        );
    }

    #[tokio::test]
    async fn an_error_nested_in_the_result_envelope_is_detected() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": false,
                "result": { "error": { "type": "ApplicationNotFoundError" } }
            })))
            .mount(&server)
            .await;
        let q = BaselineQuery {
            package_id: "p",
            format: "js",
            build_configuration: "",
            exclude_uuid: None,
        };
        let l = lookup_baseline(&server.uri(), "TKN", &q, RetryPolicy::none()).await;
        assert!(
            matches!(l, Lookup::Unavailable(Error::AppTokenRejected)),
            "{l:?}"
        );
    }

    #[test]
    fn baseline_size_must_be_a_positive_whole_number_that_fits_i64() {
        let size =
            |v: serde_json::Value| Baseline::from_build(&serde_json::json!({ "artifact_size": v }));
        assert_eq!(size(serde_json::json!(1000)).unwrap().artifact_size, 1000);
        assert!(size(serde_json::json!(0.5)).is_none());
        assert!(size(serde_json::json!(1000.5)).is_none());
        assert!(size(serde_json::json!(0)).is_none());
        assert!(size(serde_json::json!(1e19)).is_none());
        assert!(size(serde_json::json!("12")).is_none());
    }

    // ── prepare() (skip conditions + baseline fetch) ────────────────

    #[tokio::test]
    async fn prepare_skips_when_master_switch_off() {
        let env = env_of(&[("BUGSEE_SIZE_CHECK_FAIL_PCT", "10")]);
        // No BUGSEE_SIZE_CHECK_ENABLED → skip without any network.
        let p = prepare(
            &env,
            "http://127.0.0.1:1",
            "TKN",
            Some("com.x"),
            "Release",
            "",
        )
        .await;
        assert!(p.is_none());
    }

    #[tokio::test]
    async fn prepare_skips_when_no_thresholds() {
        let env = env_of(&[("BUGSEE_SIZE_CHECK_ENABLED", "1")]);
        let p = prepare(
            &env,
            "http://127.0.0.1:1",
            "TKN",
            Some("com.x"),
            "Release",
            "",
        )
        .await;
        assert!(p.is_none());
    }

    #[tokio::test]
    async fn prepare_skips_when_no_package_id() {
        let env = env_of(&[
            ("BUGSEE_SIZE_CHECK_ENABLED", "1"),
            ("BUGSEE_SIZE_CHECK_FAIL_PCT", "10"),
        ]);
        let p = prepare(&env, "http://127.0.0.1:1", "TKN", None, "Release", "").await;
        assert!(p.is_none());
    }

    #[tokio::test]
    async fn prepare_fetches_baseline_with_query_and_returns_prepared() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .and(query_param("package_id", "com.example.app"))
            .and(query_param("format", "ipa"))
            .and(query_param("build_configuration", "Release"))
            .and(wiremock::matchers::header("X-Bugsee-Uploader", "cli"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": { "build": { "artifact_size": 1_000_000, "version": "1.0", "build": "42" } }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let env = env_of(&[
            ("BUGSEE_SIZE_CHECK_ENABLED", "1"),
            ("BUGSEE_SIZE_CHECK_FAIL_PCT", "10"),
        ]);
        let uri = server.uri();
        let p = prepare(&env, &uri, "TKN", Some("com.example.app"), "Release", "")
            .await
            .expect("prepared");
        // The fetched baseline drives a FAIL on +30% growth.
        let (v, _line) = p.decide(1_300_000);
        assert_eq!(v, Verdict::Fail);
    }

    #[tokio::test]
    async fn prepare_skips_on_null_build_first_build() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true, "result": { "build": null }
            })))
            .mount(&server)
            .await;
        let env = env_of(&[
            ("BUGSEE_SIZE_CHECK_ENABLED", "1"),
            ("BUGSEE_SIZE_CHECK_FAIL_PCT", "10"),
        ]);
        let uri = server.uri();
        let p = prepare(&env, &uri, "TKN", Some("com.example.app"), "Release", "").await;
        assert!(p.is_none(), "a null baseline build must skip the check");
    }

    #[test]
    fn skip_notice_is_a_single_line() {
        let n = baseline_skip_notice(&Error::UploadServer {
            status: 200,
            message: "line1\nline2\r\n\ttab".into(),
        });
        assert!(!n.contains(['\n', '\r', '\t']), "{n:?}");
        assert!(n.contains("line1 line2"), "{n:?}");
    }

    #[test]
    fn skip_notice_names_the_problem() {
        let n = baseline_skip_notice(&Error::UploadServer {
            status: 200,
            message: "baseline response could not be parsed".into(),
        });
        assert!(
            n.starts_with("Bugsee size check skipped: baseline unavailable ("),
            "{n}"
        );
        assert!(n.contains("baseline response could not be parsed"), "{n}");
    }

    #[tokio::test]
    async fn unparseable_baseline_body_is_unavailable_and_says_so() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<html>proxy</html>"))
            .mount(&server)
            .await;
        let q = BaselineQuery {
            package_id: "p",
            format: "js",
            build_configuration: "",
            exclude_uuid: None,
        };
        match lookup_baseline(&server.uri(), "TKN", &q, RetryPolicy::none()).await {
            Lookup::Unavailable(e) => {
                assert!(e.to_string().contains("could not be parsed"), "{e}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn prepare_skips_on_http_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .respond_with(ResponseTemplate::new(500))
            .expect(3)
            .mount(&server)
            .await;
        let env = env_of(&[
            ("BUGSEE_SIZE_CHECK_ENABLED", "1"),
            ("BUGSEE_SIZE_CHECK_FAIL_PCT", "10"),
        ]);
        let uri = server.uri();
        // A 5xx must NEVER fail the build — degrade to skip (after retrying).
        let p = prepare_with(
            &env,
            &uri,
            "TKN",
            Some("com.example.app"),
            "Release",
            "",
            RetryPolicy::fast(3),
        )
        .await;
        assert!(p.is_none());
    }

    #[tokio::test]
    async fn prepare_skips_when_baseline_has_no_artifact_size() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true, "result": { "build": { "version": "1.0" } }
            })))
            .mount(&server)
            .await;
        let env = env_of(&[
            ("BUGSEE_SIZE_CHECK_ENABLED", "1"),
            ("BUGSEE_SIZE_CHECK_FAIL_PCT", "10"),
        ]);
        let uri = server.uri();
        let p = prepare(&env, &uri, "TKN", Some("com.example.app"), "Release", "").await;
        assert!(
            p.is_none(),
            "a legacy build with no artifact_size must skip"
        );
    }

    fn size_env() -> HashMap<String, String> {
        env_of(&[
            ("BUGSEE_SIZE_CHECK_ENABLED", "1"),
            ("BUGSEE_SIZE_CHECK_FAIL_PCT", "10"),
        ])
    }

    #[tokio::test]
    async fn prepare_sends_the_build_uuid_as_exclude_uuid() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/apps/TKN/builds/baseline"))
            .and(wiremock::matchers::query_param("exclude_uuid", "ABC-123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true, "result": { "build": { "artifact_size": 1000 } }
            })))
            .expect(1)
            .mount(&server)
            .await;
        let p = prepare(
            &size_env(),
            &server.uri(),
            "TKN",
            Some("com.x"),
            "Release",
            "ABC-123",
        )
        .await;
        assert!(p.is_some());
    }

    #[tokio::test]
    async fn prepare_omits_exclude_uuid_when_blank() {
        for blank in ["", "   "] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/v2/apps/TKN/builds/baseline"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "ok": true, "result": { "build": { "artifact_size": 1000 } }
                })))
                .expect(1)
                .mount(&server)
                .await;
            prepare(
                &size_env(),
                &server.uri(),
                "TKN",
                Some("com.x"),
                "Release",
                blank,
            )
            .await;
            let reqs = server.received_requests().await.unwrap();
            assert!(
                !reqs[0].url.query().unwrap_or("").contains("exclude_uuid"),
                "blank uuid must not be sent (server answers 400): {:?}",
                reqs[0].url
            );
        }
    }
}
