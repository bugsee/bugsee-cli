//! `bugsee-cli update` — self-update the running binary in place.
//!
//! Resolves the newest published version WITHIN THE SAME MAJOR as the running
//! binary (minor/patch are non-breaking by our release policy; a major bump is
//! never auto-adopted), downloads + SHA-256-verifies that release's artefact for
//! the host triple, and atomically replaces the current executable.
//!
//! ## Discovery contract
//!
//! `https://download.bugsee.com/cli/v<major>.x/version.txt` holds the latest
//! bare `X.Y.Z` within major `<major>` (maintained by the release mirror,
//! `mirror-to-s3.yml`). The SAME per-major pointer is what the Android Gradle
//! plugin and the iOS BugseeAgents read for THEIR auto-update, so the
//! "newest non-breaking version" cap is computed identically across every
//! producer — one contract, four implementations.

use clap::Args;
use std::cmp::Ordering;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{config_invalid, input_invalid};

const DOWNLOAD_BASE: &str = "https://download.bugsee.com/cli";

/// Download root for self-update. Defaults to the public mirror; overridable via
/// `BUGSEE_CLI_UPDATE_BASE_URL` for an air-gapped internal mirror (and for the
/// end-to-end tests, which point it at a local mock server).
fn download_base() -> String {
    std::env::var("BUGSEE_CLI_UPDATE_BASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DOWNLOAD_BASE.to_string())
}

/// Upper bound on the update artefact we will buffer in memory. Real CLI
/// archives are tens of MB; this is a generous ceiling so a misconfigured or
/// hostile override cannot OOM the host before the SHA-256 check runs.
const MAX_UPDATE_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
/// Upper bound on a metadata sidecar (`version.txt`, `sha256.sum`) — these are
/// a handful of bytes; anything large is a wrong/hostile endpoint.
const MAX_UPDATE_TEXT_BYTES: u64 = 1024 * 1024;

/// Reject an update base that could serve the replacement binary over an
/// unauthenticated channel. HTTPS is required (rustls authenticates the host);
/// plain `http://` is allowed ONLY for loopback, which the e2e tests and local
/// mirrors use. A non-loopback `http://` `BUGSEE_CLI_UPDATE_BASE_URL` would let
/// a network attacker serve a matching (artifact, sha256) pair — the hash
/// sidecar is same-origin, so http gives no integrity — leading to code
/// execution as the invoking user once `self_replace` swaps the binary.
fn ensure_safe_base(base: &str) -> anyhow::Result<()> {
    let u = reqwest::Url::parse(base)
        .map_err(|e| anyhow::anyhow!("invalid update base {base:?}: {e}"))?;
    match u.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = u.host_str().unwrap_or("");
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let loopback = host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
            if loopback {
                Ok(())
            } else {
                anyhow::bail!(
                    "refusing insecure update source {base:?}: http:// is only allowed for \
                     loopback — use https:// (the sha256 sidecar is same-origin, so http \
                     provides no download integrity)"
                )
            }
        }
        other => anyhow::bail!("unsupported scheme {other:?} in update base {base:?}"),
    }
}

#[derive(Args, Debug)]
pub struct UpdateArgs {
    /// Check whether a newer compatible version is available and report it,
    /// WITHOUT downloading or replacing anything. Exits 0 either way.
    #[arg(long)]
    pub check: bool,

    /// Update to this exact version instead of the resolved latest-in-major
    /// (e.g. `0.5.1`). A version in a DIFFERENT major than the running binary
    /// is allowed but warned about — it may contain breaking changes.
    #[arg(long, value_name = "X.Y.Z")]
    pub version: Option<String>,

    /// Re-install even when already on the target version (repairs a corrupt
    /// or partial install).
    #[arg(long)]
    pub force: bool,

    /// Check at most once per this interval — e.g. `12h`, `30m`, `1d`, `3600s`
    /// (bare number = seconds). The last-check time is recorded next to the
    /// binary and the command no-ops while still fresh. `--max-age` ALSO implies
    /// best-effort: any check/download failure is logged and exits 0, so a
    /// caller (the Gradle plugin, the iOS BugseeAgents) can run this on every
    /// build/invocation without ever failing it.
    #[arg(long, value_name = "DURATION")]
    pub max_age: Option<String>,
}

pub async fn dispatch(args: UpdateArgs) -> anyhow::Result<()> {
    let current = env!("CARGO_PKG_VERSION");

    // `--max-age` turns this into a throttled, best-effort call: the consumers
    // (Gradle plugin, iOS BugseeAgents) run `update --max-age 12h` on every
    // build, and the CLI itself owns BOTH the throttle and the never-fail
    // posture so that logic lives in exactly one place.
    let max_age = match args.max_age.as_deref() {
        Some(s) => Some(parse_duration(s)?),
        None => None,
    };

    if let Some(ttl) = max_age {
        // Throttle gate: if we checked recently, do nothing (no network).
        if let Some(last) = read_last_check() {
            let now = now_epoch();
            if is_fresh(last, now, ttl.as_secs()) {
                tracing::debug!(
                    "bugsee-cli update check throttled ({}s since last check < {}s)",
                    now.saturating_sub(last),
                    ttl.as_secs()
                );
                report(current, current, UpdateAction::Throttled);
                return Ok(());
            }
        }
    }

    let outcome = run(&args).await;

    if max_age.is_some() {
        // We got past the throttle gate, so a check was ATTEMPTED — record the
        // time regardless of success so a down/absent endpoint can't be hammered
        // every build (strict "at most one attempt per interval").
        write_last_check(now_epoch());
        if let Err(e) = outcome {
            tracing::warn!("bugsee-cli update (best-effort) did not complete: {e}");
            report(current, current, UpdateAction::Skipped);
            return Ok(());
        }
    }
    outcome
}

async fn run(args: &UpdateArgs) -> anyhow::Result<()> {
    let current = env!("CARGO_PKG_VERSION");
    let triple = host_triple().ok_or_else(|| {
        config_invalid(format!(
            "no published bugsee-cli build for this host ({}/{}); self-update is unavailable — \
             install via your package manager instead",
            std::env::consts::OS,
            std::env::consts::ARCH,
        ))
    })?;

    let base = download_base();
    ensure_safe_base(&base)?;

    // Resolve the target version.
    let target = match args.version.as_deref() {
        Some(explicit) => {
            let explicit = validate_version(explicit)?;
            if major_of(&explicit) != major_of(current) {
                tracing::warn!(
                    "requested {explicit} crosses a major boundary from {current} — it may \
                     contain breaking changes (the same-major cap only applies to the default, \
                     version-less update)"
                );
            }
            explicit
        }
        None => {
            let channel = channel_url(&base, current);
            tracing::info!(
                "checking {channel} for the latest {}.x release",
                major_of(current)
            );
            let latest = validate_version(fetch_text(&channel).await?.trim())?;
            match decide_target(current, &latest) {
                None => {
                    report(current, &latest, UpdateAction::UpToDate);
                    return Ok(());
                }
                Some(t) => t,
            }
        }
    };

    if args.check {
        report(current, &target, UpdateAction::Available);
        return Ok(());
    }
    if target == current && !args.force {
        report(current, &target, UpdateAction::UpToDate);
        return Ok(());
    }

    tracing::info!("downloading bugsee-cli {target} for {triple}");
    let tmp = tempfile::tempdir()?;
    let new_binary = install(&base, &target, triple, tmp.path()).await?;

    #[cfg(windows)]
    sweep_self_replace_leftovers();

    // Atomically replace the running executable. `self_replace` handles the
    // Windows "can't overwrite a running .exe" case (rename-then-stage) and the
    // Unix in-place rename uniformly.
    self_replace::self_replace(&new_binary).map_err(|e| {
        // A permission error here is the common case (binary owned by root, e.g.
        // a system/Homebrew install). Surface it actionably.
        input_invalid(format!(
            "could not replace the running binary at {:?}: {e} — re-run with sufficient \
             permissions, or update via your package manager",
            std::env::current_exe().ok()
        ))
    })?;

    report(current, &target, UpdateAction::Updated);
    Ok(())
}

/// Suffixes of the files `self-replace` creates on Windows: the old binary moved aside, and the
/// copy of itself that deletes it after the updater exits.
#[cfg(any(windows, test))]
const SELF_REPLACE_SUFFIXES: [&str; 2] = [".__relocated__.exe", ".__selfdelete__.exe"];

/// The random part `self-replace` puts in those names: 32 lowercase ASCII letters. Matching it
/// exactly keeps the sweep from ever deleting a file somebody else named.
#[cfg(any(windows, test))]
fn is_generated_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_lowercase())
}

/// Whether `name` is one of the files `self-replace` leaves behind for a binary called `exe_stem`
/// (`.<stem>.<random>.__relocated__.exe` / `.__selfdelete__.exe`; the stem matches in any case).
#[cfg(any(windows, test))]
fn is_self_replace_leftover(name: &str, exe_stem: &str) -> bool {
    // The stem is whatever casing the process was started with, which Windows does not keep
    // stable between runs, so the one written by an earlier update may differ in case.
    let Some(rest) = name
        .strip_prefix('.')
        .filter(|r| {
            r.get(..exe_stem.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(exe_stem))
        })
        .and_then(|r| r[exe_stem.len()..].strip_prefix('.'))
    else {
        return false;
    };
    SELF_REPLACE_SUFFIXES
        .iter()
        .any(|suffix| rest.strip_suffix(suffix).is_some_and(is_generated_id))
}

/// Remove what an EARLIER `update` left in `dir`, ignoring every error.
///
/// On Windows the helper `self-replace` starts makes ONE attempt to delete the old binary once the
/// updater has exited, and never retries: if something else (a virus scanner, say) holds the file
/// at that moment, an 8 MB copy of the binary stays behind for good, once per update. Clearing
/// them on the next update bounds the litter. A leftover whose helper is still running is locked
/// and simply fails to delete, which is why errors are not reported. Returns how many were removed.
#[cfg(any(windows, test))]
fn sweep_self_replace_leftovers_in(dir: &Path, exe_stem: &str) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| is_self_replace_leftover(&e.file_name().to_string_lossy(), exe_stem))
        .filter(|e| std::fs::remove_file(e.path()).is_ok())
        .count()
}

/// Sweep both places `self-replace` puts them: the temp directory, and next to the binary (its
/// fallback when the temp directory is on another volume).
#[cfg(windows)]
fn sweep_self_replace_leftovers() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    // `self-replace` names the files after the path the process was started with, but puts the
    // fallback ones in the directory of the CANONICAL path: take each from where it takes it.
    let Some(stem) = exe.file_stem().map(|s| s.to_string_lossy().into_owned()) else {
        return;
    };
    let mut dirs = vec![std::env::temp_dir()];
    dirs.extend(
        exe.canonicalize()
            .ok()
            .and_then(|c| c.parent().map(Path::to_path_buf)),
    );
    let removed: usize = dirs
        .iter()
        .map(|d| sweep_self_replace_leftovers_in(d, &stem))
        .sum();
    if removed > 0 {
        tracing::debug!("removed {removed} file(s) left by an earlier update");
    }
}

/// `(os, arch, triple)` for every target `bugsee-cli` publishes a binary for.
///
/// This MUST stay in lockstep with `[workspace.metadata.dist].targets` in
/// `Cargo.toml`: a triple published but missing here makes that host's own
/// `bugsee-cli update` refuse to run, and a triple here but not published makes
/// it chase a 404. `published_targets_match_dist_targets` pins the two together.
///
/// A table rather than `match` arms so the set is enumerable from a test on any
/// host — a `match` can only be exercised for the host it is compiled on, which
/// is how Windows ARM64 went missing here while being added elsewhere.
const HOST_TRIPLES: &[(&str, &str, &str)] = &[
    ("macos", "aarch64", "aarch64-apple-darwin"),
    ("macos", "x86_64", "x86_64-apple-darwin"),
    ("linux", "aarch64", "aarch64-unknown-linux-gnu"),
    ("linux", "x86_64", "x86_64-unknown-linux-gnu"),
    ("windows", "x86_64", "x86_64-pc-windows-msvc"),
    ("windows", "aarch64", "aarch64-pc-windows-msvc"),
];

/// The host's Rust target triple, matching what `bugsee-cli` is published for.
/// `None` for hosts with no published build (Linux musl, FreeBSD, …).
/// Resolved from the compile-time target via `std::env::consts`.
pub(crate) fn host_triple() -> Option<&'static str> {
    let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
    HOST_TRIPLES
        .iter()
        .find(|(o, a, _)| *o == os && *a == arch)
        .map(|(_, _, triple)| *triple)
}

/// `cli/v<major>.x/version.txt` — the per-major "latest" pointer for `current`.
fn channel_url(base: &str, current: &str) -> String {
    format!("{base}/v{}.x/version.txt", major_of(current))
}

/// `(archive_url, sha256_url)` for a `(version, triple)`.
fn artifact_urls(base: &str, version: &str, triple: &str) -> (String, String) {
    let ext = if triple.contains("windows") {
        "zip"
    } else {
        "tar.xz"
    };
    let art = format!("{base}/v{version}/bugsee-cli-{triple}.{ext}");
    let sha = format!("{art}.sha256");
    (art, sha)
}

/// Decide the update target given the running version and the channel's latest.
/// Returns `Some(latest)` ONLY when `latest` is the SAME major as `current` AND
/// strictly newer — the non-breaking-update rule. Pure (no I/O) so the cap
/// semantics are unit-tested directly.
pub(crate) fn decide_target(current: &str, latest: &str) -> Option<String> {
    if major_of(latest) == major_of(current) && cmp_versions(latest, current) == Ordering::Greater {
        Some(latest.to_string())
    } else {
        None
    }
}

/// Validate a version string is a clean `X.Y.Z[-pre]` — rejects anything that
/// could smuggle a path segment into the download URL (the version is
/// interpolated into `cli/v<version>/`). Returns the trimmed value.
fn validate_version(v: &str) -> anyhow::Result<String> {
    let v = v.trim();
    let core_ok = !v.is_empty()
        && v.split(['.', '-', '+'])
            .next()
            .is_some_and(|s| !s.is_empty())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));
    // Must have at least MAJOR.MINOR.PATCH numeric core.
    let has_three = {
        let core = v.split(['-', '+']).next().unwrap_or("");
        core.split('.').count() >= 3
            && core
                .split('.')
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    };
    if core_ok && has_three {
        Ok(v.to_string())
    } else {
        Err(input_invalid(format!("not a valid X.Y.Z version: {v:?}")))
    }
}

/// Leading-digit numeric component vector (`"0.5.0-rc1"` → `[0,5,0,1]`),
/// matching the Gradle plugin's / BugseeAgents' comparison so the cap is
/// computed identically in all four implementations.
fn components(v: &str) -> Vec<u64> {
    v.split(['.', '-', '+'])
        .map(|seg| {
            seg.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .unwrap_or(0)
        })
        .collect()
}

fn major_of(v: &str) -> u64 {
    components(v).first().copied().unwrap_or(0)
}

fn cmp_versions(a: &str, b: &str) -> Ordering {
    let (a, b) = (components(a), components(b));
    for i in 0..a.len().max(b.len()) {
        let ai = a.get(i).copied().unwrap_or(0);
        let bi = b.get(i).copied().unwrap_or(0);
        match ai.cmp(&bi) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

#[derive(Clone, Copy)]
enum UpdateAction {
    Updated,
    UpToDate,
    Available,
    /// `--max-age` gate hit: still fresh, no check performed.
    Throttled,
    /// `--max-age` best-effort: a check/download failure was swallowed.
    Skipped,
}

impl UpdateAction {
    fn as_str(self) -> &'static str {
        match self {
            UpdateAction::Updated => "updated",
            UpdateAction::UpToDate => "up-to-date",
            UpdateAction::Available => "available",
            UpdateAction::Throttled => "throttled",
            UpdateAction::Skipped => "skipped",
        }
    }
}

/// Human progress on stderr (tracing), one machine-readable JSON line on stdout
/// (per the stdout-is-structured convention).
fn report(current: &str, target: &str, action: UpdateAction) {
    match action {
        UpdateAction::Updated => tracing::info!("updated {current} → {target}"),
        UpdateAction::UpToDate => tracing::info!("already up to date ({current})"),
        UpdateAction::Available => {
            tracing::info!("update available: {current} → {target} (run without --check to apply)")
        }
        UpdateAction::Throttled => tracing::debug!("update check throttled ({current})"),
        UpdateAction::Skipped => tracing::debug!("update check skipped ({current})"),
    }
    println!(
        "{}",
        serde_json::json!({
            "current": current,
            "target": target,
            "action": action.as_str(),
            "updated": matches!(action, UpdateAction::Updated),
        })
    );
}

/// Parse a coarse duration: `Ns` / `Nm` / `Nh` / `Nd`, or a bare `N` (seconds).
fn parse_duration(s: &str) -> anyhow::Result<std::time::Duration> {
    let s = s.trim();
    let (num, mult): (&str, u64) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86_400),
        _ => (s, 1),
    };
    let n: u64 = num
        .trim()
        .parse()
        .map_err(|_| input_invalid(format!("invalid --max-age duration: {s:?}")))?;
    Ok(std::time::Duration::from_secs(n.saturating_mul(mult)))
}

/// `true` when `last` is a sane past timestamp newer than `now - ttl`. A zero or
/// future `last` is treated as stale (forces a re-check) rather than trusted.
fn is_fresh(last: u64, now: u64, ttl_secs: u64) -> bool {
    last > 0 && last <= now && now.saturating_sub(last) < ttl_secs
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The last-check timestamp file lives NEXT TO the binary, so each cached/managed
/// install throttles independently (and `self_replace` leaves sibling files
/// intact across updates). `None` if the exe path can't be resolved.
fn check_state_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join(".bugsee-cli-update-check"))
}

fn read_last_check() -> Option<u64> {
    std::fs::read_to_string(check_state_path()?)
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn write_last_check(now: u64) {
    if let Some(p) = check_state_path() {
        let _ = std::fs::write(p, now.to_string()); // best-effort; a read-only dir just means no throttle
    }
}

/// GET with the transport error rendered through `describe_transport_error` (cause chain and the
/// trust hint). Deliberately a bare `anyhow` error, not `Error::UploadTransport`: `update` has always
/// exited 1 for a failed request (and for an `error_for_status` failure), and that must not change.
async fn send_get(client: &reqwest::Client, url: &str) -> anyhow::Result<reqwest::Response> {
    let resp = client.get(url).send().await.map_err(|e| {
        anyhow::anyhow!(
            "update download: {}",
            crate::upload::http::describe_transport_error(e)
        )
    })?;
    Ok(resp.error_for_status()?)
}

async fn fetch_text(url: &str) -> anyhow::Result<String> {
    let client = crate::upload::tls::with_extra_roots(reqwest::Client::builder())
        .connect_timeout(std::time::Duration::from_secs(30))
        .build()?;
    crate::upload::http::mark_request_sent();
    let resp = send_get(&client, url).await?;
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_UPDATE_TEXT_BYTES)
    {
        anyhow::bail!("update metadata at {url} is implausibly large; refusing to read");
    }
    Ok(resp.text().await?)
}

/// Download + SHA-256-verify + extract the release artefact for `(version,
/// triple)` into `dest`, returning the path to the extracted binary. Does NOT
/// touch the running executable — the caller does the in-place replace — so this
/// is unit-testable against a mock server without clobbering the test binary.
async fn install(base: &str, version: &str, triple: &str, dest: &Path) -> anyhow::Result<PathBuf> {
    let (art_url, sha_url) = artifact_urls(base, version, triple);
    let client = crate::upload::tls::with_extra_roots(reqwest::Client::builder())
        .connect_timeout(std::time::Duration::from_secs(30))
        .build()?;

    crate::upload::http::mark_request_sent();
    let resp = send_get(&client, &art_url).await?;
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_UPDATE_ARTIFACT_BYTES)
    {
        anyhow::bail!(
            "update artifact at {art_url} exceeds the {MAX_UPDATE_ARTIFACT_BYTES}-byte cap"
        );
    }
    let bytes = resp.bytes().await?;
    let expected = parse_sha256_sidecar(&fetch_text(&sha_url).await?);
    let actual = sha256_hex(&bytes);
    if !expected.eq_ignore_ascii_case(&actual) {
        anyhow::bail!("SHA-256 mismatch for {art_url}: expected {expected}, got {actual}");
    }

    let archive = dest.join(art_url.rsplit('/').next().unwrap_or("bugsee-cli-archive"));
    std::fs::write(&archive, &bytes)?;

    // Defense-in-depth: list the archive and refuse any entry that is absolute
    // or contains a `..` traversal BEFORE extracting. Modern tar already rejects
    // these by default, but verifying explicitly makes the containment
    // guarantee independent of the host tar's behaviour.
    let listing = std::process::Command::new("tar")
        .args(["-tf", &archive.to_string_lossy()])
        .output()?;
    if !listing.status.success() {
        anyhow::bail!("failed to list archive {archive:?} before extraction");
    }
    for entry in String::from_utf8_lossy(&listing.stdout).lines() {
        let e = entry.trim();
        if e.is_empty() {
            continue;
        }
        let unsafe_entry = e.starts_with('/')
            || e.starts_with('\\')
            || Path::new(e)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || e.contains("..\\");
        if unsafe_entry {
            anyhow::bail!("refusing archive {archive:?}: unsafe path entry {e:?}");
        }
    }

    // System `tar` extracts both `.tar.xz` (macOS/Linux) and `.zip` (Windows 10+
    // bsdtar), auto-detecting compression by content. `--strip-components=1`
    // drops the `bugsee-cli-<triple>/` wrapper so the binary lands in `dest`.
    let status = std::process::Command::new("tar")
        .args([
            "-xf",
            &archive.to_string_lossy(),
            "-C",
            &dest.to_string_lossy(),
            "--strip-components=1",
        ])
        .status()?;
    if !status.success() {
        anyhow::bail!("tar extraction failed for {archive:?} (exit {status})");
    }

    let bin = dest.join(if triple.contains("windows") {
        "bugsee-cli.exe"
    } else {
        "bugsee-cli"
    });
    if !bin.is_file() {
        anyhow::bail!("extraction completed but bugsee-cli not found in {dest:?}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&bin)?.permissions();
        perms.set_mode(perms.mode() | 0o755);
        std::fs::set_permissions(&bin, perms)?;
    }
    Ok(bin)
}

/// Parse a `sha256sum`-style sidecar (`<hex>  <name>` / `<hex> *<name>`) → hex.
fn parse_sha256_sidecar(text: &str) -> String {
    text.split_whitespace().next().unwrap_or("").to_string()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_safe_base_requires_https_except_loopback() {
        assert!(ensure_safe_base("https://download.bugsee.com/cli").is_ok());
        // Loopback http is allowed (e2e tests / local mirror).
        assert!(ensure_safe_base("http://127.0.0.1:8080/cli").is_ok());
        assert!(ensure_safe_base("http://localhost:8080/cli").is_ok());
        // Non-loopback http is refused (no download integrity).
        assert!(ensure_safe_base("http://evil.example.com/cli").is_err());
        assert!(ensure_safe_base("http://10.0.0.5/cli").is_err());
        // Non-http(s) schemes rejected.
        assert!(ensure_safe_base("ftp://mirror/cli").is_err());
        assert!(ensure_safe_base("not a url").is_err());
    }

    // ── version math (cap semantics) ───────────────────────────────

    #[test]
    fn major_and_components_parse_leading_digits() {
        assert_eq!(major_of("0.5.0"), 0);
        assert_eq!(major_of("1.2.3"), 1);
        assert_eq!(major_of("10.0.0"), 10);
        // Leading-digit-only extraction per segment: a non-numeric prerelease
        // label contributes 0; a numeric one contributes its value.
        assert_eq!(components("0.5.0-rc1"), vec![0, 5, 0, 0]);
        assert_eq!(components("1.2.3-4"), vec![1, 2, 3, 4]);
    }

    #[test]
    fn cmp_versions_is_componentwise() {
        assert_eq!(cmp_versions("0.5.1", "0.5.0"), Ordering::Greater);
        assert_eq!(cmp_versions("0.6.0", "0.5.9"), Ordering::Greater);
        assert_eq!(cmp_versions("0.5.0", "0.5.0"), Ordering::Equal);
        assert_eq!(cmp_versions("0.5.0", "0.10.0"), Ordering::Less);
        // trailing-zero padding
        assert_eq!(cmp_versions("0.5", "0.5.0"), Ordering::Equal);
    }

    #[test]
    fn decide_target_only_advances_within_same_major() {
        // newer same-major → update
        assert_eq!(decide_target("0.5.0", "0.5.1").as_deref(), Some("0.5.1"));
        assert_eq!(decide_target("0.5.0", "0.6.0").as_deref(), Some("0.6.0"));
        // newer but DIFFERENT major → never (breaking)
        assert_eq!(decide_target("0.5.0", "1.0.0"), None);
        assert_eq!(decide_target("1.2.0", "2.0.0"), None);
        // same or older → no-op
        assert_eq!(decide_target("0.5.0", "0.5.0"), None);
        assert_eq!(decide_target("0.5.1", "0.5.0"), None);
        // an older major published as "latest" (shouldn't happen) → no downgrade
        assert_eq!(decide_target("1.0.0", "0.9.0"), None);
    }

    // ── URL construction ───────────────────────────────────────────

    #[test]
    fn channel_url_is_per_major() {
        assert_eq!(
            channel_url("https://d/cli", "0.5.0"),
            "https://d/cli/v0.x/version.txt"
        );
        assert_eq!(
            channel_url("https://d/cli", "3.7.2"),
            "https://d/cli/v3.x/version.txt"
        );
    }

    #[test]
    fn artifact_urls_pick_ext_by_triple() {
        let (a, s) = artifact_urls("https://d/cli", "0.5.0", "aarch64-apple-darwin");
        assert_eq!(
            a,
            "https://d/cli/v0.5.0/bugsee-cli-aarch64-apple-darwin.tar.xz"
        );
        assert_eq!(s, format!("{a}.sha256"));
        let (w, _) = artifact_urls("https://d/cli", "0.5.0", "x86_64-pc-windows-msvc");
        assert!(w.ends_with(".zip"));
    }

    // ── version validation (path-traversal guard) ──────────────────

    #[test]
    fn validate_version_accepts_clean_and_rejects_dirty() {
        assert!(validate_version("0.5.0").is_ok());
        assert!(validate_version("10.20.30").is_ok());
        assert!(validate_version(" 0.5.0 ").is_ok()); // trimmed
        assert!(validate_version("0.5.0-rc1").is_ok());
        for bad in [
            "0.5",
            "latest",
            "../0.5.0",
            "0.5.0/../../etc",
            "0.5.x",
            "",
            "v0.5.0",
        ] {
            assert!(validate_version(bad).is_err(), "should reject {bad:?}");
        }
    }

    /// `[workspace.metadata.dist].targets` from `Cargo.toml`, which is the
    /// single source of truth for what actually gets built and published.
    fn dist_targets() -> Vec<String> {
        let manifest = include_str!("../../Cargo.toml");
        let section = manifest
            .split("[workspace.metadata.dist]")
            .nth(1)
            .expect("Cargo.toml has a [workspace.metadata.dist] section");
        let list_start = section
            .find("\ntargets = [")
            .expect("[workspace.metadata.dist] declares `targets`");
        let list = &section[list_start..];
        let list = &list[..list.find(']').expect("`targets` list is closed")];
        let mut found: Vec<String> = list
            .split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect();
        found.sort();
        assert!(!found.is_empty(), "parsed no targets out of Cargo.toml");
        found
    }

    /// `tests/update_e2e.rs` keeps its own copy of this mapping — it is a
    /// separate crate (this one has no `[lib]` target), so it cannot import
    /// `HOST_TRIPLES`. Its helper panics on an unrecognised host, which would
    /// fail the suite on a newly published platform. Scan it rather than let the
    /// two drift silently.
    #[test]
    fn update_e2e_helper_knows_every_published_target() {
        let e2e = include_str!("../../tests/update_e2e.rs");
        for triple in dist_targets() {
            assert!(
                e2e.contains(&triple),
                "tests/update_e2e.rs has no arm for `{triple}` — its host_triple() \
                 helper panics on an unknown host, so `cargo test` fails there"
            );
        }
    }

    /// The drift this guards is what bugsee/bugsee-cli#20 was: a triple gets
    /// published while `HOST_TRIPLES` is never updated, so the binary shipped
    /// for that platform cannot update itself. Only a test that reads the
    /// manifest catches it — a host can exercise at most its own arm.
    #[test]
    fn published_targets_match_dist_targets() {
        let mut known: Vec<String> = HOST_TRIPLES
            .iter()
            .map(|(_, _, triple)| (*triple).to_owned())
            .collect();
        known.sort();

        assert_eq!(
            dist_targets(),
            known,
            "HOST_TRIPLES and [workspace.metadata.dist].targets have drifted — a \
             published target with no HOST_TRIPLES row cannot self-update, and a \
             row with no published target chases a 404"
        );
    }

    #[test]
    fn host_triple_is_known_on_this_host() {
        // The test host is one of the 6 supported triples (CI + dev machines).
        assert!(host_triple().is_some());
    }

    #[test]
    fn parse_sha256_sidecar_takes_first_token() {
        assert_eq!(
            parse_sha256_sidecar("abc123  bugsee-cli.tar.xz\n"),
            "abc123"
        );
        assert_eq!(parse_sha256_sidecar("deadBEEF *file"), "deadBEEF");
    }

    // ── throttle (--max-age) ───────────────────────────────────────

    #[test]
    fn parse_duration_understands_suffixes_and_bare_seconds() {
        assert_eq!(parse_duration("90").unwrap().as_secs(), 90); // bare = seconds
        assert_eq!(parse_duration("45s").unwrap().as_secs(), 45);
        assert_eq!(parse_duration("30m").unwrap().as_secs(), 1_800);
        assert_eq!(parse_duration("12h").unwrap().as_secs(), 43_200);
        assert_eq!(parse_duration("2d").unwrap().as_secs(), 172_800);
        assert!(parse_duration("12x").is_err());
        assert!(parse_duration("").is_err());
    }

    #[test]
    fn is_fresh_only_for_a_recent_past_timestamp() {
        let now = 1_000_000;
        let ttl = 100;
        assert!(is_fresh(now - 50, now, ttl), "50s ago, ttl 100 → fresh");
        assert!(!is_fresh(now - 150, now, ttl), "150s ago, ttl 100 → stale");
        assert!(
            !is_fresh(now - ttl, now, ttl),
            "exactly ttl ago → stale (strict <)"
        );
        assert!(!is_fresh(0, now, ttl), "zero/never → stale");
        assert!(
            !is_fresh(now + 10, now, ttl),
            "future timestamp → distrusted/stale"
        );
    }

    /// 32 lowercase letters, like the random part `self-replace` generates.
    const ID_A: &str = "mmxodzqauiijizsertstseqdbgnfjuvy";
    const ID_B: &str = "yfvcaxcanospydggtqjzznqkxikmtycu";

    #[test]
    fn only_the_files_self_replace_leaves_are_leftovers() {
        let stem = "bugsee-cli";
        assert!(is_self_replace_leftover(
            &format!(".bugsee-cli.{ID_A}.__selfdelete__.exe"),
            stem
        ));
        assert!(is_self_replace_leftover(
            &format!(".bugsee-cli.{ID_B}.__relocated__.exe"),
            stem
        ));
        // Windows does not keep the casing a process was started with stable.
        assert!(is_self_replace_leftover(
            &format!(".BUGSEE-CLI.{ID_A}.__relocated__.exe"),
            stem
        ));
        assert!(is_self_replace_leftover(
            &format!(".bugsee-cli.{ID_A}.__relocated__.exe"),
            "Bugsee-CLI"
        ));
        let upper = ID_A.to_uppercase();
        let short = &ID_A[..31];
        let long = format!("{ID_A}a");
        let digit = format!("{}1", &ID_A[..31]);
        for other in [
            "bugsee-cli.exe".to_string(),
            ".bugsee-cli.__relocated__.exe".to_string(), // no random part
            format!(".bugsee-cli.{ID_A}.__temp__.exe"),
            format!(".other.{ID_A}.__relocated__.exe"), // someone else's binary
            format!("bugsee-cli.{ID_A}.__relocated__.exe"), // not hidden
            ".bugsee-cli-update-check".to_string(),
            format!(".bugsee-clix.{ID_A}.__relocated__.exe"),
            // a random part that is not what self-replace generates
            ".bugsee-cli.backup.__relocated__.exe".to_string(),
            format!(".bugsee-cli.{short}.__relocated__.exe"),
            format!(".bugsee-cli.{long}.__relocated__.exe"),
            format!(".bugsee-cli.{digit}.__relocated__.exe"),
            format!(".bugsee-cli.{upper}.__relocated__.exe"),
        ] {
            assert!(!is_self_replace_leftover(&other, stem), "{other}");
        }
    }

    #[test]
    fn the_sweep_removes_leftovers_and_nothing_else() {
        let tmp = tempfile::tempdir().unwrap();
        let mine = [
            format!(".bugsee-cli.{ID_A}.__relocated__.exe"),
            format!(".bugsee-cli.{ID_B}.__selfdelete__.exe"),
        ];
        let dir_named_like_one = format!(".bugsee-cli.{}.__relocated__.exe", "z".repeat(32));
        let keep = [
            "bugsee-cli.exe".to_string(),
            format!(".other.{ID_A}.__relocated__.exe"),
            "notes.txt".to_string(),
        ];
        for n in mine.iter().chain(keep.iter()) {
            std::fs::write(tmp.path().join(n), b"x").unwrap();
        }
        std::fs::create_dir(tmp.path().join(&dir_named_like_one)).unwrap();

        // The directory entry is not a file: it must not count as removed, and must not abort.
        assert_eq!(sweep_self_replace_leftovers_in(tmp.path(), "bugsee-cli"), 2);

        let mut left: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        let mut want: Vec<String> = keep.to_vec();
        want.push(dir_named_like_one);
        want.sort();
        assert_eq!(left, want);
    }

    #[test]
    fn sweeping_a_missing_directory_is_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            sweep_self_replace_leftovers_in(&tmp.path().join("nope"), "bugsee-cli"),
            0
        );
    }

    // ── install(): download + verify + extract against a mock server ─

    #[tokio::test]
    async fn install_downloads_verifies_and_extracts() {
        use wiremock::matchers::{method, path as wm_path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let triple = "aarch64-apple-darwin";
        let tmp = tempfile::tempdir().unwrap();

        // Build a real tar containing `bugsee-cli-<triple>/bugsee-cli` so that
        // `tar -xf --strip-components=1` yields `bugsee-cli`. A plain tar (no xz)
        // works — system tar auto-detects compression by content, so the `.tar.xz`
        // name is fine even though the bytes are an uncompressed tar.
        let staging = tmp.path().join("staging");
        let wrapper = staging.join(format!("bugsee-cli-{triple}"));
        std::fs::create_dir_all(&wrapper).unwrap();
        std::fs::write(wrapper.join("bugsee-cli"), b"#!/bin/sh\necho fake-cli\n").unwrap();
        let tar_path = tmp.path().join("artefact.tar.xz");
        let ok = std::process::Command::new("tar")
            .args([
                "-cf",
                &tar_path.to_string_lossy(),
                "-C",
                &staging.to_string_lossy(),
                &format!("bugsee-cli-{triple}"),
            ])
            .status()
            .unwrap()
            .success();
        assert!(ok, "failed to build test tar");
        let tar_bytes = std::fs::read(&tar_path).unwrap();
        let sha = sha256_hex(&tar_bytes);

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/v0.5.0/bugsee-cli-{triple}.tar.xz")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(tar_bytes.clone()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(wm_path(format!(
                "/v0.5.0/bugsee-cli-{triple}.tar.xz.sha256"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!("{sha}  x")))
            .mount(&server)
            .await;

        let dest = tmp.path().join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        let bin = install(&server.uri(), "0.5.0", triple, &dest)
            .await
            .unwrap();
        assert_eq!(bin, dest.join("bugsee-cli"));
        assert!(bin.is_file());
        assert!(std::fs::read_to_string(&bin).unwrap().contains("fake-cli"));
    }

    #[tokio::test]
    async fn install_rejects_sha_mismatch() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("anything"))
            .mount(&server)
            .await;
        // The sha sidecar (same matcher) returns "anything" too → won't match the
        // real digest of the body, so install must bail.
        let tmp = tempfile::tempdir().unwrap();
        let err = install(&server.uri(), "0.5.0", "aarch64-apple-darwin", tmp.path())
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("SHA-256 mismatch"), "got: {err}");
    }
}
