//! iOS dependency-graph collector.
//!
//! Replaces the duplicate Python parsers that lived in both the iOS
//! SDK's `tools.bundle/BugseeAgent` and the fastlane plugin's
//! `BugseeAgent`. Both Python sides now shell to `bugsee-cli ios-deps
//! collect` and consume the JSON output, leaving the Python sides as
//! thin wrappers that pass the result to their existing
//! `_build_dependencies_payload` wire-shape formatters.
//!
//! ## Sources scanned
//!
//! - **CocoaPods** — `Podfile.lock` (carries a real graph; subspecs
//!   declared in DEPENDENCIES are direct, transitive subspecs of an
//!   umbrella pod are not).
//! - **Swift Package Manager** — `Package.resolved` (both Xcode-managed
//!   `{"object": {"pins": ...}}` shape and SPM CLI v2 `{"pins": ...}`).
//! - **Carthage** — `Cartfile.resolved` (`github` / `git` / `binary`
//!   lines). No graph info, all entries direct.
//! - **Vendored frameworks** — `otool -L` on the linked product binary
//!   when supplied. `file`-type entries for `@rpath/...` and
//!   `@executable_path/...` Mach-O references, system dylibs filtered.
//!
//! ## Wire shape
//!
//! Output JSON to stdout:
//! ```json
//! {
//!   "entries":     [DepEntry, ...],
//!   "scope_label": "all",
//!   "truncated":   false
//! }
//! ```
//!
//! `DepEntry`:
//! ```json
//! {
//!   "id":      "library::SocketRocket",     // <type>:<group>:<name>
//!   "group":   "",
//!   "name":    "SocketRocket",
//!   "version": "0.7.1",                     // null if unknown
//!   "direct":  true,
//!   "scope":   null,
//!   "type":    "library" | "file",
//!   "parents": ["library::Foo", ...],
//!   "url":     "https://github.com/o/r.git", // omitted when unknown
//!   "ecosystem": "cocoapods" | "spm"         // omitted when not scannable
//! }
//! ```
//!
//! Field shape MUST stay byte-compatible with the Python
//! implementations the migration retires — both have pinned tests for
//! the exact output format, including the `<type>:<group>:<name>` id
//! triple (single colons; empty group yields the double-colon
//! `library::Name` form by coincidence).

use clap::{Args, Subcommand};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

// ─── Lazy regex initialisation ──────────────────────────────────────
//
// Each `Regex::new` call recompiles the regex at call time. The three
// regexes the parsers use are all known-good constant patterns, so
// compile once per process via `OnceLock`. Avoids recompilation cost
// on every CLI invocation (the parsers run once per `ios-deps collect`
// today, but on a future `--repeat`-style benchmark or batching path
// these would otherwise show up as warm-loop overhead).

fn cartfile_line_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*(\S+)\s+["']([^"']+)["']\s+["']([^"']+)["']\s*$"#)
            .expect("known-valid cartfile line regex")
    })
}

fn otool_framework_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"/([^/]+\.framework)/").expect("known-valid otool framework regex")
    })
}

fn otool_line_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*([^\s]+)\s+\(compatibility version").expect("known-valid otool line regex")
    })
}

/// Default truncation cap. Matches the Android Gradle plugin's
/// `DependencyPayloadSerializer.MAX_ENTRIES` and the Python
/// `DEPENDENCIES_MAX_COUNT` — a cross-platform contract that the
/// fastlane reader and the worker both pin.
pub const DEPENDENCIES_MAX_COUNT: usize = 5000;

/// `bugsee-cli ios-deps` argument shape.
#[derive(Subcommand, Debug)]
pub enum IosDepsCommand {
    /// Scan a project root for iOS dep manifests + an optional linked
    /// binary, merge into one entry list, output JSON to stdout.
    Collect(CollectArgs),
}

#[derive(Args, Debug)]
pub struct CollectArgs {
    /// Project root. Lockfiles are searched for at this path and at
    /// each ancestor up to 6 levels (matches the Python
    /// `_find_first_above` contract).
    #[arg(long)]
    pub project_root: PathBuf,

    /// Optional linked product binary for the vendored-framework
    /// scan. When given, runs `otool -L` and emits `file`-type
    /// entries for `@rpath/...` and `@executable_path/...` Mach-O
    /// references. iOS-only.
    #[arg(long)]
    pub product_binary: Option<PathBuf>,

    /// Truncation cap on the merged entry list. Defaults to 5000.
    #[arg(long, default_value_t = DEPENDENCIES_MAX_COUNT)]
    pub max_entries: usize,
}

/// Per-entry shape. Matches the Python wire format the existing
/// `_build_dependencies_payload` consumes.
///
/// The optional `url` field is populated from Package.resolved's
/// `location` field for SPM entries with a REMOTE location (a local path,
/// `file:` URI or registry identity gets none) (and from the Git URL of a Carthage
/// `github`/`git` origin) — it's the key OSV's
/// SwiftURL ecosystem uses for vulnerability lookups. Dedup
/// prefers entries that carry `url` over those that don't (same
/// package via CocoaPods vs SPM → SPM wins because it has the
/// upstream URL).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DepEntry {
    pub id: String,
    pub group: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub direct: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(rename = "type")]
    pub type_: String,
    pub parents: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Package-manager token the worker maps to an OSV ecosystem
    /// (`"cocoapods"` / `"spm"`). The vulnerability scan skips a library
    /// entry without one, so it is REQUIRED on every entry a registry can
    /// resolve; left unset for entries with no backend mapping (a binary
    /// Carthage entry, a local-path Carthage `git` remote, an `otool`
    /// vendored framework, a `Package.resolved` pin with no remote url:
    /// local-package, registry or unsanitisable). Same values as the Python
    /// agent's `_dep_entry` (which, since bugsee-cocoa #368, leaves those
    /// local / url-less cases unset too).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
}

/// `ecosystem` for CocoaPods entries (worker: SwiftURL via the CocoaPods CDN).
pub const ECOSYSTEM_COCOAPODS: &str = "cocoapods";
/// `ecosystem` for SwiftPM entries and Carthage `github`/`git` origins
/// (worker: OSV `SwiftURL`, keyed on `url`).
pub const ECOSYSTEM_SPM: &str = "spm";

/// Top-level CLI output shape. Mirrors the Python
/// `_collect_all_dependencies` return tuple
/// `(entries, scope_label, truncated)`.
///
/// `scope_label`: always `"all"` for now. Reserved for a future
/// `--scope=runtime_direct_only` mode that the Android plugin
/// already supports (`DependencyPayloadSerializer.scopeLabel`). The
/// SDK Python side reads this field into `collection_config.scope`
/// (see `_deps_summary`) — the appserver pins it to the previous
/// build's value during the diff-compatibility check, so it's
/// load-bearing for that path even though `entries` doesn't yet
/// vary by scope. Do NOT remove the field without a coordinated
/// shape bump across all three producers.
#[derive(Debug, Clone, Serialize)]
pub struct CollectResult {
    pub entries: Vec<DepEntry>,
    pub scope_label: String,
    pub truncated: bool,
}

/// Canonical id format. Single colons; an empty `group` yields the
/// `<type>::<name>` form by coincidence, which is exactly what the
/// viewer's `identityOf` and the worker's `_identity` functions
/// produce.
pub fn make_dep_id(type_: &str, group: &str, name: &str) -> String {
    format!("{}:{}:{}", type_, group, name)
}

/// Strip the `(version)` or `(~> constraint)` suffix from a
/// CocoaPods reference line.
fn strip_pod_version_paren(s: &str) -> String {
    match s.find('(') {
        None => s.trim().to_string(),
        Some(idx) => s[..idx].trim().to_string(),
    }
}

/// Walk up from `start_dir` (or the documented relative path) looking
/// for `filename`. Caps the climb at 6 levels — matches the Python
/// `_find_first_above(max_levels=6)` contract.
pub fn find_first_above(start_dir: &Path, filename: &str) -> Option<PathBuf> {
    if start_dir.as_os_str().is_empty() {
        return None;
    }
    // Use `absolute()` semantics — preserve symlinks, only resolve
    // `.` / `..` segments. The historic `canonicalize()` resolved
    // symlinks too, which diverged from the Python BugseeAgents'
    // `os.path.abspath` (symlink-preserving). For projects whose
    // `<root>` is a symlink (Bazel-style external repos, CI checkouts
    // mirrored under `~/work/`), the two halves of the cross-language
    // contract walked DIFFERENT parent chains and could pick
    // different lockfiles. Now both walk the path as the user
    // supplied it. Falls back to the input path verbatim if
    // `absolute()` errors (Windows-only edge case).
    let mut current = std::path::absolute(start_dir).unwrap_or_else(|_| start_dir.to_path_buf());
    for _ in 0..6 {
        let candidate = current.join(filename);
        if candidate.is_file() {
            return Some(candidate);
        }
        let parent = match current.parent() {
            Some(p) if p != current => p.to_path_buf(),
            _ => return None,
        };
        current = parent;
    }
    None
}

/// Locate an Xcode-managed `Package.resolved` by scanning `root` for
/// sibling `*.xcodeproj` and `*.xcworkspace` directories and probing
/// the nested SPM path inside each. Mirrors the Python BugseeAgent's
/// `_spm_resolved_paths` (tools.bundle/BugseeAgent:3578–3595) which
/// is what both Python implementations relied on before the migration.
///
/// `find_first_above` only walks UP and joins the relative path to
/// each ancestor, so it never descends into a sibling `*.xcodeproj` —
/// that's the regression this helper closes. Returns the first
/// matching `Package.resolved`, with `.xcworkspace` preferred over
/// `.xcodeproj` (Xcode prefers a workspace when both exist).
pub fn find_xcode_spm_resolved(root: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(root).ok()?;
    let mut xcodeproj: Vec<PathBuf> = Vec::new();
    let mut xcworkspace: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        match p.extension().and_then(|e| e.to_str()) {
            Some("xcodeproj") => xcodeproj.push(p),
            Some("xcworkspace") => xcworkspace.push(p),
            _ => {}
        }
    }
    // Sort both candidate lists by path lex order so the pick is
    // reproducible across runs / filesystems. `read_dir` order is
    // filesystem-defined (APFS, ext4, tmpfs all differ) and the
    // discovery test would pass non-deterministically without this
    // pin. Standard `Vec::sort` works on PathBuf via its `Ord` impl.
    xcworkspace.sort();
    xcodeproj.sort();
    let nested_in_proj = "project.xcworkspace/xcshareddata/swiftpm/Package.resolved";
    let nested_in_ws = "xcshareddata/swiftpm/Package.resolved";
    for ws in &xcworkspace {
        let candidate = ws.join(nested_in_ws);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    for proj in &xcodeproj {
        let candidate = proj.join(nested_in_proj);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

// ─── Podfile.lock parser ────────────────────────────────────────────

/// Parse a Podfile.lock. Returns the list of top-level pods + parent
/// edges built from the children references inside the PODS section.
pub fn parse_podfile_lock(path: &Path) -> Vec<DepEntry> {
    let content = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };

    // Split into the PODS: and DEPENDENCIES: sections; everything
    // past is ignored.
    let mut pods_lines: Vec<&str> = Vec::new();
    let mut deps_lines: Vec<&str> = Vec::new();
    // EXTERNAL SOURCES / CHECKOUT OPTIONS name the pods NOT resolved from a
    // spec repo (`:git`, `:path`, `:podspec`): not the public pod of that name.
    let mut external_lines: Vec<&str> = Vec::new();
    let mut current: Option<&mut Vec<&str>> = None;
    for line in content.lines() {
        let trimmed = line.trim_end();
        if is_section_header(trimmed) {
            let header = trimmed.trim_end_matches(':').trim();
            current = match header {
                "PODS" => Some(&mut pods_lines),
                "DEPENDENCIES" => Some(&mut deps_lines),
                "EXTERNAL SOURCES" | "CHECKOUT OPTIONS" => Some(&mut external_lines),
                _ => None,
            };
            continue;
        }
        if let Some(ref mut buf) = current {
            buf.push(line);
        }
    }

    // PODS: parse — top-level pods and their immediate children.
    let mut pods: HashMap<String, PodInfo> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut current_pod: Option<String> = None;
    for line in &pods_lines {
        if line.trim().is_empty() {
            continue;
        }
        // Child line: `    - Name [(constraint)]` (4-space indent).
        if let Some(child) = parse_child_line(line) {
            if let Some(ref pod) = current_pod {
                let info = pods.get_mut(pod).expect("current_pod set ⇒ entry exists");
                let child_ref = strip_pod_version_paren(child);
                info.children.push(child_ref);
            }
            continue;
        }
        // Pod line: `  - Name (Version):` (2-space indent).
        if let Some(pod_body) = parse_pod_line(line) {
            let (name, version) = parse_name_version(pod_body);
            if name.is_empty() {
                // A truncated or mangled line (`- (2.0)`) names nothing; a nameless
                // entry would put a bogus `library::` dependency in the graph. Its
                // child lines have no owner either, so they are dropped with it.
                current_pod = None;
                continue;
            }
            pods.insert(
                name.clone(),
                PodInfo {
                    version,
                    children: Vec::new(),
                },
            );
            order.push(name.clone());
            current_pod = Some(name);
        }
    }

    // DEPENDENCIES: bare names of pods the user declared.
    let mut direct_names: HashSet<String> = HashSet::new();
    for line in &deps_lines {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(dep_body) = parse_dep_line(line) {
            direct_names.insert(strip_pod_version_paren(dep_body));
        }
    }

    // Pod roots listed under EXTERNAL SOURCES / CHECKOUT OPTIONS: `  Name:`
    // at a 2-space indent (their `:git:` / `:path:` attributes are deeper).
    let external_roots: HashSet<String> = external_lines
        .iter()
        .filter_map(|l| {
            let body = l.strip_prefix("  ")?;
            if body.starts_with([' ', '-', ':', '#']) {
                return None;
            }
            let name = body.trim_end().strip_suffix(':')?;
            let name = name.trim_matches(['"', '\'']);
            (!name.is_empty()).then(|| name.to_string())
        })
        .collect();

    // Reverse the children map to build the parents lookup.
    let mut parents_by_name: HashMap<String, Vec<String>> = HashMap::new();
    for name in &order {
        let info = &pods[name];
        let owner_id = make_dep_id("library", "", name);
        for child in &info.children {
            parents_by_name
                .entry(child.clone())
                .or_default()
                .push(owner_id.clone());
        }
    }

    // Emit entries in insertion order.
    let mut out = Vec::with_capacity(order.len());
    for name in &order {
        let info = &pods[name];
        out.push(DepEntry {
            id: make_dep_id("library", "", name),
            group: String::new(),
            name: name.clone(),
            version: info.version.clone(),
            direct: direct_names.contains(name),
            scope: None,
            type_: "library".to_string(),
            parents: parents_by_name.get(name).cloned().unwrap_or_default(),
            // CocoaPods lockfile carries no upstream URL — pods are
            // resolved through the CocoaPods spec repo by name.
            // Absence here is the signal that SPM's `location` (if
            // the same package is also pulled via SPM) should win
            // on dedup so the OSV vuln lookup has a URL key.
            url: None,
            // A pod from `:git` / `:path` / `:podspec` is not the public pod
            // of that name (a fork or a development pod): never scanned as it.
            // Subspecs (`Foo/Bar`) follow their root pod.
            ecosystem: (!external_roots.contains(name.split('/').next().unwrap_or(name)))
                .then(|| ECOSYSTEM_COCOAPODS.to_string()),
        });
    }
    out
}

#[derive(Debug)]
struct PodInfo {
    version: Option<String>,
    children: Vec<String>,
}

fn is_section_header(line: &str) -> bool {
    // Matches `^[A-Z][A-Z _]+:\s*$` from the Python regex.
    if !line.ends_with(':') {
        return false;
    }
    let head = &line[..line.len() - 1];
    if head.is_empty() {
        return false;
    }
    let mut chars = head.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_uppercase() {
        return false;
    }
    chars.all(|c| c.is_ascii_uppercase() || c == ' ' || c == '_')
}

/// `  - <body>` with optional trailing colon. Returns the body slice.
fn parse_pod_line(line: &str) -> Option<&str> {
    let body = line.strip_prefix("  - ")?;
    Some(body.strip_suffix(':').unwrap_or(body))
}

/// `    - <body>`.
fn parse_child_line(line: &str) -> Option<&str> {
    line.strip_prefix("    - ")
}

/// `  - <body>` in DEPENDENCIES section.
fn parse_dep_line(line: &str) -> Option<&str> {
    line.strip_prefix("  - ")
}

/// `Name (Version)` → ("Name", Some("Version")). If no parens,
/// returns (body, None).
fn parse_name_version(body: &str) -> (String, Option<String>) {
    if let Some(open) = body.find('(') {
        if let Some(close_rel) = body[open..].find(')') {
            let close = open + close_rel;
            let name = body[..open].trim().to_string();
            let version = body[open + 1..close].trim().to_string();
            return (name, Some(version));
        }
    }
    (body.trim().to_string(), None)
}

// ─── Package.resolved parser ────────────────────────────────────────

/// Parse Package.resolved (both Xcode-managed and SPM CLI v2 shapes).
pub fn parse_package_resolved(path: &Path) -> Vec<DepEntry> {
    let bytes = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let v: serde_json::Value = match serde_json::from_str(&bytes) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };

    // v1 (Xcode-managed): {"object": {"pins": [...]}}
    // v2 (SPM CLI):       {"pins": [...]}
    let pins = v
        .pointer("/pins")
        .or_else(|| v.pointer("/object/pins"))
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();

    let mut out = Vec::new();
    for pin in pins.iter() {
        // identity (lowercased) preferred over package (capitalised)
        // when both are present — stable across Xcode versions
        // writing the same package set.
        let name = pin
            .pointer("/identity")
            .and_then(|s| s.as_str())
            .or_else(|| pin.pointer("/package").and_then(|s| s.as_str()))
            .map(|s| s.to_string());
        let name = match name {
            Some(n) if !n.is_empty() => n,
            _ => continue,
        };

        // version > branch > revision (most specific human-readable
        // value wins).
        let version = pin
            .pointer("/state/version")
            .and_then(|s| s.as_str())
            .or_else(|| pin.pointer("/state/branch").and_then(|s| s.as_str()))
            .or_else(|| pin.pointer("/state/revision").and_then(|s| s.as_str()))
            .map(|s| s.to_string());

        // Upstream URL — v1 uses `repositoryURL`, v2 uses
        // `location`. Both forms encode the same thing (the SPM
        // pin's source location); we surface either. OSV's
        // SwiftURL ecosystem keys vulnerability lookups off this
        // field, so a missing URL silently excludes the package
        // from the vuln scan. Dedup pref prioritises url-bearing
        // entries over url-less ones (see merge_dep_entries).
        let raw_url = pin
            .pointer("/location")
            .and_then(|s| s.as_str())
            .or_else(|| pin.pointer("/repositoryURL").and_then(|s| s.as_str()));
        // Package.resolved can carry `https://<token>@host/...` for private
        // packages; never ship credentials.
        let mut url = raw_url.and_then(sanitize_dep_url);
        if url.is_none() && raw_url.is_some_and(|u| !u.trim().is_empty()) {
            // Name only: the raw value may hold a secret.
            tracing::warn!(dependency = %name, "ios-deps: omitting url that could not be safely sanitised");
        }

        // `spm` is keyed on a REMOTE url (OSV SwiftURL). A local-package pin
        // (filesystem path / `file:`) or a registry pin (an identity, no `://`) has none, so it
        // gets neither `url` nor `ecosystem`, as for Carthage: that keeps a
        // home-directory path off the wire and lets a CocoaPods entry for the
        // same id keep `cocoapods` through the merge.
        let remote = url
            .as_deref()
            .is_some_and(|u| is_remote_origin(raw_url.unwrap_or(""), u));
        // Only a pin resolved to a release (`state.version`) is scanned: a
        // branch name or a bare revision is not a version OSV can match (a
        // branch is matched as an ordinary version, giving false findings), so
        // such a pin keeps its `url` and `version` for display but no ecosystem
        // (bugsee-background-worker#206).
        let released = pin.pointer("/state/version").is_some_and(|v| v.is_string());
        let ecosystem = (remote && released).then(|| ECOSYSTEM_SPM.to_string());
        if !remote {
            url = None;
        }

        out.push(DepEntry {
            id: make_dep_id("library", "", &name),
            group: String::new(),
            name,
            version,
            direct: true, // SPM doesn't carry graph info in the resolved file.
            scope: None,
            type_: "library".to_string(),
            parents: Vec::new(),
            ecosystem,
            url,
        });
    }
    out
}

/// Redact a dependency source URL before it is put on the wire
/// (`dependencies.json` is stored and shown by the backend): userinfo,
/// query and fragment never survive, and anything ambiguous is OMITTED
/// (`None`: the entry keeps no `url`), never guessed.
///
/// This is the build-info contract's "URL redaction" algorithm
/// (`sdk/build-info/dependencies.md`, bugsee/specs `docs/build-info-contract`),
/// ported verbatim so every producer agrees. It looks only at the ASCII
/// characters `@ / \ # ? :`; non-ASCII text is ordinary.
///
/// - Step 0: trim ASCII whitespace; any remaining control character -> `None`.
/// - Step 1: classify (first match): URL (`scheme://`), local path, scp-style
///   `[user@]host:path`, package specifier (`github:acme/lib`,
///   `npm:left-pad@1.0.0`, ...), else authority form (a URL without scheme).
/// - Step 2: local paths / specifiers: cut fragment, then query. scp-style:
///   `ssh://host/path`. URL / authority form: an `@` after the first slash
///   (`/` or `\`) or after a `#`/`?` before it is ambiguous -> `None`;
///   otherwise cut fragment+query and drop the userinfo (up to the last `@`
///   of the authority); an empty or `:`-leading authority -> `None` (a
///   `file`/`*+file` URL may have an empty authority).
/// - Step 3: an empty result or any `%40` (also `%2540`, ...) -> `None`.
pub(crate) fn sanitize_dep_url(raw: &str) -> Option<String> {
    // Step 0.
    let t = raw.trim_matches(['\t', '\n', '\u{c}', '\r', ' ']);
    if t.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}') {
        return None;
    }
    let out = redact(t)?;
    (!out.is_empty() && !has_encoded_at(&out)).then_some(out)
}

/// Cut the fragment (first `#`), then the query (first `?`).
fn cut_fragment_query(s: &str) -> &str {
    let s = s.split_once('#').map_or(s, |(h, _)| h);
    s.split_once('?').map_or(s, |(h, _)| h)
}

fn is_slash(c: char) -> bool {
    c == '/' || c == '\\'
}

/// `[A-Za-z][A-Za-z0-9+.-]*`
fn is_scheme(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// `%(25)*40`, case-insensitive (digits only, so plain comparison works).
fn has_encoded_at(s: &str) -> bool {
    let b = s.as_bytes();
    (0..b.len()).filter(|&i| b[i] == b'%').any(|i| {
        let mut j = i + 1;
        while b.get(j..j + 2) == Some(b"25") {
            j += 2;
        }
        b.get(j..j + 2) == Some(b"40")
    })
}

fn redact(t: &str) -> Option<String> {
    // Step 1.1: URL.
    if let Some((scheme, rest)) = t.split_once("://") {
        if is_scheme(scheme) {
            return redact_authority(Some(scheme), rest, t, scheme.len() + 3);
        }
    }
    // Step 1.2: local path.
    if is_local_path(t) {
        return Some(cut_fragment_query(t).to_string());
    }
    // Step 1.3: scp-style.
    if let Some((host, path)) = scp_parts(t) {
        let path = cut_fragment_query(path);
        let path = path.strip_prefix('/').unwrap_or(path);
        return Some(format!("ssh://{host}/{path}"));
    }
    // Step 1.4: specifier.
    if is_specifier(t) {
        return Some(cut_fragment_query(t).to_string());
    }
    // Step 1.5: authority form.
    redact_authority(None, t, t, 0)
}

fn is_local_path(t: &str) -> bool {
    let b = t.as_bytes();
    (t.starts_with('/') && !t[1..].starts_with(is_slash))
        || t.starts_with("./")
        || t.starts_with("../")
        || t.starts_with(".\\")
        || t.starts_with("..\\")
        || t.starts_with("~/")
        || t == "~"
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'/' | b'\\'))
}

/// A local filesystem origin: a local path (see `is_local_path`) or a `file:` /
/// `<x>+file:` URI. Such an origin has no registry to resolve it, so it is listed but never
/// tagged with an ecosystem.
fn is_local_origin(s: &str) -> bool {
    // The sanitiser trims its input, so judge the same text.
    let s = s.trim();
    let scheme = s
        .split_once(':')
        .map(|(sc, _)| sc.to_ascii_lowercase())
        .unwrap_or_default();
    is_local_path(s) || scheme == "file" || scheme.ends_with("+file")
}

/// Whether a dependency origin is a REMOTE one OSV's `SwiftURL` can key on: the
/// sanitised value has a `://`, and neither it nor the RAW value is a local
/// origin (sanitising can turn a local `file:x@ssh://h/p` into a remote-looking
/// `ssh://h/p`, or strip a `user@` off a local path). One rule for every parser.
fn is_remote_origin(raw: &str, sanitised: &str) -> bool {
    sanitised.contains("://") && !is_local_origin(sanitised) && !is_local_origin(raw)
}

/// `[user@]host:path` per the spec's scp class; `(host, original path)`.
fn scp_parts(t: &str) -> Option<(&str, &str)> {
    let bad = |c: char| matches!(c, ':' | '/' | '\\' | '@');
    let (user, rest) = match t.split_once('@') {
        Some((u, r)) => (Some(u), r),
        None => (None, t),
    };
    if user.is_some_and(|u| u.is_empty() || u.contains(bad)) {
        return None;
    }
    let (host, path) = rest.split_once(':')?;
    if host.is_empty() || host.contains(bad) || host.starts_with('[') {
        return None;
    }
    let digits = path.bytes().take_while(u8::is_ascii_digit).count();
    let port_like = digits > 0 && path[digits..].chars().next().is_none_or(is_slash_fwd);
    if path.is_empty()
        || path.contains('@')
        || path.starts_with("//")
        || port_like
        || !(user.is_some() || host.contains('.'))
    {
        return None;
    }
    Some((host, path))
}

/// The port rule says digits followed by `/` or the end (forward slash only).
fn is_slash_fwd(c: char) -> bool {
    c == '/'
}

const SPECIFIER_PREFIXES: &[&str] = &[
    "github",
    "gitlab",
    "bitbucket",
    "gist",
    "file",
    "link",
    "portal",
    "workspace",
    "npm",
    "patch",
    "catalog",
    "jsr",
    "exec",
];

fn is_specifier(t: &str) -> bool {
    let first_slash = t.find(is_slash);
    let colon = t.find(':');
    let colon_before_slash = colon.is_some_and(|c| first_slash.is_none_or(|s| c < s));
    if !(colon_before_slash || first_slash.is_none()) {
        return false;
    }
    if !t.contains('@') {
        return true; // (b)
    }
    // (a), reached only when the text holds an `@`: a known prefix, a single `:`, no `%40`, and not a git host.
    let Some((prefix, after)) = t.split_once(':') else {
        return false;
    };
    if !SPECIFIER_PREFIXES.contains(&prefix) {
        return false;
    }
    let after = cut_fragment_query(after);
    // Git-host shorthands: no `@` anywhere in the WHOLE original text (not
    // just after the `?`/`#` cut), so `github:SECRET?@host` is not one.
    let git_host = matches!(prefix, "github" | "gitlab" | "bitbucket" | "gist");
    !after.contains(':') && !after.to_ascii_lowercase().contains("%40") && !git_host
}

/// URL (`scheme` set, `rest` after `://`) and authority form (`rest == t`).
fn redact_authority(scheme: Option<&str>, rest: &str, t: &str, start: usize) -> Option<String> {
    let first_slash = rest.find(is_slash).map_or(t.len(), |i| i + start);
    // Ambiguity test on the original string.
    if t[first_slash..].contains('@') {
        return None;
    }
    if let Some(q) = t[start..].find(['#', '?']).map(|i| i + start) {
        if q < first_slash && t[q..].contains('@') {
            return None;
        }
    }
    let cut = cut_fragment_query(rest);
    let end = cut.find(is_slash).unwrap_or(cut.len());
    let (authority, path) = cut.split_at(end);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let file = scheme.is_some_and(|s| {
        let s = s.to_ascii_lowercase();
        s == "file" || s.ends_with("+file")
    });
    if (authority.is_empty() && !file) || authority.starts_with(':') {
        return None;
    }
    Some(match scheme {
        Some(s) => format!("{s}://{authority}{path}"),
        None => format!("{authority}{path}"),
    })
}

// ─── Cartfile.resolved parser ───────────────────────────────────────

/// Record `id -> redacted location`; true when `id` was already seen with a DIFFERENT
/// location (two repos share a basename, so the merge will keep only one).
fn is_id_collision(seen: &mut HashMap<String, String>, id: &str, loc: &str) -> bool {
    match seen.get(id) {
        Some(prev) => prev != loc,
        None => {
            seen.insert(id.to_string(), loc.to_string());
            false
        }
    }
}

/// Parse a Cartfile.resolved. `github "repo" "version"` /
/// `git "url" "version"` / `binary "url" "version"`. `github`/`git`
/// origins carry `ecosystem: spm` + a `url`; `binary` and a local-path
/// `git` remote (`/…`, `./…`, `../…`, `~/…`, `C:\\…`, `.\\…`, `file:`;
/// also a `user@~/path` that sanitises into one) carry neither.
pub fn parse_cartfile_resolved(path: &Path) -> Vec<DepEntry> {
    let content = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let line_re = cartfile_line_regex();

    let mut seen_ids: HashMap<String, String> = HashMap::new();
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(captures) = line_re.captures(line) else {
            continue;
        };
        let kind = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        if !matches!(kind, "github" | "git" | "binary") {
            continue; // Carthage knows only these three; the Python agent skips the rest
        }
        let name = captures
            .get(2)
            .map(|m| m.as_str())
            .unwrap_or("")
            .to_string();
        // `git "<url>"` / `binary "<url>"` put the URL in the name slot, so
        // EVERY origin is redacted (no pre-filter: an encoded credential such
        // as `user%3Apass%40host/repo` has none of `@ ? # :`). An unredactable
        // (ambiguous/empty) value drops the entry whole: any truncation could
        // still carry part of a secret. `github "owner/repo"` passes through
        // unchanged.
        // Keep the RAW value: `is_remote_origin` judges local-ness on it as well as
        // on the sanitised name (stripping a `user@` can leave a local path).
        let raw_name = name.clone();
        // `loc` is the redacted location; `name` is derived from it below.
        let loc = match sanitize_dep_url(&name) {
            Some(clean) => clean,
            None => {
                // Not the raw line: it may hold a secret.
                tracing::warn!(
                    "ios-deps: dropping a Cartfile entry whose url could not be safely sanitised"
                );
                continue;
            }
        };
        let version = captures.get(3).map(|m| m.as_str().to_string());
        // `name` (hence `id`, the dedupe / build-over-build diff key) is the same as the
        // BugseeAgent's: the last path segment of the redacted location, with `.git`
        // stripped for `git`. A `github "owner/repo"` shorthand keeps `owner/repo`, and
        // a `github "<full url>"` takes the last segment as is (agent behaviour).
        let last_segment = |s: &str| {
            s.trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string()
        };
        let name = match kind {
            "github" if !loc.contains("://") => loc.clone(),
            "git" => {
                let seg = last_segment(&loc);
                seg.strip_suffix(".git").map(str::to_string).unwrap_or(seg)
            }
            _ => last_segment(&loc),
        };
        if name.is_empty() {
            // `git ".../.git"` / `git "/"`: a nameless entry would put a bogus `library::`
            // dependency in the graph (the Podfile.lock parser drops these too). The Python
            // agent now drops them as well (bugsee-cocoa #368), so the two agree.
            tracing::warn!("ios-deps: dropping a Cartfile entry with no derivable name");
            continue;
        }
        // github/git origins have a Git URL, so they ride OSV's URL-keyed
        // `SwiftURL` matching as `spm` (same as the agent, bar local paths). A `binary`
        // origin has no Git URL: listed, never scanned. `loc` is already
        // credential-sanitised above, and the url is derived from it, so no
        // raw (secret-bearing) value ever reaches `url`.
        let (ecosystem, url) = match kind {
            // A full URL, not an owner that merely starts with "http"
            // (`httpswift/swifter`).
            "github" if loc.contains("://") => {
                if is_remote_origin(&raw_name, &loc) {
                    (Some(ECOSYSTEM_SPM.to_string()), Some(loc.clone()))
                } else {
                    (None, None) // `github "file:///x"`: a local URL, never scanned
                }
            }
            "github" => (
                Some(ECOSYSTEM_SPM.to_string()),
                Some(format!("https://github.com/{loc}")),
            ),
            // A local-path remote has no registry to resolve it: list only.
            // Same remote rule as Package.resolved (`is_remote_origin`): a bare
            // `LocalRepo` / `host/path` is not one OSV could match either.
            "git" if is_remote_origin(&raw_name, &loc) => {
                (Some(ECOSYSTEM_SPM.to_string()), Some(loc.clone()))
            }
            _ => (None, None),
        };
        let id = make_dep_id("library", "", &name);
        // A url-bearing collision is reported by the merge; a url-less one (a local path)
        // would be dropped silently. The warning names the id only, never the raw path.
        if url.is_none() && is_id_collision(&mut seen_ids, &id, &loc) {
            tracing::warn!(
                "ios-deps: Cartfile entries share the id {id} but are different repositories; keeping the first"
            );
        }
        out.push(DepEntry {
            id,
            group: String::new(),
            name,
            version,
            direct: true,
            scope: None,
            type_: "library".to_string(),
            parents: Vec::new(),
            url,
            ecosystem,
        });
    }
    out
}

// ─── Vendored frameworks (otool -L) ────────────────────────────────

const SYSTEM_DYLIB_PREFIXES: &[&str] = &["/usr/lib/", "/System/Library/", "/Library/Frameworks/"];

/// Run `otool -L` on the linked product binary and emit `file`-type
/// entries for each embedded framework reference.
/// Drain up to `cap + 1` bytes from `reader` into `out`. Returns
/// true on success (EOF reached or cap+1 bytes accumulated), false
/// on any I/O error. Out-of-band from the otool-specific spawn
/// machinery so the bounded-read invariant has a unit test that
/// doesn't need a real process.
fn bounded_read_to_end<R: Read>(reader: R, out: &mut Vec<u8>, cap: usize) -> bool {
    let limit = (cap as u64).saturating_add(1);
    reader.take(limit).read_to_end(out).is_ok()
}

/// Cap on otool stdout we'll consume. The tool typically emits a few
/// kB even on large fat binaries (one line per linked dylib); a
/// pathological Mach-O with thousands of LC_LOAD_DYLIB entries could
/// in principle emit several MB. Treat output beyond this cap as
/// "nothing parseable" (empty list) — same fallback posture as a
/// non-zero otool exit. Generous enough that real iOS apps fit
/// comfortably, bounded enough that an adversarial binary can't drive
/// the CLI into swap.
const MAX_OTOOL_STDOUT_BYTES: usize = 16 * 1024 * 1024; // 16 MiB

pub fn parse_vendored_frameworks(binary_path: &Path) -> Vec<DepEntry> {
    if !binary_path.is_file() {
        return Vec::new();
    }
    // Spawn otool with stdout piped so the cap is enforced WHILE we
    // read rather than after the kernel has already buffered the
    // full output. Previous shape called `.output()` which buffered
    // the whole stdout — an adversarial Mach-O that drives otool to
    // emit 2 GiB of dylib references would still allocate 2 GiB
    // before being rejected by the post-call cap. With piped stdout
    // + `take(MAX + 1)` we allocate at most MAX_OTOOL_STDOUT_BYTES + 1
    // before bailing.
    let mut child = match Command::new("/usr/bin/otool")
        .args(["-L", binary_path.to_string_lossy().as_ref()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let mut buf = Vec::with_capacity(64 * 1024);
    if let Some(stdout) = child.stdout.take() {
        if !bounded_read_to_end(stdout, &mut buf, MAX_OTOOL_STDOUT_BYTES) {
            // Read failure — kill the child so it doesn't dangle.
            let _ = child.kill();
            let _ = child.wait();
            return Vec::new();
        }
    }
    // CAP-HIT DEADLOCK GUARD. `read_to_end(take(MAX+1))` returns Ok
    // as soon as the take limit is reached, but otool may still be
    // running with pending stdout bytes — the pipe buffer fills,
    // otool blocks on its next write, and `child.wait()` below would
    // block FOREVER waiting for a child that can't make progress.
    // Detect cap-hit (buf.len() reached MAX+1, the explicit overflow
    // sentinel) and kill+reap the child BEFORE calling wait.
    if buf.len() > MAX_OTOOL_STDOUT_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Vec::new();
    }
    // Reap the process to avoid zombies (matters on long-running
    // hosts and in test loops). Safe to wait here — we know stdout
    // EOFed (we read less than the cap), so otool isn't blocked on
    // an unread pipe.
    let status = match child.wait() {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    if !status.success() {
        return Vec::new();
    }
    // Post-wait cap check removed — the pre-wait guard above already
    // returned when buf overflowed, so any path that reaches here has
    // buf.len() <= MAX_OTOOL_STDOUT_BYTES by construction.
    let stdout = String::from_utf8_lossy(&buf);
    parse_otool_output(&stdout)
}

/// Parse the line-oriented `otool -L <binary>` stdout into a list of
/// vendored-framework `file`-type entries.
///
/// Lifted out of `parse_vendored_frameworks` so the regex + dedup
/// logic has unit-test coverage without needing to drive the real
/// `otool` binary (which would require shipping a Mach-O fixture).
/// `parse_vendored_frameworks` is just an otool-spawn shim around
/// this function.
pub fn parse_otool_output(stdout: &str) -> Vec<DepEntry> {
    let framework_re = otool_framework_regex();
    let line_re = otool_line_regex();

    let mut seen: HashSet<String> = HashSet::new();
    let mut entries = Vec::new();
    for raw in stdout.lines() {
        let Some(captures) = line_re.captures(raw) else {
            continue;
        };
        let load_path = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        if SYSTEM_DYLIB_PREFIXES
            .iter()
            .any(|p| load_path.starts_with(p))
        {
            continue;
        }
        if !(load_path.starts_with("@rpath/")
            || load_path.starts_with("@executable_path/")
            || load_path.starts_with("@loader_path/"))
        {
            continue;
        }
        let name = framework_re
            .captures(load_path)
            .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
            .unwrap_or_else(|| {
                Path::new(load_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string()
            });
        if seen.contains(&name) {
            continue;
        }
        seen.insert(name.clone());
        entries.push(DepEntry {
            id: make_dep_id("file", "", &name),
            group: String::new(),
            name,
            version: None,
            direct: true,
            scope: None,
            type_: "file".to_string(),
            parents: Vec::new(),
            // Vendored frameworks are local binary blobs — no
            // upstream URL to surface, and no registry to scan.
            url: None,
            ecosystem: None,
        });
    }
    entries
}

// ─── Merger ─────────────────────────────────────────────────────────

/// Merge multiple source lists into one. Dedup prefers entries that
/// carry the `url` field over those that don't (OSV's SwiftURL
/// ecosystem needs the URL for vulnerability lookups, so dropping the
/// url-bearing variant in favour of a url-less one would silently
/// exclude that package from the vuln scan). Ties — both or neither
/// carry a url — keep the first seen, matching the manifest append
/// order (CocoaPods → SPM → Carthage → vendored).
///
/// Output is sorted by `id` for deterministic JSON output and for
/// stable diffs across consecutive runs of the same build.
///
/// Truncation: when the deduped set exceeds `max_entries`, drop
/// non-direct entries first (transitive deps are less actionable
/// than direct ones). Among entries with the same `direct` flag,
/// drop by id-ascending order so the truncation is deterministic.
///
/// Returns `(entries, truncated)`. After truncation, parent refs
/// pointing at evicted ids are stripped so consumers never need to
/// handle dangling refs.
pub fn merge_dep_entries(sources: Vec<Vec<DepEntry>>, max_entries: usize) -> (Vec<DepEntry>, bool) {
    // Dedup pass: url-preference, then first-seen. Track insertion
    // order via a parallel Vec<String> of ids so the dedup is
    // observable in tests.
    let mut by_id: HashMap<String, DepEntry> = HashMap::new();
    for source in sources {
        for entry in source {
            match by_id.get_mut(&entry.id) {
                None => {
                    by_id.insert(entry.id.clone(), entry);
                }
                Some(prev) => {
                    // Ids are bare names (Carthage: the repo basename), so two
                    // different remotes can share one. The first stays; make the
                    // dropped one visible instead of silently losing its scan.
                    if let (Some(a), Some(b)) = (&prev.url, &entry.url) {
                        if a != b {
                            tracing::warn!(
                                "ios-deps: dependencies share the id {} but have different urls; keeping the first",
                                entry.id
                            );
                        }
                    }
                    // Field-wise merge. Wholesale-replacing the
                    // existing record (the historic behaviour) loses
                    // first-seen `parents` / `direct` / `version`
                    // from the loser, because the parsers populate
                    // those asymmetrically: CocoaPods walks the PODS
                    // graph and emits `direct: false` +
                    // `parents: [...]` for transitive subspecs; SPM
                    // emits `direct: true` + `parents: []` because a
                    // `Package.resolved` only records resolved pins,
                    // not the dependency graph. If both sources
                    // surface the same id and SPM wins for url-
                    // preference, the CocoaPods graph evidence
                    // would silently disappear.
                    //
                    // Rules:
                    // - When the incoming entry brings a `url` and
                    //   the previous one had none, copy BOTH the url
                    //   and the version onto the existing record.
                    //   The url and the version it ships with belong
                    //   to the SAME source — leaving the previous
                    //   (Podfile-lock) version paired with the SPM
                    //   url would silently advertise a vulnerability
                    //   scan against the wrong version. The version
                    //   only gets overwritten when the incoming
                    //   carries one (so url-without-version doesn't
                    //   wipe a valid prev.version).
                    // - Promote `direct: true` (a true flag from any
                    //   source is authoritative).
                    // - Backfill `version` from incoming when previous
                    //   had none (the url-paired case is the strict
                    //   overwrite above; this is the no-url case).
                    // - Preserve previous `parents` — the more
                    //   reliable graph signal.
                    // A url-bearing entry that is NOT scannable (a branch or
                    // revision pin: url but no ecosystem) must not displace a
                    // scannable one (a CocoaPods release), whose lookup would
                    // be lost.
                    if prev.url.is_none()
                        && entry.url.is_some()
                        && (entry.ecosystem.is_some() || prev.ecosystem.is_none())
                    {
                        prev.url = entry.url;
                        // The ecosystem names how that url is looked
                        // up (cocoapods entry adopting an SPM url must
                        // become `spm`), so it travels with the url.
                        prev.ecosystem = entry.ecosystem;
                        // Url + version travel together — the OSV
                        // ecosystem keys vuln scans off
                        // (url, version). When we adopt the incoming
                        // url, the version must come from the SAME
                        // source. Three sub-cases:
                        //   (a) entry has a version → take it.
                        //   (b) entry has no version AND prev had no
                        //       version → nothing to do.
                        //   (c) entry has no version AND prev HAD a
                        //       version → DROP prev's version. It
                        //       belonged to a different source and
                        //       would advertise the new url against
                        //       a stale, unverified version pin.
                        //       Better to scan against (url, None)
                        //       than (url, wrong-version).
                        if entry.version.is_some() {
                            prev.version = entry.version;
                        } else {
                            prev.version = None;
                        }
                    } else if prev.version.is_none() && entry.version.is_some() {
                        // Only backfill version if the prev record has
                        // no url either — otherwise the resulting
                        // record would have prev's url paired with
                        // entry's version (different sources). The
                        // version that "ships with the url" is the
                        // OSV-keying contract; cross-pairing would
                        // silently scan against the wrong version.
                        // Matching-url case (same upstream from two
                        // sources) is safe and gets the backfill too.
                        let same_origin = match (&prev.url, &entry.url) {
                            (Some(pu), Some(eu)) => pu == eu,
                            (None, None) => true,
                            _ => false,
                        };
                        if same_origin {
                            prev.version = entry.version;
                        }
                    }
                    if entry.direct {
                        prev.direct = true;
                    }
                    if prev.parents.is_empty() && !entry.parents.is_empty() {
                        prev.parents = entry.parents;
                    }
                }
            }
        }
    }
    if by_id.is_empty() {
        return (Vec::new(), false);
    }

    // Sort by id for deterministic output.
    let mut deduped: Vec<DepEntry> = by_id.into_values().collect();
    deduped.sort_by(|a, b| a.id.cmp(&b.id));

    let truncated = deduped.len() > max_entries;
    if truncated {
        // Direct-prefer truncation: keep direct entries first. Stable
        // sort floats direct entries to the front while preserving id-
        // ascending order within each group. Then truncate at the cap.
        deduped.sort_by(|a, b| match (a.direct, b.direct) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => std::cmp::Ordering::Equal, // stable sort preserves id order
        });
        deduped.truncate(max_entries);
        // Re-sort the kept set by id so the final output stays
        // id-ordered regardless of the truncation pass.
        deduped.sort_by(|a, b| a.id.cmp(&b.id));
    }

    // Self-consistency: filter parent refs pointing at evicted ids.
    let kept: HashSet<String> = deduped.iter().map(|e| e.id.clone()).collect();
    for e in deduped.iter_mut() {
        if !e.parents.is_empty() {
            e.parents.retain(|p| kept.contains(p));
        }
    }
    (deduped, truncated)
}

// ─── Orchestrator + CLI dispatch ────────────────────────────────────

/// Top-level orchestrator. Locates each source under `project_root`,
/// parses each, merges, returns the canonical result.
pub fn collect(
    project_root: &Path,
    product_binary: Option<&Path>,
    max_entries: usize,
) -> CollectResult {
    let podfile = find_first_above(project_root, "Podfile.lock");
    // SPM `Package.resolved` discovery has three shapes the iOS
    // toolchain produces:
    //   1. Pure-SPM package: directly at `<root>/Package.resolved`.
    //   2. Xcode-managed (project file): nested under
    //      `<root>/<App>.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved`.
    //   3. Xcode-managed (workspace file): nested under
    //      `<root>/<App>.xcworkspace/xcshareddata/swiftpm/Package.resolved`.
    // `find_first_above` only walks upward joining the relative path
    // to ancestors, so it never finds the nested-in-xcodeproj shape.
    // Probe (2)+(3) via `find_xcode_spm_resolved` before the upward
    // search.
    let package_resolved = find_first_above(project_root, "Package.resolved")
        .or_else(|| find_xcode_spm_resolved(project_root))
        .or_else(|| find_first_above(project_root, "xcshareddata/swiftpm/Package.resolved"));
    let cartfile = find_first_above(project_root, "Cartfile.resolved");

    let pods = podfile
        .as_deref()
        .map(parse_podfile_lock)
        .unwrap_or_default();
    let spm = package_resolved
        .as_deref()
        .map(parse_package_resolved)
        .unwrap_or_default();
    let cart = cartfile
        .as_deref()
        .map(parse_cartfile_resolved)
        .unwrap_or_default();
    let vendored = product_binary
        .map(parse_vendored_frameworks)
        .unwrap_or_default();

    let (entries, truncated) = merge_dep_entries(vec![pods, spm, cart, vendored], max_entries);
    CollectResult {
        entries,
        scope_label: "all".to_string(),
        truncated,
    }
}

pub fn dispatch(cmd: IosDepsCommand) -> anyhow::Result<()> {
    match cmd {
        IosDepsCommand::Collect(args) => {
            let result = collect(
                &args.project_root,
                args.product_binary.as_deref(),
                args.max_entries,
            );
            let json = serde_json::to_string(&result)?;
            println!("{}", json);
            Ok(())
        }
    }
}

// ─── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {

    // ─── sanitize_dep_url ───────────────────────────────────────────

    fn san(s: &str) -> Option<String> {
        sanitize_dep_url(s)
    }

    /// The conformance vectors of `sdk/build-info/dependencies.md` "URL redaction"
    /// (bugsee/specs docs/build-info-contract @ 2468d02, plus the git-host whole-text clarification), verbatim.
    /// `None` = the `url` is omitted.
    #[test]
    fn sanitize_spec_conformance_vectors() {
        let nl = "https://u:p@host/x\n@y";
        let v: &[(&str, Option<&str>)] = &[
            (
                "https://tok@github.com/org/repo.git",
                Some("https://github.com/org/repo.git"),
            ),
            (
                "https://user:pw@host:8443/p/r.git?x=1#f",
                Some("https://host:8443/p/r.git"),
            ),
            ("https://host/p?x=1", Some("https://host/p")),
            (
                "ssh://git@host/org/repo.git",
                Some("ssh://host/org/repo.git"),
            ),
            ("https://host/org/pkg@1.0.git", None),
            ("https://u:p/ss@host/x", None),
            ("https://user:pa#ss@github.com/org/repo.git", None),
            ("https://user:pa/ss#x@github.com/org/repo.git", None),
            ("https://host/p?email=a@b", None),
            ("ssh://user:pa#ss@host", None),
            ("https://host#a@b", None),
            ("https://tok?x@host", None),
            ("https://u:p@host\\x@1.0", None),
            (
                "https://registry.npmjs.org/@babel/core/-/core-7.0.0.tgz",
                None,
            ),
            ("https://user%40corp:pw@host/x", Some("https://host/x")),
            ("https://proxy/https%3A%2F%2Fu%3Ap%40h%2Fx.tgz", None),
            (
                "git@github.com:org/repo.git",
                Some("ssh://github.com/org/repo.git"),
            ),
            ("tok#3n@host.com:org/repo", Some("ssh://host.com/org/repo")),
            (
                "git@host.com:org/repo?token=x",
                Some("ssh://host.com/org/repo"),
            ),
            (
                "example.com:/abs/repo.git",
                Some("ssh://example.com/abs/repo.git"),
            ),
            ("u.x:pw@h/x", Some("h/x")),
            (
                "lib@https://github.com/org/repo.git#commit=abc",
                Some("https://github.com/org/repo.git"),
            ),
            ("git@host://x", Some("host://x")),
            ("git@[::1]:org/repo", Some("[::1]:org/repo")),
            ("u@:path", None),
            ("@h.com:org/repo", Some("h.com:org/repo")),
            ("file:///Users/me/repo", Some("file:///Users/me/repo")),
            (
                "git+file:///Users/me/repo.git",
                Some("git+file:///Users/me/repo.git"),
            ),
            ("file://u:p@host/x", Some("file://host/x")),
            (
                "patch:https%3A%2F%2Fuser%3Apass%40host%2Fx.tgz#./p.patch",
                None,
            ),
            ("file:https%3A%2F%2Fu%3Ap%40host%2Fx.tgz", None),
            ("github:u:p%40host/x", None),
            ("https%3A%2F%2Fuser%3Apass%40host%2Fx.tgz", None),
            ("https://proxy/https%253A%252F%252Fu%253Ap%2540h", None),
            ("tok3n@host/org/repo", Some("host/org/repo")),
            ("user:pass@host/x", Some("host/x")),
            ("u:p@github.com/org/repo", Some("github.com/org/repo")),
            ("c:p@host/x", Some("host/x")),
            ("~tok@host/x", Some("host/x")),
            ("u:p@host\\x", Some("host\\x")),
            ("u:p@host/x?next=http://y", Some("host/x")),
            ("tok3n@host:8080/x", Some("host:8080/x")),
            ("host/org/pkg@1.0", None),
            ("tok#3n@host/org/repo", None),
            ("//u:p@host/x", None),
            ("/\\u:p@host/x", None),
            ("u:p@", None),
            (" https://u:p@host/x ", Some("https://host/x")),
            (nl, None),
            ("github:user:token@host/x", Some("host/x")),
            ("github:tok@org/repo", Some("org/repo")),
            ("exec:u:p@host/x", Some("host/x")),
            ("file:https://u:p@host/x.tgz", None),
            (
                "patch:pkg@https://user:pass@host/x.tgz#./p.patch::version=1",
                None,
            ),
            (
                "patch:pkg@https%3A%2F%2Fuser%3Apass%40host%2Fx.tgz#./p.patch",
                None,
            ),
            ("/work/deps/pkg", Some("/work/deps/pkg")),
            ("./pkg?x=1#y", Some("./pkg")),
            ("~/pkg#f", Some("~/pkg")),
            ("C:/work/pkg", Some("C:/work/pkg")),
            ("github:acme/lib", Some("github:acme/lib")),
            ("file:../pkg", Some("file:../pkg")),
            ("npm:left-pad@1.0.0", Some("npm:left-pad@1.0.0")),
            ("npm:@scope/pkg@1.0.0", Some("npm:@scope/pkg@1.0.0")),
            ("jsr:@std/path@1.0.0", Some("jsr:@std/path@1.0.0")),
            (
                "patch:lodash@npm%3A4.17.21#./.yarn/patches/l.patch::version=4.17.21",
                Some("patch:lodash@npm%3A4.17.21"),
            ),
            ("localhost:8080?t=1", Some("localhost:8080")),
            // git-host shorthands: the no-`@` test runs on the WHOLE text
            ("github:SECRET?@host:8080", None),
            ("gist:abc#x@y", None),
        ];
        assert_eq!(v.len(), 68);
        for (input, want) in v {
            assert_eq!(san(input).as_deref(), *want, "{input:?}");
        }
    }

    #[test]
    fn sanitize_step0_and_step3_edges() {
        // Step 0: control characters (not just edge whitespace) omit the url.
        for raw in [
            "https://h/x\u{b}",
            "https://h/\u{0}x",
            "https://h/x\u{7f}",
            "a\tb",
        ] {
            assert_eq!(san(raw), None, "{raw:?}");
        }
        assert_eq!(
            san("\t\n https://h/x \r\u{c}").as_deref(),
            Some("https://h/x")
        );
        // Non-ASCII is ordinary text.
        assert_eq!(
            san("https://u:p@h\u{f6}st/x").as_deref(),
            Some("https://h\u{f6}st/x")
        );
        // Step 3: empty result, and encoded `@` at any nesting depth, any case.
        assert_eq!(san(""), None);
        assert_eq!(san("   "), None);
        assert_eq!(san("?token=abc"), None);
        for raw in [
            "https://h/x%40y",
            "https://h/x%2540y",
            "https://h/x%25%2540",
            "https://h/x%252540y",
            "https://h/%25%25%25%25%25%25%25%25%25%25%25%25%2540",
        ] {
            assert_eq!(san(raw), None, "{raw}");
        }
        assert_eq!(
            san("https://h/x%41y%25").as_deref(),
            Some("https://h/x%41y%25")
        );
        // Step 2.4: empty or `:`-leading authority is omitted; file is exempt.
        assert_eq!(san("https://:8080/x"), None);
        assert_eq!(san("https://u@/x"), None);
        assert_eq!(san("https://"), None);
        assert_eq!(san("file://").as_deref(), Some("file://"));
        // A later `://` (a query) does not make a URL; an invalid scheme neither.
        assert_eq!(san("host/x?u=http://a").as_deref(), Some("host/x"));
        assert_eq!(
            san("1ht!tp://SECRET@host/x"),
            None // not a scheme -> authority form, `@` after the first slash
        );
    }

    #[test]
    fn sanitize_scp_class_boundaries() {
        // user@ present or a dotted host; port-like / `//` / `@` paths are not scp.
        assert_eq!(san("host:org/repo").as_deref(), Some("host:org/repo"));
        assert_eq!(
            san("u@host:org/repo").as_deref(),
            Some("ssh://host/org/repo")
        );
        assert_eq!(san("a.b:org/repo").as_deref(), Some("ssh://a.b/org/repo"));
        assert_eq!(san("u@host:8080").as_deref(), Some("host:8080"));
        assert_eq!(san("u@host:8080/x").as_deref(), Some("host:8080/x"));
        // `?`/`#` cut applies to the path only.
        assert_eq!(san("u@host:org/r#f").as_deref(), Some("ssh://host/org/r"));
        assert_eq!(san("u@host:/abs?q=1").as_deref(), Some("ssh://host/abs"));
        // password in the user part is not scp: authority form strips it.
        assert_eq!(san("u:SECRET@host:org/r").as_deref(), Some("host:org/r"));
    }

    #[test]
    fn sanitize_never_leaks() {
        // Whatever the class, a secret never survives in the output.
        for raw in [
            "https://user:SECRET@h/x?k=SECRET#SECRET",
            "SECRET@host:o/r",
            "u:SECRET@host:org/r",
            "https://u:SE/CRET@h/x",
            "https://us/ER@h/x",
            "https://user/name:SECRET@h/x",
            "user:SE/CRET@host:o/r",
            "ssh://git:SE/CRET@h/o/r",
            "https://host/x?email=a@b.com&token=SECRET",
            "https://host/x#a@b&token=SECRET",
            "https://SE?CRET@h/x",
            "https://user:12?SECRET@h/x",
            "https://user:SE#CRET@h/x",
            "https://u:SE/CR#ET@github.com/o/r.git",
            "https://git:S/ECRET#@host/x",
            "u:SE/CR?ET@host:o/r",
            "u:SECRET\\ss@host:org/repo.git",
            "tok-SECRET@host/x\\y",
            "SECRET@host\\x",
            "~user:SECRET@host/x",
            "//u:SECRET@host/x",
            "/\\u:SECRET@host/x",
            "\u{fc}:SECRET@h\u{f6}st/x",
            "u:SECRET@h.com:org/repo",
        ] {
            if let Some(out) = san(raw) {
                assert!(
                    !out.contains("SECRET") && !out.contains("CRET"),
                    "{raw} -> {out}"
                );
            }
        }
    }

    #[test]
    fn local_paths_are_cut_only_and_stay_distinct() {
        for (raw, want) in [
            ("/Users/me/lib@v2/Foo", "/Users/me/lib@v2/Foo"),
            ("/Users/me/other@v2/Foo", "/Users/me/other@v2/Foo"),
            ("./a@b/c?x=1#f", "./a@b/c"),
            ("../a@b", "../a@b"),
            (".\\a@b", ".\\a@b"),
            ("..\\a@b", "..\\a@b"),
            ("~/a@b", "~/a@b"),
            ("~", "~"),
            ("/", "/"),
            ("C:/a@b/c", "C:/a@b/c"),
            ("C:\\a@b\\c", "C:\\a@b\\c"),
            ("/x/y?token=SECRET", "/x/y"),
        ] {
            assert_eq!(san(raw).as_deref(), Some(want), "{raw}");
        }
        assert_ne!(san("/Users/me/lib@v2/Foo"), san("/Users/me/other@v2/Foo"));
    }

    #[test]
    fn cartfile_git_url_name_is_sanitised() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("Cartfile.resolved");
        std::fs::write(
            &p,
            "git \"user%3ASECRET%40host/repo\" \"8.1\"\ngit \"host/repo%40archive\" \"8.2\"\ngit \"/Users/me/lib@v2/Foo?token=SECRET\" \"8.0\"\ngit \"/Users/me/other@v2/Foo\" \"8.0\"\ngit \"https://host/org/pkg@1.0.git\" \"9.0\"\ngit \"github.com:org/q.git\" \"7.0\"\ngit \"github.com:org/q.git?token=x\" \"7.0\"\ngit \"https://h/x#a@b\" \"4.0\"\ngit \"https://user:SECRET@\" \"6.0\"\ngit \"https://user:SE#CRET@h/x\" \"6.0\"\ngit \"https://user:12?SECRET@h/x\" \"6.0\"\ngit \"SE?CRET@host:o/r\" \"6.0\"\ngit \"host:org/r.git?private_token=SECRET\" \"5.0\"\ngit \"user:tok@host:org/scp.git\" \"3.0\"\ngit \"https://user:tok@host/org/repo.git?t=1\" \"1.0\"\nbinary \"https://tok@host/x.json\" \"2.0\"\n",
        )
        .unwrap();
        let e = parse_cartfile_resolved(&p);
        // ambiguous values are dropped whole; names are basenames;
        // scp / specifier / authority forms follow the spec classes
        let names: Vec<_> = e.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            ["Foo", "Foo", "q", "q", "r", "r", "scp", "repo", "x.json"]
        );
        assert!(e
            .iter()
            .all(|d| !d.id.contains("tok") && !d.id.contains("SECRET")));
        // The redacted url (not the name) carries the remote origin; local paths never emit one.
        let urls: Vec<_> = e.iter().map(|d| d.url.as_deref()).collect();
        assert_eq!(
            urls,
            [
                None,
                None,
                Some("ssh://github.com/org/q.git"),
                Some("ssh://github.com/org/q.git"),
                Some("ssh://host/o/r"),
                None,
                None,
                Some("https://host/org/repo.git"),
                None
            ]
        );
    }

    fn cartfile(body: &str) -> Vec<DepEntry> {
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(tmp.path(), "Cartfile.resolved", body);
        parse_cartfile_resolved(&path)
    }

    fn by_name<'a>(e: &'a [DepEntry], name: &str) -> &'a DepEntry {
        e.iter()
            .find(|d| d.name == name)
            .unwrap_or_else(|| panic!("no entry {name}"))
    }

    #[test]
    fn cartfile_name_is_the_basename_like_the_python_agent() {
        let e = cartfile(
            "git \"https://example.com/org/private.git\" \"1.0\"\n\
             git \"https://example.com/org/noext\" \"1.1\"\n\
             git \"https://example.com/org/trail.git/\" \"1.2\"\n\
             git \"git@host.com:org/scp.git\" \"1.3\"\n\
             git \"/Users/me/Local.git\" \"1.4\"\n\
             binary \"https://example.com/MyBin.json\" \"2.0\"\n\
             binary \"https://example.com/Spec.git\" \"2.1\"\n\
             github \"https://ghe.example.com/team/Internal.git\" \"3.0\"\n\
             github \"ReactiveCocoa/ReactiveCocoa\" \"v2\"\n",
        );
        let ids: Vec<_> = e.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "library::private",
                "library::noext",
                "library::trail",
                "library::scp",
                "library::Local",
                "library::MyBin.json",
                "library::Spec.git", // binary: no `.git` stripping
                // agent: a github full URL takes the last segment WITHOUT stripping `.git`
                "library::Internal.git",
                "library::ReactiveCocoa/ReactiveCocoa",
            ]
        );
    }

    #[test]
    fn cartfile_url_and_ecosystem_follow_the_agent_and_the_spec() {
        let e = cartfile(
            "git \"https://u:tok@example.com/org/private.git?t=1\" \"1.0\"\n\
             git \"/Users/alice/Local\" \"1.1\"\n\
             git \"file:///Users/alice/Fork.git\" \"1.2\"\n\
             github \"file:///Users/alice/Repo\" \"1.3\"\n\
             github \"ReactiveCocoa/ReactiveCocoa\" \"v2\"\n\
             binary \"https://example.com/MyBin.json\" \"2.0\"\n",
        );
        let p = by_name(&e, "private");
        assert_eq!(
            p.url.as_deref(),
            Some("https://example.com/org/private.git")
        );
        assert_eq!(p.ecosystem.as_deref(), Some("spm"));
        for n in ["Local", "Fork", "Repo", "MyBin.json"] {
            let d = by_name(&e, n);
            assert!(d.url.is_none() && d.ecosystem.is_none(), "{n}");
        }
        let r = by_name(&e, "ReactiveCocoa/ReactiveCocoa");
        assert_eq!(
            r.url.as_deref(),
            Some("https://github.com/ReactiveCocoa/ReactiveCocoa")
        );
        assert_eq!(r.ecosystem.as_deref(), Some("spm"));
    }

    #[test]
    fn cartfile_entry_without_a_derivable_name_is_dropped() {
        let e = cartfile(
            "git \"https://h/o/.git\" \"1\"\ngit \"/\" \"1\"\ngit \".git\" \"1\"\n\
             git \"https://h/o/ok.git\" \"1\"\n",
        );
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].id, "library::ok");
    }

    #[test]
    fn id_collision_needs_a_different_location_for_a_seen_id() {
        let mut seen = HashMap::new();
        assert!(!is_id_collision(&mut seen, "library::Kit", "/a/Kit"));
        assert!(!is_id_collision(&mut seen, "library::Kit", "/a/Kit")); // same repo twice
        assert!(is_id_collision(&mut seen, "library::Kit", "/b/Kit"));
        assert!(!is_id_collision(&mut seen, "library::Other", "/b/Other"));
    }

    #[test]
    fn same_basename_different_remotes_keep_the_first_after_merge() {
        let e = cartfile(
            "git \"https://a.com/x/Kit.git\" \"1\"\ngit \"https://b.com/y/Kit.git\" \"2\"\n",
        );
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].id, e[1].id);
        let (m, _) = merge_dep_entries(vec![e], 100);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].url.as_deref(), Some("https://a.com/x/Kit.git"));
        assert_eq!(m[0].version.as_deref(), Some("1"));
    }

    #[test]
    fn cartfile_unknown_kind_is_skipped_like_the_agent() {
        let e =
            cartfile("hg \"https://example.com/x\" \"1\"\ngit \"https://example.com/y\" \"1\"\n");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].name, "y");
    }

    #[test]
    fn package_resolved_url_is_sanitised() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("Package.resolved");
        std::fs::write(
            &p,
            r#"{"version":2,"pins":[
              {"identity":"a","location":"https://user:tok@github.com/o/a.git?t=1#f","state":{"version":"1.0.0"}},
              {"identity":"b","location":"git@github.com:o/b.git","state":{"version":"1.0.0"}}]}"#,
        )
        .unwrap();
        let entries = parse_package_resolved(&p);
        let by: std::collections::HashMap<_, _> =
            entries.iter().map(|e| (e.name.as_str(), e)).collect();
        assert_eq!(by["a"].url.as_deref(), Some("https://github.com/o/a.git"));
        assert_eq!(by["b"].url.as_deref(), Some("ssh://github.com/o/b.git"));
    }

    #[test]
    fn package_resolved_v1_repository_url_is_sanitised() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("Package.resolved");
        std::fs::write(
            &p,
            r#"{"version":1,"object":{"pins":[
              {"package":"a","repositoryURL":"https://tok@github.com/o/a.git","state":{"version":"1.0.0"}}]}}"#,
        )
        .unwrap();
        let entries = parse_package_resolved(&p);
        assert_eq!(
            entries[0].url.as_deref(),
            Some("https://github.com/o/a.git")
        );
    }

    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn write_fixture(dir: &Path, name: &str, contents: &str) -> PathBuf {
        let p = dir.join(name);
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(contents.as_bytes()).unwrap();
        p
    }

    // ── make_dep_id ────────────────────────────────────────────────

    #[test]
    fn make_dep_id_pinned_format() {
        // `<type>:<group>:<name>` — single colons. Empty group
        // yields the `<type>::<name>` form by coincidence.
        assert_eq!(make_dep_id("library", "", "Foo"), "library::Foo");
        assert_eq!(
            make_dep_id("file", "", "Bar.framework"),
            "file::Bar.framework"
        );
    }

    // ── Podfile.lock ───────────────────────────────────────────────

    const PODFILE_BRAINTREE: &str = "PODS:\n\
        \x20\x20- Braintree (5.26.0):\n\
        \x20\x20\x20\x20- Braintree/Card (= 5.26.0)\n\
        \x20\x20\x20\x20- Braintree/Core (= 5.26.0)\n\
        \x20\x20- Braintree/Card (5.26.0):\n\
        \x20\x20\x20\x20- Braintree/Core\n\
        \x20\x20- Braintree/Core (5.26.0)\n\
        \x20\x20- SocketRocket (0.7.1)\n\
        \n\
        DEPENDENCIES:\n\
        \x20\x20- Braintree\n\
        \x20\x20- SocketRocket (~> 0.7.0)\n\
        \n\
        SPEC CHECKSUMS:\n\
        \x20\x20Braintree: deadbeef0123456789abcdef\n\
        \x20\x20SocketRocket: feedface0123456789abcdef\n";

    #[test]
    fn podfile_lock_top_level_and_versions() {
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(tmp.path(), "Podfile.lock", PODFILE_BRAINTREE);
        let entries = parse_podfile_lock(&path);
        let by_name: HashMap<&str, &DepEntry> =
            entries.iter().map(|e| (e.name.as_str(), e)).collect();
        assert_eq!(by_name["Braintree"].version.as_deref(), Some("5.26.0"));
        assert_eq!(by_name["SocketRocket"].version.as_deref(), Some("0.7.1"));
        assert!(by_name.contains_key("Braintree/Card"));
    }

    #[test]
    fn podfile_lock_direct_flag() {
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(tmp.path(), "Podfile.lock", PODFILE_BRAINTREE);
        let entries = parse_podfile_lock(&path);
        let by_name: HashMap<&str, &DepEntry> =
            entries.iter().map(|e| (e.name.as_str(), e)).collect();
        // Braintree + SocketRocket are listed in DEPENDENCIES.
        assert!(by_name["Braintree"].direct);
        assert!(by_name["SocketRocket"].direct);
        // Subspecs pulled in transitively via the umbrella are
        // NOT direct.
        assert!(!by_name["Braintree/Card"].direct);
        assert!(!by_name["Braintree/Core"].direct);
    }

    #[test]
    fn podfile_lock_parent_edges() {
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(tmp.path(), "Podfile.lock", PODFILE_BRAINTREE);
        let entries = parse_podfile_lock(&path);
        let by_name: HashMap<&str, &DepEntry> =
            entries.iter().map(|e| (e.name.as_str(), e)).collect();
        // Braintree/Card listed as child of Braintree.
        let card_parents = &by_name["Braintree/Card"].parents;
        assert!(card_parents.contains(&make_dep_id("library", "", "Braintree")));
        // Braintree/Core listed as child of BOTH Braintree AND
        // Braintree/Card.
        let core_parents = &by_name["Braintree/Core"].parents;
        assert!(core_parents.contains(&make_dep_id("library", "", "Braintree")));
        assert!(core_parents.contains(&make_dep_id("library", "", "Braintree/Card")));
        // SocketRocket has no parents (not a child of anyone).
        assert!(by_name["SocketRocket"].parents.is_empty());
    }

    // ── Package.resolved ───────────────────────────────────────────

    #[test]
    fn package_resolved_xcode_legacy_shape() {
        let body = r#"{
            "object": {
                "pins": [
                    {
                        "package": "Alamofire",
                        "repositoryURL": "https://github.com/Alamofire/Alamofire.git",
                        "state": {"version": "5.8.1"}
                    },
                    {
                        "package": "swift-collections",
                        "state": {"revision": "abc123def456"}
                    }
                ]
            },
            "version": 1
        }"#;
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(tmp.path(), "Package.resolved", body);
        let entries = parse_package_resolved(&path);
        let by_name: HashMap<&str, &DepEntry> =
            entries.iter().map(|e| (e.name.as_str(), e)).collect();
        assert_eq!(by_name["Alamofire"].version.as_deref(), Some("5.8.1"));
        assert_eq!(
            by_name["swift-collections"].version.as_deref(),
            Some("abc123def456")
        );
        // All SPM pins are direct=true.
        assert!(entries.iter().all(|e| e.direct));
        // v1 carries the url under `repositoryURL` — populate `url`
        // from it. A regression that read only the v2 `location`
        // field would miss vuln-scan keys for every Xcode-managed
        // SPM project.
        assert_eq!(
            by_name["Alamofire"].url.as_deref(),
            Some("https://github.com/Alamofire/Alamofire.git"),
        );
        // No URL on the revision-locked pin → None.
        assert_eq!(by_name["swift-collections"].url, None);
    }

    #[test]
    fn package_resolved_v2_uses_location_for_url() {
        // SPM CLI v2 carries the url under `location`. The url is
        // load-bearing for OSV vuln scanning, so a regression that
        // dropped the field would silently lose vuln coverage on
        // every SPM project using the new format.
        let body = r#"{
            "pins": [
                {
                    "identity": "alamofire",
                    "kind": "remoteSourceControl",
                    "location": "https://github.com/Alamofire/Alamofire.git",
                    "state": {"version": "5.8.1"}
                }
            ],
            "version": 2
        }"#;
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(tmp.path(), "Package.resolved", body);
        let entries = parse_package_resolved(&path);
        assert_eq!(
            entries[0].url.as_deref(),
            Some("https://github.com/Alamofire/Alamofire.git"),
        );
    }

    #[test]
    fn package_resolved_v2_prefers_identity_over_package() {
        let body = r#"{
            "pins": [
                {
                    "identity": "alamofire",
                    "package": "Alamofire",
                    "kind": "remoteSourceControl",
                    "state": {"version": "5.8.1"}
                }
            ],
            "version": 2
        }"#;
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(tmp.path(), "Package.resolved", body);
        let entries = parse_package_resolved(&path);
        // identity (lowercased) wins over package (capitalised).
        assert_eq!(entries[0].name, "alamofire");
    }

    #[test]
    fn package_resolved_state_prefers_version_over_revision() {
        let body = r#"{
            "pins": [
                {
                    "identity": "alamofire",
                    "state": {
                        "version":  "5.8.1",
                        "revision": "f455c2975872ccd2d9c81594c658af65716e9b9a"
                    }
                }
            ],
            "version": 2
        }"#;
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(tmp.path(), "Package.resolved", body);
        let entries = parse_package_resolved(&path);
        // version wins — same precedence the Python implementation
        // pins. A regression that picked revision would replace the
        // tagged "5.8.1" with a 40-char SHA on every tagged pin.
        assert_eq!(entries[0].version.as_deref(), Some("5.8.1"));
    }

    // ── Cartfile.resolved ──────────────────────────────────────────

    #[test]
    fn cartfile_resolved_basic() {
        let body = "\
            github \"ReactiveCocoa/ReactiveCocoa\" \"v2.3.1\"\n\
            git \"https://example.com/private.git\" \"1.0.0\"\n\
            binary \"https://example.com/MyBin.json\" \"1.0.0\"\n\
            # comment line — must be skipped\n";
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(tmp.path(), "Cartfile.resolved", body);
        let entries = parse_cartfile_resolved(&path);
        assert_eq!(entries.len(), 3);
        let names: HashMap<&str, &str> = entries
            .iter()
            .map(|e| (e.name.as_str(), e.version.as_deref().unwrap_or("")))
            .collect();
        assert_eq!(names["ReactiveCocoa/ReactiveCocoa"], "v2.3.1");
        assert_eq!(names["private"], "1.0.0");
        assert_eq!(names["MyBin.json"], "1.0.0");
        // All Carthage entries direct.
        assert!(entries.iter().all(|e| e.direct));
    }

    // ── Merger ─────────────────────────────────────────────────────

    fn dummy_entry(name: &str) -> DepEntry {
        DepEntry {
            id: make_dep_id("library", "", name),
            group: String::new(),
            name: name.to_string(),
            version: Some("1.0".to_string()),
            direct: true,
            scope: None,
            type_: "library".to_string(),
            parents: Vec::new(),
            url: None,
            ecosystem: None,
        }
    }

    fn dummy_entry_with_url(name: &str, url: &str) -> DepEntry {
        let mut e = dummy_entry(name);
        e.url = Some(url.to_string());
        e
    }

    fn dummy_transitive(name: &str) -> DepEntry {
        let mut e = dummy_entry(name);
        e.direct = false;
        e
    }

    #[test]
    fn merger_dedup_first_source_wins_when_no_url_advantage() {
        // When neither colliding entry has a url, dedup falls through
        // to first-seen — matches the legacy first-source-wins
        // contract the fastlane Python tests have pinned.
        let mut first = dummy_entry("A");
        first.version = Some("from-cocoapods".to_string());
        let mut second = dummy_entry("A");
        second.version = Some("from-spm".to_string());
        let (out, truncated) = merge_dep_entries(
            vec![
                vec![first, dummy_entry("B")],
                vec![second, dummy_entry("C")],
            ],
            DEPENDENCIES_MAX_COUNT,
        );
        assert_eq!(out.len(), 3);
        let kept_a = out.iter().find(|e| e.name == "A").unwrap();
        // First source's A survives.
        assert_eq!(kept_a.version.as_deref(), Some("from-cocoapods"));
        assert!(!truncated);
    }

    #[test]
    fn merger_dedup_url_preference_wins_over_first_source() {
        // Cross-manager case the SDK relies on: same package surfaces
        // via CocoaPods (no url) AND SPM (with url). The SPM entry
        // MUST win because OSV vulnerability lookups key off the
        // url; dropping it would silently exclude this package from
        // every vuln scan.
        let cocoapods_a = dummy_entry("A"); // no url
        let spm_a = dummy_entry_with_url("A", "https://github.com/example/A.git");
        let (out, _) =
            merge_dep_entries(vec![vec![cocoapods_a], vec![spm_a]], DEPENDENCIES_MAX_COUNT);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].url.as_deref(),
            Some("https://github.com/example/A.git"),
        );
    }

    #[test]
    fn merger_dedup_both_with_url_first_wins() {
        // Edge case: both colliding entries have a url. First-seen
        // wins (no preference reason to replace).
        let first = dummy_entry_with_url("A", "https://first.example/A");
        let second = dummy_entry_with_url("A", "https://second.example/A");
        let (out, _) = merge_dep_entries(vec![vec![first], vec![second]], DEPENDENCIES_MAX_COUNT);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].url.as_deref(), Some("https://first.example/A"));
    }

    #[test]
    fn merger_url_preference_preserves_parents_and_demoted_direct_flag() {
        // The bite the field-wise merge fix closes. A CocoaPods
        // subspec (`Braintree/Core`) is a transitive dep — the
        // parser emits `direct: false` + `parents: ["library::Braintree"]`,
        // and no url. The same package surfaces via SPM as a
        // resolved pin — the parser emits `direct: true` (SPM
        // doesn't model transitivity) + `parents: []` + a url.
        //
        // Pre-fix wholesale-replacement would wipe the CocoaPods
        // graph evidence: kept entry would have `parents: []`. The
        // dashboard would render `Braintree/Core` as orphaned /
        // direct even though the lockfile clearly shows it's a
        // child of `Braintree`.
        //
        // Post-fix the previous entry's `parents` survive; the url
        // is grafted on; `direct` is OR-merged so an SPM-direct +
        // CocoaPods-transitive package ends up direct=true (it IS
        // directly reachable via SPM).
        let braintree_umbrella = dummy_entry("Braintree");
        let mut cocoapods_subspec = dummy_transitive("Braintree/Core");
        cocoapods_subspec.parents = vec![make_dep_id("library", "", "Braintree")];
        let spm_entry = dummy_entry_with_url(
            "Braintree/Core",
            "https://github.com/braintree/braintree_ios.git",
        );
        let (out, _) = merge_dep_entries(
            vec![vec![braintree_umbrella, cocoapods_subspec], vec![spm_entry]],
            DEPENDENCIES_MAX_COUNT,
        );
        let core = out
            .iter()
            .find(|e| e.name == "Braintree/Core")
            .expect("Core kept");
        assert_eq!(
            core.url.as_deref(),
            Some("https://github.com/braintree/braintree_ios.git"),
        );
        // Parents from CocoaPods survive. The parent edge is the
        // load-bearing graph signal — without it, reachability
        // analysis on the worker side breaks.
        assert_eq!(
            core.parents,
            vec![make_dep_id("library", "", "Braintree")],
            "CocoaPods parent edge must survive url-preference replacement",
        );
        // `direct` is OR-merged. CocoaPods said false (transitive),
        // SPM said true (resolved pin) → result is true.
        assert!(core.direct, "direct must OR-merge to true");
    }

    #[test]
    fn merger_url_preference_does_not_demote_direct_when_both_transitive() {
        // Reverse asymmetry: SPM-style first (direct=true), then a
        // CocoaPods transitive (direct=false) bringing parents. We
        // should pick up the parents but NOT demote direct from
        // true → false. (`direct: true` is monotonic — once any
        // source reaches the package directly, it stays direct.)
        let umbrella = dummy_entry("Umbrella");
        let spm_first = dummy_entry_with_url("Pkg", "https://example.com/pkg.git");
        let mut cocoapods_subspec = dummy_transitive("Pkg");
        cocoapods_subspec.parents = vec![make_dep_id("library", "", "Umbrella")];
        let (out, _) = merge_dep_entries(
            vec![vec![spm_first], vec![umbrella, cocoapods_subspec]],
            DEPENDENCIES_MAX_COUNT,
        );
        let pkg = out.iter().find(|e| e.name == "Pkg").expect("Pkg kept");
        assert!(pkg.direct, "first-source direct=true must not be demoted");
        // Empty previous parents → backfilled from incoming.
        assert_eq!(
            pkg.parents,
            vec![make_dep_id("library", "", "Umbrella")],
            "empty parents must be backfilled from incoming source",
        );
    }

    #[test]
    fn merger_url_preference_fills_in_missing_version() {
        // SPM emits `version: Some(...)` from `state.version`;
        // vendored-frameworks emit `version: None`. If a package
        // surfaces first as a vendored framework (no version, no
        // url) and later via SPM (with both), the merger should
        // accept SPM's version onto the existing record.
        let mut vendored = dummy_entry("Foo");
        vendored.version = None;
        let mut spm = dummy_entry_with_url("Foo", "https://example.com/foo.git");
        spm.version = Some("2.0".to_string());
        let (out, _) = merge_dep_entries(vec![vec![vendored], vec![spm]], DEPENDENCIES_MAX_COUNT);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].version.as_deref(), Some("2.0"));
        assert_eq!(out[0].url.as_deref(), Some("https://example.com/foo.git"),);
    }

    #[test]
    fn merger_url_and_version_travel_together_on_replacement() {
        // The original bug (review finding #13): a CocoaPods entry
        // carrying a stale Podfile.lock version `1.0` and no url
        // collides with an SPM entry carrying `2.0` PLUS the
        // upstream url. Pre-fix the merger took the url but kept
        // the stale `1.0` version, silently advertising vuln scans
        // against the wrong version. Post-fix: when url is promoted,
        // the version comes with it. Without this regression pin
        // the bug could trivially resurface — every other merger
        // test uses entries where prev.version == entry.version.
        let mut cocoapods = dummy_entry("Alamofire");
        cocoapods.version = Some("1.0".to_string());
        let mut spm =
            dummy_entry_with_url("Alamofire", "https://github.com/Alamofire/Alamofire.git");
        spm.version = Some("2.0".to_string());
        let (out, _) = merge_dep_entries(vec![vec![cocoapods], vec![spm]], DEPENDENCIES_MAX_COUNT);
        assert_eq!(out.len(), 1);
        // Both fields took the incoming source's value — they belong
        // to the same package release.
        assert_eq!(
            out[0].url.as_deref(),
            Some("https://github.com/Alamofire/Alamofire.git"),
            "url must come from the SPM source",
        );
        assert_eq!(
            out[0].version.as_deref(),
            Some("2.0"),
            "version must come from the SPM source — NOT stay at the \
             stale CocoaPods value, which would scan the wrong version \
             against OSV",
        );
    }

    #[test]
    fn merger_url_promotion_drops_stale_version_when_incoming_has_none() {
        // Asymmetric case: prev = CocoaPods (version="1.0", url=None)
        // collides with entry = SPM (url=Some, version=None — happens
        // when state is malformed or has only `branch:`/`revision:`).
        // Pre-fix: prev kept its stale "1.0" version paired with
        // SPM's url → OSV scan keyed on (spm_url, "1.0") which would
        // resolve to the wrong package release. Post-fix: when url
        // is promoted but the incoming lacks a version, prev.version
        // is DROPPED to None — better to scan against (url, None)
        // than (url, wrong-version).
        let mut cocoapods = dummy_entry("Alamofire");
        cocoapods.version = Some("1.0".to_string());
        let mut spm =
            dummy_entry_with_url("Alamofire", "https://github.com/Alamofire/Alamofire.git");
        spm.version = None;
        let (out, _) = merge_dep_entries(vec![vec![cocoapods], vec![spm]], DEPENDENCIES_MAX_COUNT);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].url.as_deref(),
            Some("https://github.com/Alamofire/Alamofire.git"),
        );
        assert_eq!(
            out[0].version, None,
            "stale CocoaPods version must be dropped when paired with \
             a different-source url",
        );
    }

    #[test]
    fn merger_url_promotion_drops_version_while_preserving_parents_and_direct_false() {
        // Variant of the cross-source test above, but with the
        // CocoaPods side carrying transitive-graph info (direct=false,
        // parents=[umbrella]). The url-promotion branch must:
        //   - drop prev.version (stale)
        //   - take entry.url
        //   - preserve prev.parents (CocoaPods has the graph signal)
        //   - leave prev.direct=false because entry.direct=true
        //     would promote it (OR-merge rule from earlier fixes,
        //     unchanged) — but only if entry actually says direct=true.
        // dummy_entry_with_url defaults to direct=true, so we
        // expect the OR-merge to flip direct to true. The parents
        // and version-drop pins are the load-bearing ones here.
        let umbrella = dummy_entry("Braintree");
        let mut cocoapods_subspec = dummy_transitive("Braintree/Core");
        cocoapods_subspec.version = Some("5.26.0".to_string());
        cocoapods_subspec.parents = vec![make_dep_id("library", "", "Braintree")];
        let mut spm = dummy_entry_with_url(
            "Braintree/Core",
            "https://github.com/braintree/braintree_ios.git",
        );
        spm.version = None;
        let (out, _) = merge_dep_entries(
            vec![vec![umbrella, cocoapods_subspec], vec![spm]],
            DEPENDENCIES_MAX_COUNT,
        );
        let core = out
            .iter()
            .find(|e| e.name == "Braintree/Core")
            .expect("Core kept");
        // url comes from SPM.
        assert_eq!(
            core.url.as_deref(),
            Some("https://github.com/braintree/braintree_ios.git"),
        );
        // version DROPPED — was stale CocoaPods "5.26.0" paired with
        // a different-source url.
        assert_eq!(
            core.version, None,
            "stale CocoaPods version must be dropped on cross-source \
             url promotion regardless of graph context",
        );
        // parents preserved — load-bearing for reachability analysis.
        assert_eq!(
            core.parents,
            vec![make_dep_id("library", "", "Braintree")],
            "CocoaPods parent edges must survive url promotion",
        );
        // direct OR-merged: prev had false (transitive), entry has
        // true (dummy_entry_with_url default) → result is true.
        assert!(
            core.direct,
            "direct must OR-merge to true when entry brings direct=true",
        );
    }

    #[test]
    fn merger_dedup_url_bearing_entry_does_not_get_overwritten_by_url_less() {
        // Opposite order from the cross-manager case: SPM first,
        // CocoaPods second. The url-bearing entry MUST remain — a
        // regression that flipped the comparison would lose the
        // url every time the manifest order put SPM first.
        let spm_a = dummy_entry_with_url("A", "https://github.com/example/A.git");
        let cocoapods_a = dummy_entry("A"); // no url
        let (out, _) =
            merge_dep_entries(vec![vec![spm_a], vec![cocoapods_a]], DEPENDENCIES_MAX_COUNT);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].url.as_deref(),
            Some("https://github.com/example/A.git"),
        );
    }

    #[test]
    fn merger_output_is_sorted_by_id_ascending() {
        // The output ordering pins determinism — consecutive runs
        // of the same build MUST produce identical diffs, so the
        // dashboard's deps diff view doesn't show false noise. Pin
        // ascending-id sort.
        let entries = vec![vec![
            dummy_entry("Zebra"),
            dummy_entry("Apple"),
            dummy_entry("Mango"),
        ]];
        let (out, _) = merge_dep_entries(entries, DEPENDENCIES_MAX_COUNT);
        let names: Vec<&str> = out.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["Apple", "Mango", "Zebra"]);
    }

    #[test]
    fn merger_truncation_prefers_direct_entries() {
        // Cap exceeded. The truncation strategy floats `direct: true`
        // entries to the kept set first — users care more about
        // their direct deps than transitive ones, and dropping a
        // direct entry from the vuln scan is more impactful.
        let mut entries = Vec::new();
        // 3 direct entries.
        for i in 0..3 {
            entries.push(dummy_entry(&format!("D{}", i)));
        }
        // 7 transitive entries.
        for i in 0..7 {
            entries.push(dummy_transitive(&format!("T{}", i)));
        }
        let (out, truncated) = merge_dep_entries(vec![entries], 5);
        assert!(truncated);
        assert_eq!(out.len(), 5);
        // All 3 direct entries must be in the kept set; the
        // remaining 2 slots are transitive.
        let kept_names: HashSet<&str> = out.iter().map(|e| e.name.as_str()).collect();
        for i in 0..3 {
            let n = format!("D{}", i);
            assert!(
                kept_names.contains(n.as_str()),
                "direct entry D{} must survive truncation, but didn't",
                i,
            );
        }
        // Pin direct-count to catch a regression that lost the
        // direct-prefer behaviour.
        let direct_count = out.iter().filter(|e| e.direct).count();
        assert_eq!(direct_count, 3);
    }

    #[test]
    fn merger_truncation_keeps_transitive_consistently_within_id_order() {
        // W17 pin: when the cap drops transitive entries, the kept
        // transitive set must be the LOWEST-id-ascending subset of
        // the input transitives — NOT a "random" subset that varies
        // across runs. A regression that fell back to HashMap-iteration
        // order for the leftover slots would still pass
        // `merger_truncation_prefers_direct_entries` (it only checks
        // that direct survives) but break here.
        let mut entries = Vec::new();
        // 1 direct + 6 transitive, capped at 4 → keep direct + 3
        // transitive (the 3 with the lowest ids: B, D, F).
        entries.push(dummy_entry("A")); // direct
        for name in ["F", "B", "H", "D", "J", "L"] {
            entries.push(dummy_transitive(name));
        }
        let (out, truncated) = merge_dep_entries(vec![entries], 4);
        assert!(truncated);
        assert_eq!(out.len(), 4);
        // After truncation the kept entries are re-sorted by id;
        // direct A + transitive B, D, F in ascending order.
        let names: Vec<&str> = out.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["A", "B", "D", "F"]);
        // Pin direct flags so a future regression can't silently
        // promote a transitive into the direct count.
        assert!(out.iter().find(|e| e.name == "A").unwrap().direct);
        for n in ["B", "D", "F"] {
            assert!(
                !out.iter().find(|e| e.name == n).unwrap().direct,
                "{} should remain transitive after truncation",
                n,
            );
        }
    }

    #[test]
    fn merger_truncated_output_still_id_sorted() {
        // After truncation, the final output must still be id-
        // sorted. A regression that skipped the post-truncation
        // re-sort would surface as a non-deterministic order in
        // the kept set — caught here.
        let entries = vec![
            dummy_entry("Zebra"),
            dummy_entry("Apple"),
            dummy_entry("Mango"),
            dummy_entry("Banana"),
        ];
        let (out, truncated) = merge_dep_entries(vec![entries], 2);
        assert!(truncated);
        assert_eq!(out.len(), 2);
        // First two by id-ascending = Apple, Banana.
        let names: Vec<&str> = out.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["Apple", "Banana"]);
    }

    #[test]
    fn merger_truncation_strips_dangling_parent_refs_in_kept_set() {
        // Self-consistency: when a child entry survives truncation
        // but its parent was evicted, the dangling parent id MUST
        // be stripped from the child's parents list.
        let mut child = dummy_entry("Child");
        child.parents = vec![make_dep_id("library", "", "Evicted")];
        // No "Evicted" entry in the source — simulates the
        // post-truncation dangling-ref case directly.
        let (out, _) = merge_dep_entries(vec![vec![child]], DEPENDENCIES_MAX_COUNT);
        assert_eq!(out[0].parents, Vec::<String>::new());
    }

    #[test]
    fn merger_truncates_at_cap() {
        let mut big = Vec::new();
        for i in 0..(DEPENDENCIES_MAX_COUNT + 50) {
            big.push(dummy_entry(&format!("p{}", i)));
        }
        let (out, truncated) = merge_dep_entries(vec![big], DEPENDENCIES_MAX_COUNT);
        assert_eq!(out.len(), DEPENDENCIES_MAX_COUNT);
        assert!(truncated);
    }

    #[test]
    fn merger_filters_dangling_parent_refs() {
        // Child entry has a parent ref pointing at an evicted
        // (never present) entry. After merge, the dangling ref
        // must be filtered.
        let evicted_id = make_dep_id("library", "", "PARENT");
        let mut child = dummy_entry("CHILD");
        child.parents = vec![evicted_id];
        let (out, _) = merge_dep_entries(vec![vec![child]], DEPENDENCIES_MAX_COUNT);
        assert_eq!(out[0].parents, Vec::<String>::new());
    }

    // ── strip_pod_version_paren ────────────────────────────────────

    #[test]
    fn strip_pod_version_paren_handles_constraints() {
        assert_eq!(
            strip_pod_version_paren("Braintree/Card (= 5.26.0)"),
            "Braintree/Card"
        );
        assert_eq!(
            strip_pod_version_paren("Braintree/Card (~> 5.26)"),
            "Braintree/Card"
        );
        assert_eq!(strip_pod_version_paren("  SocketRocket  "), "SocketRocket");
    }

    // ── JSON wire shape ────────────────────────────────────────────

    // ── bounded_read_to_end (otool deadlock guard) ──────────────────

    #[test]
    fn bounded_read_stops_at_cap_plus_one_on_oversized_input() {
        // Otool deadlock guard. The parser caps allocation at
        // MAX_OTOOL_STDOUT_BYTES; the take(MAX+1) bound is what
        // signals overflow. Pin the contract: when the input
        // exceeds MAX, exactly MAX+1 bytes are read (the +1 is the
        // sentinel that triggers the kill-and-reap path upstream).
        let cap = 16; // small for the test
        let input = vec![b'A'; cap * 4]; // 4x the cap
        let mut out = Vec::new();
        let ok = bounded_read_to_end(input.as_slice(), &mut out, cap);
        assert!(ok, "bounded_read_to_end must succeed on a valid stream");
        assert_eq!(
            out.len(),
            cap + 1,
            "bounded_read must stop at cap+1 to signal overflow",
        );
    }

    #[test]
    fn bounded_read_reads_full_input_when_under_cap() {
        // Happy path: input shorter than the cap is fully consumed.
        let input = b"hello otool".to_vec();
        let mut out = Vec::new();
        let ok = bounded_read_to_end(input.as_slice(), &mut out, 1024);
        assert!(ok);
        assert_eq!(out, input);
    }

    #[test]
    fn bounded_read_returns_false_on_io_error() {
        // Production code's failure path: when reading from the
        // child stdout pipe returns Err, `bounded_read_to_end` must
        // return false so the caller can kill+reap the child.
        // Previously this branch had zero coverage — a mutation
        // that conflated Err with Ok would have slipped through.
        struct FailingReader;
        impl std::io::Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("boom"))
            }
        }

        let mut out = Vec::new();
        let ok = bounded_read_to_end(FailingReader, &mut out, 1024);
        assert!(!ok, "I/O error must surface as false");
    }

    // ── otool stdout parser (I9) ────────────────────────────────────

    #[test]
    fn parse_otool_returns_empty_on_empty_input() {
        // Empty stdout (otool ran but produced nothing) must yield
        // an empty entry list, not panic or emit synthetic entries.
        assert!(parse_otool_output("").is_empty());
    }

    #[test]
    fn parse_otool_skips_system_dylibs_and_main_binary_lines() {
        // The first line is the binary itself; the next two are
        // system dylibs the back-end already accounts for. Result:
        // empty entries (nothing vendored).
        let stdout = "\
/path/to/Foo.app/Foo:
\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1.0.0)
\t/System/Library/Frameworks/Foundation.framework/Foundation (compatibility version 300.0.0, current version 1953.4.0)
";
        assert!(parse_otool_output(stdout).is_empty());
    }

    #[test]
    fn parse_otool_extracts_rpath_relative_vendored_frameworks() {
        // The canonical iOS shape: vendored frames live under
        // @rpath/<Name>.framework/<Name>. The parser must pick out
        // the `<Name>.framework` component and emit a `file`-type
        // entry per unique framework.
        let stdout = "\
/path/to/Foo.app/Foo:
\t@rpath/Stripe.framework/Stripe (compatibility version 1.0.0, current version 1.0.0)
\t@rpath/Alamofire.framework/Alamofire (compatibility version 1.0.0, current version 5.10.0)
\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1.0.0)
";
        let entries = parse_otool_output(stdout);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"Stripe.framework"));
        assert!(names.contains(&"Alamofire.framework"));
        assert_eq!(entries.len(), 2);
        // All vendored entries are `file` type, direct=true, no url.
        for e in &entries {
            assert_eq!(e.type_, "file");
            assert!(e.direct);
            assert!(e.url.is_none());
            // id has the documented `file::<name>` shape.
            assert!(e.id.starts_with("file::"), "id shape: {}", e.id);
        }
    }

    #[test]
    fn parse_otool_dedups_repeated_framework_references() {
        // A framework may appear in multiple LC_LOAD_DYLIB entries
        // if it ships several dylibs. Same `<Name>.framework`
        // path-component → one entry only.
        let stdout = "\
/path/to/Foo.app/Foo:
\t@rpath/Stripe.framework/Stripe (compatibility version 1.0.0, current version 1.0.0)
\t@rpath/Stripe.framework/Stripe (compatibility version 1.0.0, current version 1.0.0)
\t@rpath/Stripe.framework/StripeCore (compatibility version 1.0.0, current version 1.0.0)
";
        let entries = parse_otool_output(stdout);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "Stripe.framework");
    }

    #[test]
    fn parse_otool_skips_non_rpath_relative_loads() {
        // Loads with absolute paths outside the system prefixes
        // (e.g. an Xcode-installed Swift runtime under /usr/lib/swift)
        // are NOT vendored — they belong to the toolchain. The
        // gate is `@rpath/` / `@executable_path/` / `@loader_path/`;
        // anything else falls through.
        let stdout = "\
/path/to/Foo.app/Foo:
\t/opt/homebrew/lib/libsomething.dylib (compatibility version 1.0.0, current version 1.0.0)
";
        assert!(parse_otool_output(stdout).is_empty());
    }

    // ── find_first_above (I10) ──────────────────────────────────────

    #[test]
    fn find_first_above_returns_none_for_empty_start_dir() {
        assert!(find_first_above(Path::new(""), "Foo.txt").is_none());
    }

    #[test]
    fn find_first_above_finds_file_at_start_dir() {
        // Trivial case: filename is directly at start_dir.
        let tmp = TempDir::new().unwrap();
        write_fixture(tmp.path(), "Podfile.lock", "PODS:\n");
        let result = find_first_above(tmp.path(), "Podfile.lock");
        assert!(result.is_some());
        assert!(result.unwrap().is_file());
    }

    #[test]
    fn find_first_above_walks_up_when_file_lives_at_ancestor() {
        // Pins the upward-walk: file at <tmp>/X but search from
        // <tmp>/sub/sub2 must find it.
        let tmp = TempDir::new().unwrap();
        write_fixture(tmp.path(), "Cartfile.resolved", "github \"x\" \"1\"\n");
        let nested = tmp.path().join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();
        let result = find_first_above(&nested, "Cartfile.resolved");
        assert!(
            result.is_some(),
            "expected upward walk to find Cartfile.resolved at tmp root",
        );
    }

    #[test]
    fn find_first_above_caps_climb_at_six_levels() {
        // Documented cap: walk at most 6 ancestors. A file 7 levels
        // up should NOT be found. We can't easily construct a 7-
        // deep tree under /tmp without temp helpers; instead pin
        // the contract by starting from a deep path under tmp and
        // asserting the cap is reached before /.
        let tmp = TempDir::new().unwrap();
        // Build a 7-deep nested dir but put the file ABOVE the cap.
        let mut current = tmp.path().to_path_buf();
        for _ in 0..7 {
            current = current.join("d");
            std::fs::create_dir(&current).unwrap();
        }
        // File lives at the tmp root — 7 ancestors away from
        // `current`. Cap of 6 means it must NOT be found.
        write_fixture(tmp.path(), "OutOfReach.txt", "x");
        let result = find_first_above(&current, "OutOfReach.txt");
        assert!(
            result.is_none(),
            "find_first_above must respect the 6-level cap; \
             a file 7 levels above was reachable",
        );
    }

    #[test]
    fn find_first_above_handles_relative_start_dir() {
        // The function previously canonicalised the start dir which
        // resolved symlinks; the fix switched to `absolute()` so
        // relative inputs still work. Pin: passing a relative path
        // does NOT panic and the walk still resolves correctly.
        let tmp = TempDir::new().unwrap();
        write_fixture(tmp.path(), "Hello.txt", "hi");
        // `current_dir` is process-wide state; restore after the test.
        let original = std::env::current_dir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();
        let result = find_first_above(Path::new("."), "Hello.txt");
        std::env::set_current_dir(original).unwrap();
        assert!(result.is_some(), "relative `.` must resolve correctly");
    }

    // ── Xcode-managed SPM discovery ─────────────────────────────────

    fn write_spm_resolved_minimal(p: &Path) {
        let body = "{\n  \"originHash\" : \"\",\n  \"pins\" : [{\n    \"identity\" : \"alamofire\",\n    \"kind\" : \"remoteSourceControl\",\n    \"location\" : \"https://github.com/Alamofire/Alamofire.git\",\n    \"state\" : { \"revision\" : \"abc\", \"version\" : \"5.10.0\" }\n  }],\n  \"version\" : 3\n}\n";
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    #[test]
    fn discovery_finds_xcode_managed_spm_resolved_in_xcodeproj() {
        // The bug the discovery fix closes. Xcode-managed SPM
        // nests `Package.resolved` 5 levels deep under
        // `<App>.xcodeproj/project.xcworkspace/...`. `find_first_above`
        // walks UP, never sideways into siblings, so it would
        // silently miss this shape — the migration regressed it.
        let tmp = TempDir::new().unwrap();
        let nested = tmp
            .path()
            .join("MyApp.xcodeproj")
            .join("project.xcworkspace")
            .join("xcshareddata")
            .join("swiftpm")
            .join("Package.resolved");
        write_spm_resolved_minimal(&nested);

        let result = collect(tmp.path(), None, DEPENDENCIES_MAX_COUNT);
        assert!(
            result.entries.iter().any(|e| e.name == "alamofire"),
            "Xcode-managed SPM Package.resolved must be discoverable; got {:?}",
            result.entries,
        );
    }

    #[test]
    fn discovery_finds_xcode_managed_spm_resolved_in_xcworkspace() {
        // Workspace-rooted projects (App.xcworkspace, no xcodeproj
        // wrapper) nest one level shallower. Same discovery
        // mechanism, different sibling extension.
        let tmp = TempDir::new().unwrap();
        let nested = tmp
            .path()
            .join("MyApp.xcworkspace")
            .join("xcshareddata")
            .join("swiftpm")
            .join("Package.resolved");
        write_spm_resolved_minimal(&nested);

        let result = collect(tmp.path(), None, DEPENDENCIES_MAX_COUNT);
        assert!(
            result.entries.iter().any(|e| e.name == "alamofire"),
            "Workspace-managed SPM Package.resolved must be discoverable",
        );
    }

    #[test]
    fn discovery_prefers_xcworkspace_over_xcodeproj_when_both_exist() {
        // Xcode prefers `.xcworkspace` over `.xcodeproj` when both
        // are present in the same dir. Mirror that here so the dep
        // graph the CLI reports matches what Xcode is actually
        // building from.
        let tmp = TempDir::new().unwrap();
        let in_proj = tmp
            .path()
            .join("MyApp.xcodeproj")
            .join("project.xcworkspace")
            .join("xcshareddata")
            .join("swiftpm")
            .join("Package.resolved");
        let in_ws = tmp
            .path()
            .join("MyApp.xcworkspace")
            .join("xcshareddata")
            .join("swiftpm")
            .join("Package.resolved");
        // Write distinct fixtures so we can tell which one won.
        std::fs::create_dir_all(in_proj.parent().unwrap()).unwrap();
        std::fs::create_dir_all(in_ws.parent().unwrap()).unwrap();
        std::fs::write(
            &in_proj,
            "{\"pins\":[{\"identity\":\"from-proj\",\"kind\":\"remoteSourceControl\",\
             \"location\":\"https://example/proj.git\",\
             \"state\":{\"version\":\"1.0\",\"revision\":\"a\"}}],\"version\":3}",
        )
        .unwrap();
        std::fs::write(
            &in_ws,
            "{\"pins\":[{\"identity\":\"from-ws\",\"kind\":\"remoteSourceControl\",\
             \"location\":\"https://example/ws.git\",\
             \"state\":{\"version\":\"2.0\",\"revision\":\"b\"}}],\"version\":3}",
        )
        .unwrap();

        let result = collect(tmp.path(), None, DEPENDENCIES_MAX_COUNT);
        assert!(
            result.entries.iter().any(|e| e.name == "from-ws"),
            "xcworkspace should win when both exist; got {:?}",
            result.entries,
        );
        assert!(
            !result.entries.iter().any(|e| e.name == "from-proj"),
            "xcodeproj nested Package.resolved should be skipped when xcworkspace exists",
        );
    }

    #[test]
    fn collect_result_serialises_to_expected_shape() {
        let r = CollectResult {
            entries: vec![DepEntry {
                id: "library::Foo".to_string(),
                group: String::new(),
                name: "Foo".to_string(),
                version: Some("1.0".to_string()),
                direct: true,
                scope: None,
                type_: "library".to_string(),
                parents: Vec::new(),
                url: None,
                ecosystem: Some("spm".to_string()),
            }],
            scope_label: "all".to_string(),
            truncated: false,
        };
        let json = serde_json::to_string(&r).unwrap();
        // Field names are the load-bearing contract.
        assert!(json.contains("\"entries\""));
        assert!(json.contains("\"scope_label\":\"all\""));
        assert!(json.contains("\"truncated\":false"));
        assert!(json.contains("\"type\":\"library\""));
        assert!(json.contains("\"id\":\"library::Foo\""));
        // DepEntry's optional `scope` field (None) is omitted from the
        // JSON via skip_serializing_if. (CollectResult's `scope_label`
        // is a different field name and DOES appear.)
        assert!(!json.contains("\"scope\":"));
        assert!(json.contains("\"ecosystem\":\"spm\""));
    }

    #[test]
    fn dep_entry_omits_ecosystem_when_unset() {
        let mut e = dummy_entry("Foo");
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains("ecosystem"));
        e.ecosystem = Some("cocoapods".to_string());
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"ecosystem\":\"cocoapods\""));
    }

    #[test]
    fn merger_url_promotion_carries_ecosystem_with_the_url() {
        let mut pods = dummy_entry("Alamofire");
        pods.ecosystem = Some(ECOSYSTEM_COCOAPODS.to_string());
        let mut spm =
            dummy_entry_with_url("Alamofire", "https://github.com/Alamofire/Alamofire.git");
        spm.ecosystem = Some(ECOSYSTEM_SPM.to_string());
        let (out, _) = merge_dep_entries(vec![vec![pods], vec![spm]], 100);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ecosystem.as_deref(), Some("spm"));
        assert!(out[0].url.is_some());
    }

    #[test]
    fn merger_unscannable_url_entry_does_not_displace_a_scannable_one() {
        // A url-bearing entry with no ecosystem (a branch pin) must not take
        // the url, version and (absent) ecosystem over a scannable pod.
        let mut pods = dummy_entry("X");
        pods.ecosystem = Some(ECOSYSTEM_COCOAPODS.to_string());
        let incoming = dummy_entry_with_url("X", "https://example.com/x.git"); // no ecosystem
        let (out, _) = merge_dep_entries(vec![vec![pods], vec![incoming]], 100);
        assert_eq!(out[0].ecosystem.as_deref(), Some("cocoapods"));
        assert_eq!(out[0].url, None);
    }

    #[test]
    fn branch_pinned_spm_pin_does_not_displace_a_cocoapods_release_in_the_merge() {
        let tmp = TempDir::new().unwrap();
        let pods = write_fixture(
            tmp.path(),
            "Podfile.lock",
            "PODS:\n  - lottie-ios (4.4.0)\n\nDEPENDENCIES:\n  - lottie-ios\n",
        );
        let spm = write_fixture(
            tmp.path(),
            "Package.resolved",
            r#"{"pins":[{"identity":"lottie-ios","location":"https://github.com/airbnb/lottie-ios.git","state":{"branch":"main","revision":"abc"}}],"version":2}"#,
        );
        let (out, _) = merge_dep_entries(
            vec![parse_podfile_lock(&pods), parse_package_resolved(&spm)],
            100,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ecosystem.as_deref(), Some("cocoapods"));
        assert_eq!(out[0].version.as_deref(), Some("4.4.0"));
        assert_eq!(out[0].url, None);
    }

    #[test]
    fn merger_spm_first_keeps_spm_ecosystem_over_later_cocoapods() {
        let mut spm =
            dummy_entry_with_url("Alamofire", "https://github.com/Alamofire/Alamofire.git");
        spm.ecosystem = Some(ECOSYSTEM_SPM.to_string());
        let mut pods = dummy_entry("Alamofire");
        pods.ecosystem = Some(ECOSYSTEM_COCOAPODS.to_string());
        let (out, _) = merge_dep_entries(vec![vec![spm], vec![pods]], 100);
        assert_eq!(out[0].ecosystem.as_deref(), Some("spm"));
        assert!(out[0].url.is_some());
    }

    #[test]
    fn merger_keeps_cocoapods_ecosystem_when_no_url_source_wins() {
        let mut pods = dummy_entry("Alamofire");
        pods.ecosystem = Some(ECOSYSTEM_COCOAPODS.to_string());
        let other = dummy_entry("Alamofire"); // same id, no url, no ecosystem
        let (out, _) = merge_dep_entries(vec![vec![pods], vec![other]], 100);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ecosystem.as_deref(), Some("cocoapods"));
    }

    #[test]
    fn podfile_lock_entries_are_cocoapods_ecosystem() {
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(
            tmp.path(),
            "Podfile.lock",
            "PODS:\n  - Alamofire (5.8.0)\n  - Moya (15.0.0):\n    - Alamofire (~> 5.0)\n\nDEPENDENCIES:\n  - Moya\n",
        );
        let entries = parse_podfile_lock(&path);
        assert_eq!(entries.len(), 2);
        assert!(entries
            .iter()
            .all(|e| e.ecosystem.as_deref() == Some("cocoapods")));
        let json = serde_json::to_value(&entries[0]).unwrap();
        assert_eq!(json["ecosystem"], "cocoapods");
    }

    #[test]
    fn podfile_lock_external_source_pods_are_not_tagged_for_scanning() {
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(
            tmp.path(),
            "Podfile.lock",
            "PODS:\n  - Alamofire (5.0.0)\n  - Dev (1.0.0)\n  - Fork/Core (2.0.0)\n  - Fork/Extra (2.0.0)\n  - Moya (15.0.0)\n  - Trunk (1.0.0)\n\nDEPENDENCIES:\n  - Alamofire (from `https://github.com/me/Alamofire.git`)\n  - Dev (from `../Dev`)\n  - Fork (from `https://x/y.git`)\n  - Moya\n  - Trunk\n\nEXTERNAL SOURCES:\n  Alamofire:\n    :git: https://github.com/me/Alamofire.git\n  Dev:\n    :path: ../Dev\n\nCHECKOUT OPTIONS:\n  Alamofire:\n    :commit: abc\n    :git: https://github.com/me/Alamofire.git\n  Fork:\n    :commit: def\n    :git: https://x/y.git\n\nSPEC CHECKSUMS:\n  Moya: 123\n",
        );
        let e = parse_podfile_lock(&path);
        let eco = |n: &str| e.iter().find(|d| d.name == n).unwrap().ecosystem.clone();
        assert_eq!(eco("Alamofire"), None);
        assert_eq!(eco("Dev"), None);
        assert_eq!(eco("Fork/Core"), None);
        assert_eq!(eco("Fork/Extra"), None);
        assert_eq!(eco("Moya").as_deref(), Some("cocoapods"));
        assert_eq!(eco("Trunk").as_deref(), Some("cocoapods"));
    }

    #[test]
    fn package_resolved_v1_v2_v3_entries_are_spm_ecosystem() {
        let tmp = TempDir::new().unwrap();
        let pin = |loc_key: &str| {
            format!(
                "{{\"identity\":\"swift-nio\",\"{loc_key}\":\"https://github.com/apple/swift-nio.git\",\"state\":{{\"version\":\"2.65.0\"}}}}"
            )
        };
        let v1 = format!(
            "{{\"object\":{{\"pins\":[{}]}},\"version\":1}}",
            pin("repositoryURL")
        );
        let v2 = format!("{{\"pins\":[{}],\"version\":2}}", pin("location"));
        let v3 = format!(
            "{{\"originHash\":\"abc\",\"pins\":[{}],\"version\":3}}",
            pin("location")
        );
        for (i, body) in [v1, v2, v3].iter().enumerate() {
            let path = write_fixture(tmp.path(), &format!("Package{i}.resolved"), body);
            let entries = parse_package_resolved(&path);
            assert_eq!(entries.len(), 1, "v{}", i + 1);
            assert_eq!(entries[0].ecosystem.as_deref(), Some("spm"), "v{}", i + 1);
            assert_eq!(
                entries[0].url.as_deref(),
                Some("https://github.com/apple/swift-nio.git")
            );
        }
    }

    #[test]
    fn package_resolved_pin_without_a_usable_url_has_no_ecosystem() {
        // An `spm` entry with no `url` has no OSV SwiftURL key; the Carthage
        // path pairs the two, so must this one (a CocoaPods entry for the same
        // id then stays scannable through the merge).
        let tmp = TempDir::new().unwrap();
        let body = r#"{"pins":[
            {"identity":"no-location","state":{"version":"1.0.0"}},
            {"identity":"ambiguous","location":"https://host/p?x=1@y","state":{"version":"1.0.0"}},
            {"identity":"ok","location":"https://github.com/o/ok.git","state":{"version":"1.0.0"}}
        ],"version":2}"#;
        let path = write_fixture(tmp.path(), "Package.resolved", body);
        let e = parse_package_resolved(&path);
        assert_eq!(e.len(), 3);
        for d in &e[..2] {
            assert_eq!((&d.url, &d.ecosystem), (&None, &None), "{}", d.name);
        }
        assert_eq!(e[2].ecosystem.as_deref(), Some("spm"));
        assert!(e[2].url.is_some());
    }

    #[test]
    fn cartfile_github_and_git_are_spm_with_url_binary_has_none() {
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(
            tmp.path(),
            "Cartfile.resolved",
            "github \"ReactiveCocoa/ReactiveCocoa\" \"v2.3.1\"\n\
             github \"https://github.com/o/r\" \"1.0\"\n\
             git \"https://example.com/private.git\" \"1.0.0\"\n\
             binary \"https://example.com/MyBin.json\" \"1.0.0\"\n\
             github \"httpswift/swifter\" \"1.5.0\"\n\
             git \"/local/repo\" \"1.0\"\n\
             git \"file:///local/repo2\" \"1.0\"\n\
             git \"../LocalRepo\" \"1.0\"\n\
             git \"/Users/me/lib@v2/Foo\" \"1.0\"\n\
             git \"FILE:///repo\" \"1.0\"\n\
             git \"~/repo\" \"1.0\"\n\
             git \"git@ab.cd:x\" \"1.0\"\n\
             github \"http://ghe.host/o/r\" \"1.0\"\n\
             github \"git@ghe.host:o/r\" \"1.0\"\n\
             git \"BareLocalRepo\" \"1.0\"\n",
        );
        let e = parse_cartfile_resolved(&path);
        assert_eq!(e.len(), 15);
        assert_eq!(
            e[4].url.as_deref(),
            Some("https://github.com/httpswift/swifter")
        );
        assert_eq!(e[4].ecosystem.as_deref(), Some("spm"));
        for local in &e[5..11] {
            assert_eq!((&local.ecosystem, &local.url), (&None, &None));
        }
        // An scp-style remote is not mistaken for a local path.
        assert_eq!(e[11].ecosystem.as_deref(), Some("spm"));
        assert!(e[11].url.is_some());
        // A `github` origin that is already a URL (any scheme) is not re-prefixed.
        assert_eq!(e[12].url.as_deref(), Some("http://ghe.host/o/r"));
        assert_eq!(e[13].url.as_deref(), Some("ssh://ghe.host/o/r"));
        // A scheme-less, non-scp `git` name is no remote: neither field.
        assert_eq!((&e[14].ecosystem, &e[14].url), (&None, &None));
        assert_eq!(e[0].ecosystem.as_deref(), Some("spm"));
        assert_eq!(
            e[0].url.as_deref(),
            Some("https://github.com/ReactiveCocoa/ReactiveCocoa")
        );
        assert_eq!(e[1].ecosystem.as_deref(), Some("spm"));
        assert_eq!(e[1].url.as_deref(), Some("https://github.com/o/r"));
        assert_eq!(e[2].ecosystem.as_deref(), Some("spm"));
        assert_eq!(e[2].url.as_deref(), Some("https://example.com/private.git"));
        assert_eq!(e[3].ecosystem, None);
        assert_eq!(e[3].url, None);
        let json = serde_json::to_string(&e[3]).unwrap();
        assert!(!json.contains("ecosystem") && !json.contains("\"url\""));
    }

    #[test]
    fn cartfile_git_url_with_credentials_is_sanitised_in_name_and_url() {
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(
            tmp.path(),
            "Cartfile.resolved",
            "git \"https://user:s3cr3t@example.com/org/repo.git?token=abc#frag\" \"1.0\"\n\
             git \"git@example.com:org/other.git\" \"2.0\"\n\
             github \"https://tok@github.com/o/r\" \"3.0\"\n",
        );
        let e = parse_cartfile_resolved(&path);
        assert_eq!(e.len(), 3);
        assert_eq!(
            e[0].url.as_deref(),
            Some("https://example.com/org/repo.git")
        );
        assert_eq!(e[1].url.as_deref(), Some("ssh://example.com/org/other.git"));
        assert_eq!(e[2].url.as_deref(), Some("https://github.com/o/r"));
        for d in &e {
            assert_eq!(d.ecosystem.as_deref(), Some("spm"));
            let json = serde_json::to_string(d).unwrap();
            for secret in ["s3cr3t", "token=abc", "frag", "tok@", "git@"] {
                // Static message: never interpolate the value or the JSON,
                // they are the very thing that must not appear.
                assert!(!json.contains(secret), "a credential reached the output");
            }
        }
    }

    #[test]
    fn cartfile_at_in_remote_path_is_never_emitted_with_a_wrong_host() {
        // `https://host/org/pkg@1.0.git` used to become `https://1.0.git`
        // (host lost, then shipped with ecosystem spm). The `@` after the
        // first `/` is ambiguous: the entry must not carry a different host.
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(
            tmp.path(),
            "Cartfile.resolved",
            "git \"https://host/org/pkg@1.0.git\" \"1.0\"\n\
             git \"https://host/org/ok.git\" \"2.0\"\n",
        );
        let e = parse_cartfile_resolved(&path);
        for d in &e {
            assert!(
                !d.name.contains("1.0.git") && d.url.as_deref() != Some("https://1.0.git"),
                "wrong host emitted: {}",
                d.name
            );
        }
        let ok = e.iter().find(|d| d.name == "ok").unwrap();
        assert_eq!(ok.url.as_deref(), Some("https://host/org/ok.git"));
        assert_eq!(ok.ecosystem.as_deref(), Some("spm"));
    }

    #[test]
    fn cartfile_local_paths_with_at_are_unscanned_and_urlless() {
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(
            tmp.path(),
            "Cartfile.resolved",
            "git \"/Users/me/lib@v2/Foo\" \"1.0\"\n\
             git \"/Users/me/other@v2/Foo\" \"1.0\"\n\
             git \"C:\\\\dev\\\\lib\" \"1.0\"\n",
        );
        let e = parse_cartfile_resolved(&path);
        assert_eq!(e.len(), 3);
        // Basename names, as the agent: two local repos sharing a basename share an id
        // (the merge keeps one). Neither side splits on `\\`, so a Windows path stays whole in
        // `name` (as the agent); only `url` is withheld for a local source.
        let names: Vec<_> = e.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["Foo", "Foo", "C:\\\\dev\\\\lib"]);
        for d in &e {
            assert_eq!((&d.ecosystem, &d.url), (&None, &None), "{}", d.name);
        }
    }

    #[test]
    fn cartfile_value_that_sanitises_into_a_local_path_is_unscanned() {
        let tmp = TempDir::new().unwrap();
        let path = write_fixture(
            tmp.path(),
            "Cartfile.resolved",
            "git \"x@~/repo\" \"1.0\"\n\
             git \"file:me@repo\" \"1.0\"\n\
             git \"file:x@ssh://h/p\" \"1.0\"\n\
             git \"git+file:///Users/me/a\" \"1.0\"\n\
             git \"x@file:///p/a\" \"1.0\"\n\
             git \" file:x@ssh://h/p\" \"1.0\"\n\
             github \"file:///x/y\" \"1.0\"\n\
             github \"git+file:///x/z\" \"1.0\"\n\
             git \"/Users/me/x@ssh://h/p\" \"1.0\"\n",
        );
        let e = parse_cartfile_resolved(&path);
        assert_eq!(e.len(), 9, "{e:?}");
        for d in e {
            assert_eq!((&d.ecosystem, &d.url), (&None, &None), "{}", d.name);
        }
    }

    #[test]
    fn package_resolved_branch_and_revision_pins_are_listed_but_not_scanned() {
        let tmp = TempDir::new().unwrap();
        let body = r#"{"pins":[
            {"identity":"br","location":"https://github.com/o/br.git","state":{"branch":"main","revision":"abc"}},
            {"identity":"rev","location":"https://github.com/o/rev.git","state":{"revision":"0123456789abcdef0123456789abcdef01234567"}},
            {"identity":"rel","location":"https://github.com/o/rel.git","state":{"version":"1.2.3","revision":"abc"}}
        ],"version":2}"#;
        let path = write_fixture(tmp.path(), "Package.resolved", body);
        let e = parse_package_resolved(&path);
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].version.as_deref(), Some("main"));
        assert_eq!(e[0].url.as_deref(), Some("https://github.com/o/br.git"));
        assert_eq!(e[0].ecosystem, None);
        assert_eq!(e[1].ecosystem, None);
        assert!(e[1].url.is_some());
        assert_eq!(e[2].version.as_deref(), Some("1.2.3"));
        assert_eq!(e[2].ecosystem.as_deref(), Some("spm"));
    }

    #[test]
    fn package_resolved_local_and_registry_pins_have_no_ecosystem() {
        let tmp = TempDir::new().unwrap();
        let body = r#"{"pins":[
            {"identity":"loc","kind":"localSourceControl","location":"/Users/me/localpkg","state":{"version":"1.0.0"}},
            {"identity":"loc2","kind":"localSourceControl","location":"file:///Users/me/pkg2","state":{"version":"1.0.0"}},
            {"identity":"loc4","location":"git+file:///Users/me/a","state":{"version":"1.0.0"}},
            {"identity":"loc7","location":" file:x@ssh://h/p","state":{"version":"1.0.0"}},
            {"identity":"loc5","location":"file:x@ssh://h/p","state":{"version":"1.0.0"}},
            {"identity":"loc6","location":"/Users/me/x@ssh://h/p","state":{"version":"1.0.0"}},
            {"identity":"loc3","location":"file:me@repo","state":{"version":"1.0.0"}},
            {"identity":"reg","kind":"registry","location":"mona.LinkedList","state":{"version":"1.0.0"}}
        ],"version":2}"#;
        let path = write_fixture(tmp.path(), "Package.resolved", body);
        let e = parse_package_resolved(&path);
        assert_eq!(e.len(), 8);
        for d in &e {
            assert_eq!((&d.ecosystem, &d.url), (&None, &None), "{}", d.name);
        }
    }

    #[test]
    fn local_spm_pin_does_not_displace_a_cocoapods_entry_in_the_merge() {
        let tmp = TempDir::new().unwrap();
        let pods = write_fixture(
            tmp.path(),
            "Podfile.lock",
            "PODS:\n  - lottie-ios (4.4.0)\n\nDEPENDENCIES:\n  - lottie-ios\n",
        );
        let spm = write_fixture(
            tmp.path(),
            "Package.resolved",
            r#"{"pins":[{"identity":"lottie-ios","kind":"localSourceControl","location":"/Users/me/lottie-ios","state":{"version":"abc"}}],"version":2}"#,
        );
        let (out, _) = merge_dep_entries(
            vec![parse_podfile_lock(&pods), parse_package_resolved(&spm)],
            100,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ecosystem.as_deref(), Some("cocoapods"));
        assert_eq!(out[0].version.as_deref(), Some("4.4.0"));
        assert_eq!(out[0].url, None);
    }

    #[test]
    fn otool_vendored_entries_have_no_ecosystem() {
        let out =
            "x:\n\t@rpath/Foo.framework/Foo (compatibility version 1.0.0, current version 1.0.0)\n";
        let entries = parse_otool_output(out);
        assert_eq!(entries.len(), 1);
        assert!(entries.iter().all(|e| e.ecosystem.is_none()));
    }
}
