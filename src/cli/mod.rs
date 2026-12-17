use clap::{Parser, Subcommand};

pub mod build;
pub mod build_env;
pub mod debug_files;
pub mod dsym;
pub mod ios_deps;
pub mod pack;
pub mod portable_pdb;
pub mod size_check;
pub mod sourcemaps;
pub mod update;
pub mod upload;
pub mod vcs_metadata;
pub mod xcactivitylog;
pub mod xcode;
pub mod xcode_ipa;

#[derive(Parser, Debug)]
#[command(
    name = "bugsee-cli",
    version,
    about = "Bugsee CLI — symbol collection, conversion, and upload.",
    long_about = "Cross-platform tool that collects debug information files \
                  (dSYM, ELF, PE/PDB, Portable PDB, Breakpad, R8/ProGuard, JS sourcemaps), \
                  normalizes them to a debug-id keyed format, and uploads them to Bugsee.",
    after_long_help = "\
TLS trust (network commands): the OS certificate store plus the bundled roots.\n\
SSL_CERT_FILE / SSL_CERT_DIR name PEM roots that are used INSTEAD of the OS store\n\
when they yield a certificate. An unknown-CA failure ends with a hint naming them."
)]
pub struct Cli {
    /// Bugsee API endpoint (defaults to https://api.bugsee.com).
    /// Used only by network-talking subcommands (`debug-files
    /// upload`, `upload build`, `upload build-info`, `build baseline`,
    /// `build size-check`, `xcode post-action`,
    /// `xcode upload-dsyms`). Metadata-resolving
    /// subcommands (`vcs-metadata`, `ios-deps`, `build-env`, `dsym`,
    /// `sourcemaps inject`) do no network I/O and ignore this flag.
    #[arg(long, env = "BUGSEE_ENDPOINT", global = true)]
    pub endpoint: Option<String>,

    /// Bugsee app token. Required by `debug-files upload`, `upload build`,
    /// `upload build-info`, `build baseline`, `build size-check`,
    /// `xcode post-action` and `xcode upload-dsyms`;
    /// ignored by every other subcommand. Kept
    /// `global` so the same env-var-driven invocation shape works
    /// across all subcommands without per-call conditional plumbing
    /// in Python integrators.
    #[arg(long, env = "BUGSEE_APP_TOKEN", global = true)]
    pub app_token: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Manage debug information files (symbols, mappings, PDBs, dSYMs).
    #[command(subcommand)]
    DebugFiles(debug_files::DebugFilesCommand),

    /// Manage JavaScript source maps (inject debug IDs). Upload the injected
    /// maps with `debug-files upload --type sourcemaps`.
    #[command(subcommand)]
    Sourcemaps(sourcemaps::SourcemapsCommand),

    /// Build-time upload command tree — the single canonical origin for
    /// Bugsee build-time uploads: `build` (artefact single-PUT or chunked,
    /// with registration and build-info) and `build-info` (per-build metadata
    /// bundle). Producers shell to this instead of maintaining their own HTTP
    /// client, compression, retry, chunking, and presigned-URL handshake.
    #[command(subcommand)]
    Upload(upload::UploadCommand),

    /// Format-agnostic build-size commands: `baseline` prints the previous
    /// build's size baseline, `size-check` evaluates a fresh artefact size
    /// against it and reports a pass/warn/fail/skipped verdict (exit 40 on
    /// fail). For build tools that are not Xcode — they get the CLI's proxy,
    /// retry and error handling instead of a plain HTTP call.
    #[command(subcommand)]
    Build(build::BuildCommand),

    /// Pack a build artefact (+ optional R8/ProGuard mapping) into the
    /// normalized upload ZIP the worker's size-analysis job consumes. The
    /// artefact is STORED verbatim; the mapping is zstd-compressed (method 93).
    /// Local-only — the producer uploads the resulting ZIP itself. Lets the
    /// Gradle plugin delegate compression here instead of bundling zstd-jni.
    Pack(pack::PackArgs),

    /// Resolve VCS metadata (provider, commit_sha, branch, PR number, repo)
    /// from CI provider env vars or a `git` fallback. Outputs JSON to stdout.
    ///
    /// Consumed by the Bugsee fastlane plugin's BugseeAgent and the iOS SDK's
    /// `tools.bundle/BugseeAgent` as a single canonical resolver — both Python
    /// scripts previously duplicated the same provider-detection logic.
    VcsMetadata(vcs_metadata::VcsMetadataArgs),

    /// Collect iOS dependency graph from Podfile.lock / Package.resolved /
    /// Cartfile.resolved / linked vendored frameworks. Outputs JSON to stdout.
    ///
    /// Consumed by the Bugsee fastlane plugin's BugseeAgent and the iOS SDK's
    /// `tools.bundle/BugseeAgent` as a single canonical parser — both Python
    /// scripts previously had near-identical implementations of all four
    /// parsers + the merger.
    #[command(subcommand)]
    IosDeps(ios_deps::IosDepsCommand),

    /// Build environment resolvers — Xcode version, CI-aware machine label,
    /// Info.plist reader. Each subcommand prints its result to stdout (empty
    /// string / empty object on unresolved).
    ///
    /// Consumed by both Python BugseeAgents to eliminate the duplicated
    /// in-process helpers for these three concerns.
    #[command(subcommand)]
    BuildEnv(build_env::BuildEnvCommand),

    /// dSYM utilities — UUID extraction from a `.dSYM` bundle or a single
    /// Mach-O binary. Replaces the `dwarfdump -u` shell-outs in both Python
    /// BugseeAgents with one canonical Rust implementation keyed off the
    /// `symbolic-debuginfo` Mach-O parser.
    #[command(subcommand)]
    Dsym(dsym::DsymCommand),

    /// Xcode build-phase orchestration.
    ///
    /// `post-action` reads the Xcode build environment (exported as env vars by
    /// a "Run Script" build phase) and sequences the build-publish ops the CLI
    /// already owns — build-info registration + bundle upload and dSYM upload —
    /// so the iOS SDK's `tools.bundle/BugseeAgent` can delegate the whole flow
    /// to one command.
    ///
    /// `upload-dsyms` does dSYM upload ALONE, with none of the build-info
    /// gating, for teams that want symbols from a build phase without
    /// registering a build record on every build.
    #[command(subcommand)]
    Xcode(xcode::XcodeCommand),

    /// Self-update the `bugsee-cli` binary in place. By default it adopts the
    /// newest published version WITHIN THE SAME MAJOR as the running binary
    /// (minor/patch are non-breaking) — never a breaking major bump. Downloads
    /// and SHA-256-verifies the release for the host triple, then atomically
    /// replaces the current executable. Use `--check` to only report, or
    /// `--version X.Y.Z` to install an exact version.
    Update(update::UpdateArgs),
}

/// The process environment as a `String` map, skipping any entry that is not
/// valid Unicode.
///
/// ALWAYS use this instead of `std::env::vars().collect()`. `env::vars()`
/// PANICS on a non-UTF-8 key or value anywhere in the environment — not just in
/// a variable this CLI cares about — and the resulting exit 101 is outside the
/// documented exit-code contract entirely, so an integrator re-deriving
/// `should_fallback` gets an undefined code. Xcode and CI environments are
/// large and not curated; a non-Unicode variable set by some other tool in the
/// build is none of our business and must not abort the run.
///
/// Nothing this CLI reads can legitimately be non-Unicode, so dropping such
/// entries is correct rather than merely tolerant. See bugsee/bugsee-cli#29.
pub(crate) fn env_map() -> std::collections::HashMap<String, String> {
    std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect()
}

/// Whether this invocation should detach into a background daemon BEFORE any
/// work (and before the async runtime starts — forking a live multi-threaded
/// runtime is unsafe).
///
/// Two commands daemonize:
/// - `xcode post-action` — the iOS post-action context, where the archive must
///   return fast. `--force-foreground` opts back into synchronous execution so
///   a size-check FAIL can gate CI.
/// - `xcode upload-dsyms` in BACKGROUND mode, which no-fail selects by default
///   but `--no-background` / `BUGSEE_DSYM_UPLOAD_BACKGROUND=0` turns off. Strict
///   mode can never be backgrounded — a detached daemon's exit code reaches
///   nobody, so that combination is refused rather than honoured.
///
/// Every other command, including the user-facing `debug-files upload` (which a
/// developer may run directly from a terminal), stays in the foreground.
/// Always `false` on non-unix (no `fork`).
pub fn should_daemonize(cli: &Cli) -> bool {
    // Read only the variables this decision depends on, and with `var_os`.
    //
    // `std::env::vars()` PANICS on a non-UTF-8 key or value anywhere in the
    // environment, and this function runs for EVERY subcommand before anything
    // else — so collecting the whole environment here turns an unrelated
    // `dsym uuid` into exit 101, a code outside the documented contract
    // entirely. Plenty of real environments carry a non-Unicode variable that
    // is none of this CLI's business.
    // EVERY variable the decision depends on. Copying a subset is worse than
    // copying none: it silently answers a different question than `dispatch`
    // does, and the resolver cannot tell that its input was truncated. Omitting
    // BUGSEE_DSYM_UPLOAD_BACKGROUND here made `NO_FAIL=1 BACKGROUND=0` detach
    // anyway, so the CI case worked through flags and not through env vars.
    const KEYS: &[&str] = &[
        "BUGSEE_DSYM_UPLOAD_NO_FAIL",
        "BUGSEE_DSYM_UPLOAD_BACKGROUND",
    ];
    let env: std::collections::HashMap<String, String> = KEYS
        .iter()
        .filter_map(|k| {
            std::env::var_os(k)
                .and_then(|v| v.into_string().ok())
                .map(|v| ((*k).to_string(), v))
        })
        .collect();
    should_daemonize_with_env(cli, &env)
}

/// [`should_daemonize`] over an explicit environment, so the decision is
/// unit-testable without mutating the process environment.
///
/// It needs the environment because both of `upload-dsyms`'s decisions are
/// settable by flag OR by env var, and this must reach the same answer as
/// `dispatch` does after the runtime starts. Both call
/// `resolve_upload_dsyms_mode`; what differs is only how the environment gets
/// here, which is exactly where the two last diverged.
fn should_daemonize_with_env(cli: &Cli, env: &std::collections::HashMap<String, String>) -> bool {
    if !cfg!(unix) {
        return false;
    }
    match &cli.command {
        Command::Xcode(xcode::XcodeCommand::PostAction {
            force_foreground, ..
        }) => !force_foreground,
        // No-fail mode has accepted that failures go unseen, so there is
        // nothing for the build to wait on. Strict mode MUST stay foreground:
        // a detached daemon's exit code reaches nobody.
        Command::Xcode(xcode::XcodeCommand::UploadDsyms {
            fail,
            no_fail,
            background,
            no_background,
        }) => xcode::resolve_upload_dsyms_mode(
            xcode::resolve_toggle_pub(*fail, *no_fail),
            xcode::resolve_toggle_pub(*background, *no_background),
            env,
        )
        // An incoherent combination must NOT daemonize: dispatch reports it as
        // a config error, which only happens if we are still in the foreground.
        .map(|m| m.background)
        .unwrap_or(false),
        _ => false,
    }
}

pub async fn dispatch(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::DebugFiles(cmd) => debug_files::dispatch(cmd, cli.endpoint, cli.app_token).await,
        Command::Sourcemaps(cmd) => sourcemaps::dispatch(cmd, cli.endpoint, cli.app_token).await,
        Command::Upload(cmd) => upload::dispatch(cmd, cli.endpoint, cli.app_token).await,
        Command::Build(cmd) => build::dispatch(cmd, cli.endpoint, cli.app_token).await,
        Command::Pack(args) => pack::dispatch(args),
        Command::VcsMetadata(args) => vcs_metadata::dispatch(args),
        Command::IosDeps(cmd) => ios_deps::dispatch(cmd),
        Command::BuildEnv(cmd) => build_env::dispatch(cmd),
        Command::Dsym(cmd) => dsym::dispatch(cmd),
        Command::Xcode(cmd) => xcode::dispatch(cmd, cli.endpoint, cli.app_token).await,
        Command::Update(args) => update::dispatch(args).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::collections::HashMap;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("valid args")
    }

    #[cfg_attr(not(unix), ignore)]
    #[test]
    fn post_action_daemonizes_by_default() {
        let cli = parse(&["bugsee-cli", "xcode", "post-action"]);
        assert!(should_daemonize(&cli));
    }

    #[cfg_attr(not(unix), ignore)]
    #[test]
    fn post_action_force_foreground_stays_synchronous() {
        let cli = parse(&["bugsee-cli", "xcode", "post-action", "--force-foreground"]);
        assert!(!should_daemonize(&cli));
    }

    /// `should_daemonize` decides in `main` BEFORE the runtime exists; dispatch
    /// decides again afterwards. If the two ever disagree you get a foreground
    /// run that never fails, or a detached run that believes it is strict.
    /// They must resolve through one function — this pins that across the whole
    /// flag/env matrix, including the combination that is refused.
    #[cfg_attr(not(unix), ignore)]
    #[test]
    fn daemonize_decision_matches_the_resolver_everywhere() {
        /// (extra argv, env pairs) for one row of the matrix.
        type Case = (
            &'static [&'static str],
            &'static [(&'static str, &'static str)],
        );

        let cases: &[Case] = &[
            (&[], &[]),
            (&["--no-fail"], &[]),
            (&["--fail"], &[]),
            (&["--no-fail", "--no-background"], &[]),
            (&["--no-fail", "--background"], &[]),
            (&[], &[("BUGSEE_DSYM_UPLOAD_NO_FAIL", "1")]),
            (&[], &[("BUGSEE_DSYM_UPLOAD_NO_FAIL", "")]),
            (
                &[],
                &[
                    ("BUGSEE_DSYM_UPLOAD_NO_FAIL", "1"),
                    ("BUGSEE_DSYM_UPLOAD_BACKGROUND", "0"),
                ],
            ),
            // Refused: must not daemonize, so dispatch is still in the
            // foreground to report it.
            (&[], &[("BUGSEE_DSYM_UPLOAD_BACKGROUND", "1")]),
        ];

        for (flags, env_pairs) in cases {
            let mut argv = vec!["bugsee-cli", "xcode", "upload-dsyms"];
            argv.extend_from_slice(flags);
            let cli = parse(&argv);
            let env: HashMap<String, String> = env_pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();

            let expected = xcode::resolve_upload_dsyms_mode(
                match &cli.command {
                    Command::Xcode(xcode::XcodeCommand::UploadDsyms { fail, no_fail, .. }) => {
                        xcode::resolve_toggle_pub(*fail, *no_fail)
                    }
                    _ => unreachable!(),
                },
                match &cli.command {
                    Command::Xcode(xcode::XcodeCommand::UploadDsyms {
                        background,
                        no_background,
                        ..
                    }) => xcode::resolve_toggle_pub(*background, *no_background),
                    _ => unreachable!(),
                },
                &env,
            )
            .map(|m| m.background)
            .unwrap_or(false);

            assert_eq!(
                should_daemonize_with_env(&cli, &env),
                expected,
                "daemonize decision drifted from the resolver for {flags:?} / {env_pairs:?}"
            );
        }
    }

    #[cfg_attr(not(unix), ignore)]
    #[test]
    fn upload_dsyms_stays_foreground_by_default() {
        // Strict is the default, and a failure can only reach the build from a
        // synchronous run — a detached daemon's exit code goes nowhere.
        //
        // Explicit EMPTY env, not `should_daemonize`: that reads the real
        // process environment, so a developer (or CI job) who happens to export
        // BUGSEE_DSYM_UPLOAD_NO_FAIL would fail this test for reasons having
        // nothing to do with the code under test.
        let cli = parse(&["bugsee-cli", "xcode", "upload-dsyms"]);
        assert!(!should_daemonize_with_env(&cli, &HashMap::new()));
    }

    #[cfg_attr(not(unix), ignore)]
    #[test]
    fn upload_dsyms_no_fail_daemonizes() {
        // --no-fail accepts in advance that failures go unseen, so there is
        // nothing left for the build to wait on.
        let cli = parse(&["bugsee-cli", "xcode", "upload-dsyms", "--no-fail"]);
        // Empty env, so this proves the FLAG did it and not an ambient var.
        assert!(should_daemonize_with_env(&cli, &HashMap::new()));
    }

    #[cfg_attr(not(unix), ignore)]
    #[test]
    fn upload_dsyms_no_fail_env_var_daemonizes_like_the_flag() {
        // The env var and the flag MUST agree: otherwise setting the env var
        // would quietly get you a foreground run that also never fails, which
        // is the one combination nobody asked for.
        let cli = parse(&["bugsee-cli", "xcode", "upload-dsyms"]);
        let env = HashMap::from([("BUGSEE_DSYM_UPLOAD_NO_FAIL".to_string(), "1".to_string())]);
        assert!(should_daemonize_with_env(&cli, &env));
    }

    #[test]
    fn debug_files_upload_never_daemonizes() {
        // The user-facing dSYM/symbol upload must stay foreground even by
        // default — a developer may run it directly from a terminal.
        let cli = parse(&[
            "bugsee-cli",
            "debug-files",
            "upload",
            "--type",
            "dsym",
            "--app-token",
            "TKN",
            "--version",
            "1.0",
            "--build",
            "1",
            ".",
        ]);
        assert!(!should_daemonize(&cli));
    }

    #[test]
    fn metadata_commands_never_daemonize() {
        let cli = parse(&["bugsee-cli", "vcs-metadata"]);
        assert!(!should_daemonize(&cli));
    }
}
