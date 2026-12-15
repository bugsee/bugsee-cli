use clap::{Subcommand, ValueEnum};
use futures_util::{StreamExt, TryStreamExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::compress::{self, Strategy, ZipEntry};
use crate::error::{config_invalid, input_invalid, input_not_found};
use crate::symbols::scan::{self, Links, OnError};
use crate::symbols::suffix::ExtraSuffixes;
use crate::symbols::{dsym, elf, il2cpp_linemap, pdb, proguard, rust, sourcemap};
use crate::upload::http::{self, RetryPolicy};
use crate::upload::presigned;

const DEFAULT_ENDPOINT: &str = "https://api.bugsee.com";

#[derive(Subcommand, Debug)]
pub enum DebugFilesCommand {
    /// Discover, package, and upload debug information files from one or more paths.
    Upload {
        /// One or more directories or files to scan.
        ///
        /// A directory is walked recursively, in file-name order, the same way for every type
        /// except `rust`: directory symlinks are not descended, a symlink to a file is read when it points inside the
        /// scanned directory (one pointing out of it is skipped with a warning, except for `--type elf`
        /// and `--type il2cpp-linemap`, which read it wherever it points), a
        /// directory that cannot be listed fails the run (exit 10; exit 11 for `--type elf`), and
        /// a directory with nothing for the type in it exits 10 (`--allow-empty` relaxes that for
        /// `--type sourcemaps` only). An unreadable entry BELOW the root is skipped with a
        /// warning, except for `--type elf` and `--type portable-pdb`, where it fails the run
        /// rather than upload a partial set.
        ///
        /// For `--type elf`, a directory is walked for native libraries (e.g. AGP's
        /// `merged_native_libs`) and a file is a `native-debug-symbols.zip`. The libraries are
        /// memory-mapped while scanned, so they must be finished build outputs: do not run this
        /// while a linker is still writing into the directory.
        #[arg(required = true)]
        paths: Vec<PathBuf>,

        /// Restrict discovery to a specific debug-file type. If unset, defaults to `proguard`.
        /// Supported: `proguard`, `rust`, `elf`, `dsym`, `pdb`, `portable-pdb`,
        /// `sourcemaps`, `il2cpp-linemap`; other types are scaffold-only. For a Cargo project use
        /// `--type rust`, which discovers whichever format the target produced
        /// (`.dSYM` / `.pdb` / build-id ELF) and reports the build settings needed
        /// when it finds none.
        #[arg(long, value_enum)]
        r#type: Option<DebugFileType>,

        /// App version (`android:versionName`) — recorded on the symbol document.
        #[arg(long)]
        version: String,

        /// Build number (`android:versionCode`) — recorded on the symbol document.
        #[arg(long)]
        build: String,

        /// Override the auto-computed debug-id with a caller-supplied UUID.
        ///
        /// Required when the caller owns the canonical UUID upstream (e.g. the
        /// Android Gradle plugin's `BugseeBuildIdResolveTask` writes the same
        /// UUID into the SDK's asset channel — the upload-side UUID MUST match
        /// or crash symbolication never resolves). If the supplied value differs
        /// from what the CLI would have computed, a warning is logged but the
        /// override wins.
        ///
        /// Required for `--type elf`; REJECTED for `--type dsym`, `--type pdb`
        /// and `--type portable-pdb`, whose identity is read out of the file
        /// itself and could never match an override at crash time.
        ///
        /// For `--type sourcemaps`, the id keys EVERY map found — meant for a
        /// single map passed by path (e.g. a React Native bundle's), and it
        /// turns off the stylesheet / type-declaration skip. Because one id
        /// then covers every map, the uploads are forced sequential and
        /// `--concurrency` is ignored: those registrations must not race.
        ///
        /// For `--type il2cpp-linemap`, pass one or more IL2CPP module UUIDs
        /// (comma-separate values, and/or repeat `--uuid`, and/or append via
        /// `--il2cpp-uuid` for multi-ABI Android build-ids).
        #[arg(long, action = clap::ArgAction::Append)]
        uuid: Vec<String>,

        /// Additional IL2CPP module UUID(s) for `--type il2cpp-linemap`
        /// (multi-ABI). Prefer repeating `--uuid` or comma-separating;
        /// this flag exists so callers can append without rewriting the
        /// primary `--uuid` value.
        #[arg(long = "il2cpp-uuid", value_name = "UUID")]
        il2cpp_uuids: Vec<String>,

        /// Optional path to `il2cppFileRoot.txt` (or its contents file) when
        /// packing `--type il2cpp-linemap` and the sibling was not next to the
        /// JSON.
        #[arg(long)]
        il2cpp_root: Option<PathBuf>,

        /// Attach a launcher icon to the symbol zip. Matches the existing
        /// Gradle-plugin layout (entry name: `icon.<ext>` next to `mapping.txt`).
        #[arg(long)]
        icon: Option<PathBuf>,

        /// Disable Zstd compression (debug only — default is Zstd level 11).
        #[arg(long)]
        no_zstd: bool,

        /// Zstd level (1..=22). Defaults to 11; values below 9 are rejected.
        #[arg(long)]
        zstd_level: Option<i64>,

        /// Force a re-upload even if the server already has the symbol. Without
        /// it, a symbol the server already has is skipped (exit 0) and the rest
        /// of the batch continues. Applies to `--type dsym`, `--type pdb`,
        /// `--type portable-pdb`, `--type elf`, `--type rust`,
        /// `--type il2cpp-linemap` and `--type sourcemaps` — sets `overwrite` on the metadata POST so
        /// format-scoped peers are replaced. Proguard ignores this flag today.
        ///
        /// For `--type elf` it is rarely needed: each library declares whether it
        /// carries debug info or only a symbol table, and the server replaces a
        /// stored symbol table with a later `FULL` one (`.so.dbg`, with line info)
        /// of the same GNU build-id on its own — transferring it once, and nothing
        /// when the server already holds the same or a richer copy (it never
        /// downgrades). `--force` means "always replace", re-sending every
        /// library, so use it only to replace a symbol a server that predates
        /// that behaviour is still holding.
        #[arg(long)]
        force: bool,

        /// Ceiling on uploads in flight (1..=32). `--type sourcemaps` only: a web build has one
        /// map per chunk, and each is an independent register + PUT pair, so a few-hundred-chunk
        /// app spent most of its upload time waiting on round-trips. Left unset, the ceiling
        /// scales with how many maps there are — one per 8, at least 4, at most 8 — and never
        /// exceeds the map count. That default stays modest on purpose: on a slow CI uplink the
        /// transfer is bandwidth-bound and more streams only add latency. Raise it if you have
        /// measured your own link; `--concurrency 1` restores strictly sequential uploads. An
        /// explicit `--uuid` forces sequential uploads whatever this says: it keys every map in
        /// the scan under one id, and those registrations must not race each other.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=32))]
        concurrency: Option<u16>,

        /// Treat "nothing to upload" as success instead of exit 10. `--type sourcemaps` only:
        /// a monorepo package built without maps, or a framework whose server output has none,
        /// is a legitimate no-op rather than a reason to fail the caller's build. A path that
        /// does not exist, or a directory that cannot be listed, is still an error.
        #[arg(long)]
        allow_empty: bool,

        /// Upload source maps WITHOUT their embedded original source. `--type sourcemaps` only.
        ///
        /// A map's `sourcesContent` carries your source verbatim, which is how a symbolicated crash
        /// shows source lines. Stripping it keeps file/line/column symbolication and drops the
        /// snippet, for teams who would rather their code did not leave the build machine. The map
        /// on disk is NOT modified — only the copy that is uploaded.
        #[arg(long)]
        strip_sources_content: bool,

        /// The app's own copies of the assemblies in PATHS. `--type portable-pdb` only.
        ///
        /// Unity's Mono Release builds ship no pdb, and with managed stripping on, the linker
        /// rewrites each dll (a new module id, the same method bodies). The runtime prints that
        /// shipped module id in every frame, so it is the key the symbols must carry. Point this at
        /// the directory holding the shipped dlls (`Library/Bee/artifacts/Android/ManagedStripped`,
        /// or `assets/bin/Data/Managed` of an unpacked APK); each assembly in PATHS is paired with
        /// the dll of the same file name there. Methods the build removed, or whose IL it changed,
        /// are left out and reported. Without it the dlls in PATHS are taken to be what ships
        /// (Unity with managed stripping disabled, where the two are identical).
        #[arg(long, value_name = "DIR")]
        shipped_dir: Option<PathBuf>,

        /// Also pick up files whose name ends in SUFFIX, in addition to the names the
        /// chosen `--type` already recognizes. Repeat the flag or comma-separate values;
        /// a missing leading `.` is added (`so.sym` = `.so.sym`).
        ///
        /// For a toolchain that starts emitting a new spelling before the CLI learns it.
        /// The suffix is matched against the end of the whole name, so multi-part suffixes
        /// such as `.so.sym` work. It only widens the NAME match: each type's content check
        /// still applies to what it picks up.
        ///
        /// Per type: `elf` — files in a scanned directory or entries in the
        /// native-debug-symbols zip (built in: `.so`, `.so.dbg`, `.so.sym`; each still
        /// needs a GNU build-id). `proguard` — files in a
        /// scanned directory (built in: `mapping*.txt`). `sourcemaps` — files in a scanned
        /// directory (built in: `.map`). `pdb` — files in a scanned directory, compared
        /// case-insensitively (built in: `.pdb`; each still needs the MSF container
        /// magic). `dsym` — bundle directories (built in: `.dSYM`; each still needs
        /// `Contents/Resources/DWARF`). `rust` — `.dSYM`-style bundle directories only:
        /// files are already identified by content whatever their name.
        /// `il2cpp-linemap` — files taken as the mappings JSON (built in:
        /// `LineNumberMappings.json`), with siblings resolved next to them.
        /// `portable-pdb` takes no extra suffixes (assemblies are `X.dll` beside `X.pdb`);
        /// passing one is an error.
        #[arg(long = "extension", value_name = "SUFFIX", value_delimiter = ',')]
        extensions: Vec<String>,

        /// Dry-run — discover and pack files but skip the HTTP upload.
        #[arg(long)]
        dry_run: bool,
    },

    /// Convert .NET assemblies and their portable PDBs to Bugsee's BMF mapping format.
    ///
    /// `--to bmf` writes one `<module id>.bmf` per assembly into `--output` (what
    /// `debug-files upload --type portable-pdb` uploads). `--to bsf` is not implemented.
    Convert {
        /// The compiler's output: directories (scanned recursively) or `.dll` / `.pdb` files.
        /// Every `X.dll` needs its portable `X.pdb` beside it; a dll with none (Unity's own
        /// assemblies) is skipped when scanning a directory.
        #[arg(required = true)]
        input: Vec<PathBuf>,

        /// Target format to convert to.
        #[arg(long, value_enum)]
        to: LegacyFormat,

        /// Directory to write the converted files to (created if missing).
        #[arg(long)]
        output: PathBuf,

        /// The app's own copies of the assemblies in INPUT, when the build rewrites them; see
        /// `debug-files upload --help`.
        #[arg(long, value_name = "DIR")]
        shipped_dir: Option<PathBuf>,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugFileType {
    /// Apple dSYM bundle (or a Mach-O inside one); deduplicated by Mach-O UUID.
    Dsym,
    /// Native ELF (Android NDK / Linux); also uploaded with a Breakpad transform.
    Elf,
    /// Windows PE (scaffold — not yet processed).
    Pe,
    /// Windows PDB — the debug info a `*-pc-windows-msvc` build emits next to
    /// the binary. Keyed by the PDB debug id (GUID + age).
    Pdb,
    /// .NET Portable PDB, for the Mono runtime (Unity Mono, Xamarin): each assembly and its
    /// `.pdb`, converted to a BMF mapping keyed by the module id (MVID) the runtime prints
    /// in its frames. PATHS are the compiler's output; see `--shipped-dir` for builds that rewrite
    /// the assemblies. A pdb that does not belong to its assembly exits 11 and uploads nothing.
    PortablePdb,
    /// Breakpad symbol file (scaffold — not yet processed).
    Breakpad,
    /// Android R8 / ProGuard `mapping.txt` (the default when `--type` is unset).
    Proguard,
    /// Rust (Cargo) project — discovers whichever debug format the target
    /// emitted: an Apple `.dSYM` bundle, a Windows `.pdb`, or the ELF binary
    /// itself keyed by its GNU build-id. Classification is by container magic,
    /// so a cross-compiled `target/<triple>/release` works from any host.
    /// Cargo intermediates (`deps/`, `build/`, `incremental/`, `.fingerprint/`)
    /// are skipped.
    Rust,
    /// JVM bytecode debug info (scaffold — not yet processed).
    Jvm,
    /// Source bundle (scaffold — not yet processed).
    Sourcebundle,
    /// WebAssembly debug info (scaffold — not yet processed).
    Wasm,
    /// JS source maps (React Native / web). Keyed by the debug-id embedded by
    /// `bugsee-cli sourcemaps inject` (or a caller-supplied `--uuid`). In a
    /// scanned directory, maps NAMED as stylesheet or type-declaration maps
    /// (`.css.map`, `.d.ts.map`, `.d.mts.map`, `.d.cts.map`) are skipped; any
    /// other map without a debug-id fails the run before anything is uploaded,
    /// and so does a scan that leaves nothing to upload.
    Sourcemaps,
    /// Unity IL2CPP `LineNumberMappings.json` (+ MethodMap / il2cppFileRoot)
    /// bundle. Keyed by the IL2CPP module UUID(s) (`libil2cpp` / UnityFramework);
    /// pass `--uuid` (comma-separated and/or repeated) and/or `--il2cpp-uuid`
    /// for multi-ABI. The mappings JSON is validated before anything is packed
    /// (`{cpp_path: {cs_path: {cpp_line: cs_line}}}` with integer line numbers);
    /// a corrupt or wrong file exits 11 and uploads nothing.
    Il2cppLinemap,
}

#[derive(ValueEnum, Debug, Clone, Copy)]
pub enum LegacyFormat {
    /// Convert to the BMF container (Bugsee Mapping File, for .NET / Mono).
    Bmf,
    /// Convert to the legacy BSF container (not implemented).
    Bsf,
}

pub async fn dispatch(
    cmd: DebugFilesCommand,
    endpoint: Option<String>,
    app_token: Option<String>,
) -> anyhow::Result<()> {
    match cmd {
        DebugFilesCommand::Upload {
            paths,
            r#type,
            version,
            build,
            uuid: uuid_override,
            shipped_dir,
            il2cpp_uuids,
            il2cpp_root,
            icon,
            no_zstd,
            zstd_level,
            force,
            concurrency,
            allow_empty,
            strip_sources_content,
            extensions,
            dry_run,
        } => {
            let kind = r#type.unwrap_or(DebugFileType::Proguard);
            match kind {
                DebugFileType::Proguard => {}
                DebugFileType::Rust => {}
                DebugFileType::Elf => {}
                DebugFileType::Dsym => {}
                DebugFileType::Pdb => {}
                DebugFileType::PortablePdb => {}
                DebugFileType::Sourcemaps => {}
                DebugFileType::Il2cppLinemap => {}
                other => {
                    return Err(config_invalid(format!(
                        "supported types are --type proguard, rust, elf, dsym, pdb, \
                         portable-pdb, sourcemaps, and il2cpp-linemap; got {other:?} (other formats \
                         are scaffold-only)"
                    )));
                }
            }

            let strategy = compress::resolve_strategy(no_zstd, zstd_level)?;
            let extra = ExtraSuffixes::parse(&extensions)?;
            if !extra.is_empty() {
                tracing::info!(extensions = ?extra.as_slice(), "also matching extra file-name suffixes");
            }

            // GNU build-ids (Android libil2cpp) are 40-hex, not UUID-shaped.
            // Only parse as Uuid for types that require a real UUID. `--uuid`
            // may be repeated (Append); non-il2cpp types take at most one.
            let parsed_override = if kind == DebugFileType::Il2cppLinemap
                || uuid_override.is_empty()
            {
                None
            } else if uuid_override.len() > 1 {
                return Err(config_invalid(
                    "--uuid may be repeated only for --type il2cpp-linemap; \
                     other types accept a single --uuid value",
                ));
            } else {
                Some(
                    Uuid::parse_str(&uuid_override[0])
                        .map_err(|e| input_invalid(format!("--uuid is not a valid UUID: {e}")))?,
                )
            };

            // Sourcemaps is the only type that uploads a batch of independent files, and the only
            // one for which "found nothing" can be a legitimate build shape. Silently ignoring
            // these elsewhere would leave a caller who passed --allow-empty to keep their build
            // green with exit 10 anyway.
            if kind != DebugFileType::Sourcemaps && allow_empty {
                return Err(config_invalid(
                    "--allow-empty is only valid for --type sourcemaps — every other type treats an empty input as a configuration mistake",
                ));
            }
            if kind != DebugFileType::Sourcemaps && strip_sources_content {
                return Err(config_invalid(
                    "--strip-sources-content is only valid for --type sourcemaps — no other symbol format embeds source",
                ));
            }
            if kind != DebugFileType::Sourcemaps && concurrency.is_some() {
                return Err(config_invalid(
                    "--concurrency is only valid for --type sourcemaps — no other type uploads a batch of independent files",
                ));
            }

            if kind != DebugFileType::Proguard && icon.is_some() {
                return Err(config_invalid(
                    "--icon is only valid for --type proguard (mapping files attach the launcher icon)",
                ));
            }
            if kind == DebugFileType::Dsym && parsed_override.is_some() {
                return Err(config_invalid(
                    "--uuid does not apply to --type dsym — the server extracts Mach-O UUIDs \
                     from the dSYM bundle itself, one per architecture slice",
                ));
            }
            if kind == DebugFileType::Pdb && parsed_override.is_some() {
                return Err(config_invalid(
                    "--uuid does not apply to --type pdb — the identity is the PDB's own \
                     debug id (GUID + age), read from the container; an override could \
                     never match what a crashing Windows module reports",
                ));
            }
            if kind == DebugFileType::PortablePdb && parsed_override.is_some() {
                return Err(config_invalid(
                    "--uuid does not apply to --type portable-pdb — the identity is the module \
                     id (MVID) of the shipped assembly, which is what the Mono runtime prints \
                     in every frame; an override could never match it",
                ));
            }
            if kind == DebugFileType::PortablePdb {
                if !extra.is_empty() {
                    return Err(config_invalid(
                        "--extension does not apply to --type portable-pdb — assemblies are \
                         matched as `X.dll` with a sibling `X.pdb`",
                    ));
                }
                if !il2cpp_uuids.is_empty() || il2cpp_root.is_some() {
                    return Err(config_invalid(
                        "--il2cpp-uuid and --il2cpp-root are only valid for --type il2cpp-linemap",
                    ));
                }
            }
            if kind != DebugFileType::PortablePdb && shipped_dir.is_some() {
                return Err(config_invalid(
                    "--shipped-dir is only valid for --type portable-pdb",
                ));
            }
            if kind == DebugFileType::Rust && parsed_override.is_some() {
                return Err(config_invalid(
                    "--uuid does not apply to --type rust — every Rust debug format carries \
                     its own identity (Mach-O UUID, PDB debug id, or GNU build-id), which is \
                     what the SDK reports for that module at crash time; an override could \
                     never match it",
                ));
            }

            if let Some(ref icon_path) = icon {
                if !icon_path.is_file() {
                    return Err(input_not_found(format!(
                        "--icon path does not exist or is not a file: {}",
                        icon_path.display()
                    )));
                }
            }

            let endpoint = endpoint.unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());
            let app_token = if dry_run {
                app_token.unwrap_or_default()
            } else {
                app_token.ok_or_else(|| {
                    config_invalid(
                        "--app-token (or BUGSEE_APP_TOKEN) is required when not in --dry-run mode",
                    )
                })?
            };

            if kind == DebugFileType::Elf {
                let uuid_for_elf = parsed_override.ok_or_else(|| {
                    // ELF symbols carry no inherent UUID at the archive level — the
                    // SDK's runtime-reported BUILD_UUID (from the asset channel) is
                    // the only key that ties symbols back to a crash. The caller
                    // (the Gradle plugin's NativeUploadTask) owns this value.
                    config_invalid(
                        "--uuid is required when --type elf (the resolved BUILD_UUID from the SDK's asset channel)",
                    )
                })?;
                return run_elf_upload(
                    &paths,
                    &endpoint,
                    &app_token,
                    &version,
                    &build,
                    uuid_for_elf,
                    force,
                    &extra,
                    dry_run,
                )
                .await;
            }

            if kind == DebugFileType::Dsym {
                return run_dsym_upload(
                    &paths, &endpoint, &app_token, &version, &build, strategy, force, &extra,
                    dry_run,
                )
                .await
                .map(|_| ());
            }

            if kind == DebugFileType::Pdb {
                return run_pdb_upload(
                    &paths, &endpoint, &app_token, &version, &build, strategy, force, &extra,
                    dry_run,
                )
                .await;
            }

            if kind == DebugFileType::PortablePdb {
                return super::portable_pdb::run_upload(
                    &paths,
                    shipped_dir.as_deref(),
                    &endpoint,
                    &app_token,
                    &version,
                    &build,
                    strategy,
                    force,
                    dry_run,
                )
                .await;
            }

            if kind == DebugFileType::Rust {
                return run_rust_upload(
                    &paths, &endpoint, &app_token, &version, &build, strategy, force, &extra,
                    dry_run,
                )
                .await;
            }

            if kind == DebugFileType::Sourcemaps {
                return run_sourcemap_upload(
                    &paths,
                    &endpoint,
                    &app_token,
                    &version,
                    &build,
                    parsed_override,
                    strategy,
                    force,
                    concurrency.map(usize::from),
                    allow_empty,
                    dry_run,
                    strip_sources_content,
                    &extra,
                )
                .await;
            }

            if kind == DebugFileType::Il2cppLinemap {
                let mut uuid_args = uuid_override;
                uuid_args.extend(il2cpp_uuids);
                return run_il2cpp_linemap_upload(
                    &paths,
                    &endpoint,
                    &app_token,
                    &version,
                    &build,
                    &uuid_args,
                    il2cpp_root.as_deref(),
                    strategy,
                    force,
                    &extra,
                    dry_run,
                )
                .await;
            }

            run_proguard_upload(
                &paths,
                &endpoint,
                &app_token,
                &version,
                &build,
                parsed_override,
                icon.as_deref(),
                strategy,
                &extra,
                dry_run,
            )
            .await
        }
        DebugFilesCommand::Convert {
            input,
            to,
            output,
            shipped_dir,
        } => match to {
            LegacyFormat::Bmf => {
                super::portable_pdb::run_convert(&input, shipped_dir.as_deref(), &output)
            }
            LegacyFormat::Bsf => Err(config_invalid(
                "--to bsf is not implemented; only --to bmf is supported",
            )),
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_proguard_upload(
    paths: &[PathBuf],
    endpoint: &str,
    app_token: &str,
    version: &str,
    build: &str,
    uuid_override: Option<Uuid>,
    icon: Option<&std::path::Path>,
    strategy: Strategy,
    extra: &ExtraSuffixes,
    dry_run: bool,
) -> anyhow::Result<()> {
    let candidates = discover_mappings(paths, extra)?;
    if candidates.is_empty() {
        return scan::empty_input("mapping files", paths, "", false);
    }

    let client = if dry_run {
        None
    } else {
        Some(http::build_client()?)
    };

    let mut uploaded = 0u32;
    let mut already_existed = 0u32;
    for mapping in candidates {
        tracing::info!(path = %mapping.display(), "processing mapping");
        let identity = proguard::identify(&mapping)?;
        let resolved_uuid = match uuid_override {
            Some(supplied) => {
                if supplied != identity.debug_id {
                    tracing::warn!(
                        supplied = %supplied,
                        computed = %identity.debug_id,
                        "supplied --uuid differs from the CLI-computed debug-id; using \
                         the supplied value (this is normal when the caller owns the \
                         UUID upstream, but may indicate algorithm drift if not)."
                    );
                } else {
                    tracing::debug!(
                        uuid = %supplied,
                        "supplied --uuid matches the CLI-computed debug-id"
                    );
                }
                supplied
            }
            None => identity.debug_id,
        };
        tracing::info!(
            uuid = %resolved_uuid,
            sha1 = %identity.content_sha1_hex,
            "identified"
        );

        let tmpdir = tempfile::tempdir()?;
        let zip_path = tmpdir.path().join(format!("{}.zip", resolved_uuid));

        // Build entry list. Order matches the existing Kotlin layout:
        // mapping.txt first, icon (if any) second.
        let icon_entry_name;
        let entries: Vec<ZipEntry<'_>> = if let Some(icon_path) = icon {
            let ext = icon_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("bin");
            icon_entry_name = format!("icon.{ext}");
            vec![
                ZipEntry::compressed("mapping.txt", &mapping),
                ZipEntry::compressed(&icon_entry_name, icon_path),
            ]
        } else {
            vec![ZipEntry::compressed("mapping.txt", &mapping)]
        };

        let zip_size = compress::pack_entries(&entries, &zip_path, strategy)?;
        tracing::info!(zip_size, entries = entries.len(), ?strategy, "packed");

        if dry_run {
            tracing::info!(
                "dry-run: would POST metadata + PUT {} ({} bytes)",
                zip_path.display(),
                zip_size
            );
            continue;
        }

        let resolved_uuid_str = resolved_uuid.to_string();
        let metadata = presigned::Metadata {
            uuid: Some(&resolved_uuid_str),
            version,
            build,
            hash: Some(&identity.content_sha1_hex),
            transform: None,
            format: Some("mapping"),
            uuids: None,
            overwrite: None,
            format_variant: None,
            replace_if_richer: None,
        };
        let client = client.as_ref().expect("client constructed when !dry_run");
        let outcome = presigned::upload(
            client,
            RetryPolicy::default(),
            endpoint,
            app_token,
            &metadata,
            &zip_path,
        )
        .await?;
        match outcome {
            presigned::Outcome::Uploaded => {
                uploaded += 1;
                tracing::info!(uuid = %resolved_uuid, "uploaded");
            }
            presigned::Outcome::AlreadyExists => {
                already_existed += 1;
                tracing::info!(uuid = %resolved_uuid, "already on server, skipped");
            }
        }
    }

    if dry_run {
        tracing::info!("dry-run complete");
    } else {
        tracing::info!(uploaded, already_existed, "upload complete");
    }
    Ok(())
}

fn discover_mappings(paths: &[PathBuf], extra: &ExtraSuffixes) -> anyhow::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_file() {
            // Explicit file — trust the user.
            out.push(p.clone());
            continue;
        }
        if !p.is_dir() {
            tracing::warn!(path = %p.display(), "path does not exist or is not a file/dir; skipping");
            continue;
        }
        let entries = scan::files(p, OnError::Warn, Links::WithinRoot)
            .map_err(|e| scan::unreadable_root(p, &e))?;
        // `Warn` never yields an `Err`, so `flatten` drops nothing.
        out.extend(
            entries
                .flatten()
                .filter(|entry| {
                    let name = entry.file_name().to_string_lossy();
                    proguard::looks_like_mapping_filename(name.as_ref())
                        || extra.matches(name.as_ref())
                })
                .map(|entry| entry.into_path()),
        );
    }
    // Once, across every root: a link under one root may point into another.
    Ok(scan::dedup_same_file(out, |p| p.as_path(), |_| true))
}

/// A source-map upload candidate, and whether the caller named it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SourcemapCandidate {
    path: PathBuf,
    /// Passed as a file argument rather than reached by walking a directory.
    explicit: bool,
}

/// Discover `.map` source-map files under the given paths. Explicit file
/// arguments are trusted as-is (regardless of extension) so a caller can point
/// at a single non-`.map`-named map; directories are walked for `*.map` and any
/// `extra` suffix.
fn discover_sourcemaps(
    paths: &[PathBuf],
    extra: &ExtraSuffixes,
) -> anyhow::Result<Vec<SourcemapCandidate>> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_file() {
            out.push(SourcemapCandidate {
                path: p.clone(),
                explicit: true,
            });
            continue;
        }
        if !p.is_dir() {
            tracing::warn!(path = %p.display(), "path does not exist or is not a file/dir; skipping");
            continue;
        }
        // Sorted by the scanner, so a batch is processed in the same order on every
        // run and platform: a log from one CI run then describes the next one too.
        let entries = scan::files(p, OnError::Warn, Links::WithinRoot)
            .map_err(|e| scan::unreadable_root(p, &e))?;
        out.extend(
            entries
                .flatten()
                .filter(|entry| {
                    entry.path().extension().and_then(|e| e.to_str()) == Some("map")
                        || extra.matches_path(entry.path())
                })
                .map(|entry| SourcemapCandidate {
                    path: entry.into_path(),
                    explicit: false,
                }),
        );
    }
    // Once, across every root: a link under one root may point into another.
    Ok(scan::dedup_same_file(
        out,
        |c| c.path.as_path(),
        |c| c.explicit,
    ))
}

/// Find `.pdb` files under `paths`.
///
/// An explicitly-passed file is trusted as-is (so a bad one produces a clear
/// parse error rather than a silent skip); a directory is walked and each
/// candidate confirmed by its MSF container magic rather than by extension —
/// a Rust `*-pc-windows-msvc` build drops the PDB next to the `.exe` in
/// `target/<profile>/`, alongside plenty of unrelated files.
fn discover_pdbs(paths: &[PathBuf], extra: &ExtraSuffixes) -> anyhow::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for p in paths {
        if p.is_file() {
            if seen.insert(p.clone()) {
                out.push(p.clone());
            }
            continue;
        }
        if !p.is_dir() {
            tracing::warn!(path = %p.display(), "not a file or directory; skipping");
            continue;
        }
        let entries = scan::files(p, OnError::Warn, Links::WithinRoot)
            .map_err(|e| scan::unreadable_root(p, &e))?;
        for entry in entries.flatten() {
            let ep = entry.path();
            // Extension first (cheap), then confirm the container magic. The
            // comparison is case-insensitive: Windows filesystems are, and
            // older MSVC/CMake tooling emits `APP.PDB`.
            let named_pdb = ep
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pdb"));
            if !(named_pdb || extra.matches_ignore_ascii_case(&entry.file_name().to_string_lossy()))
            {
                continue;
            }
            if pdb::looks_like_pdb(ep) && seen.insert(ep.to_path_buf()) {
                out.push(ep.to_path_buf());
            }
        }
    }
    // Once, across every root: a link under one root may point into another.
    Ok(scan::dedup_same_file(out, |p| p.as_path(), |_| true))
}

/// Pack and upload one or more Windows `.pdb` files, keyed by their debug id.
///
/// The debug id (GUID + age) is the identity a Windows module reports at crash
/// time and the key the worker stores (`symbolfiles/pdb.py`, same `symbolic`
/// major) — so producer and consumer agree by construction. Each PDB is packed
/// as a single Zstd entry; the worker auto-detects the `pdb` format from the
/// unzipped container and re-derives the same debug id.
///
/// Because the debug id is declared up front, the server can dedup BEFORE
/// signing an upload URL — `force` (-> `overwrite`) is what bypasses that skip.
#[allow(clippy::too_many_arguments)]
async fn run_pdb_upload(
    paths: &[PathBuf],
    endpoint: &str,
    app_token: &str,
    version: &str,
    build: &str,
    strategy: Strategy,
    force: bool,
    extra: &ExtraSuffixes,
    dry_run: bool,
) -> anyhow::Result<()> {
    let candidates = discover_pdbs(paths, extra)?;
    if candidates.is_empty() {
        return scan::empty_input(".pdb files", paths, "", false);
    }
    tracing::info!(count = candidates.len(), "discovered PDB files");

    let client = if dry_run {
        None
    } else {
        Some(http::build_client()?)
    };
    let work_dir = tempfile::tempdir()?;

    let mut uploaded = 0u32;
    let mut already_existed = 0u32;
    let mut skipped = 0u32;
    for pdb_path in &candidates {
        let identity = match pdb::identify(pdb_path) {
            Ok(id) => id,
            Err(e) => {
                tracing::warn!(path = %pdb_path.display(), error = %e, "not a readable PDB; skipping");
                skipped += 1;
                continue;
            }
        };
        // In practice a PDB carries exactly one object; key on the first and log
        // any others so a surprising multi-object container is visible.
        let primary = &identity.slices[0];
        for extra in identity.slices.iter().skip(1) {
            tracing::warn!(uuid = %extra.uuid, arch = %extra.arch, "ignoring extra PDB object");
        }
        tracing::info!(
            path = %pdb_path.display(),
            debug_id = %primary.uuid,
            arch = %primary.arch,
            "identified PDB",
        );

        let entry_name = pdb_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("app.pdb");
        let zip_path = work_dir.path().join(format!("{entry_name}.zip"));
        compress::pack_single_entry(pdb_path, entry_name, &zip_path, strategy)?;
        let hash = elf::sha1_hex_of_file(&zip_path)?;

        if dry_run {
            tracing::info!(path = %pdb_path.display(), debug_id = %primary.uuid, "dry-run: not uploading");
            uploaded += 1;
            continue;
        }

        let metadata = presigned::Metadata {
            uuid: Some(&primary.uuid),
            version,
            build,
            hash: Some(&hash),
            transform: None,
            format: Some("pdb"),
            uuids: None,
            overwrite: if force { Some(true) } else { None },
            format_variant: None,
            replace_if_richer: None,
        };
        let outcome = presigned::upload(
            client.as_ref().expect("client built when not dry-run"),
            RetryPolicy::default(),
            endpoint,
            app_token,
            &metadata,
            &zip_path,
        )
        .await?;
        match outcome {
            presigned::Outcome::Uploaded => {
                tracing::info!(debug_id = %primary.uuid, "uploaded");
                uploaded += 1;
            }
            presigned::Outcome::AlreadyExists => {
                tracing::info!(debug_id = %primary.uuid, "already on server, skipped");
                already_existed += 1;
            }
        }
    }

    tracing::info!(uploaded, already_existed, skipped, "PDB upload complete");
    if uploaded == 0 && already_existed == 0 {
        return Err(input_invalid("no PDB files could be identified"));
    }
    Ok(())
}

/// Discover and upload a Cargo project's debug symbols, whatever format the
/// target produced.
///
/// A Rust project has no single symbol format — it is a `.dSYM` for Apple
/// targets, a `.pdb` for `*-pc-windows-msvc`, and the ELF binary itself
/// (keyed by its GNU build-id) for Linux/Android. Requiring the user to know
/// which, and to name paths inside `target/`, is the ergonomic gap this closes:
/// point at `target/release` (or a cross-compiled `target/<triple>/release`)
/// and each discovered artifact is routed to the same upload path its
/// `--type`-specific command would use. Classification is by container magic,
/// so a Linux binary cross-compiled on a Mac is still recognized as ELF.
///
/// The preflight is the other half. Every format has a Cargo setting that, if
/// missing, yields an upload that succeeds and then resolves nothing — no
/// DWARF (`debug = 0`), no `.dSYM` (`split-debuginfo` not `"packed"`), no
/// build-id (missing `-Wl,--build-id`). Each near-miss found during the walk is
/// reported with the exact stanza that fixes it, and a walk that finds nothing
/// uploadable fails with the full recipe rather than a bare "not found".
#[allow(clippy::too_many_arguments)]
async fn run_rust_upload(
    paths: &[PathBuf],
    endpoint: &str,
    app_token: &str,
    version: &str,
    build: &str,
    strategy: Strategy,
    force: bool,
    extra: &ExtraSuffixes,
    dry_run: bool,
) -> anyhow::Result<()> {
    let findings = rust::discover(paths, extra);

    tracing::info!(
        dsyms = findings.dsyms.len(),
        pdbs = findings.pdbs.len(),
        elves = findings.elves.len(),
        "discovered Rust debug symbols"
    );

    // Advice is emitted BEFORE the uploads: a partially-configured build (say,
    // a dSYM present but `debug = 0`) still uploads, and the warning must not
    // scroll past underneath a wall of upload logs.
    for line in rust::preflight_advice(&findings) {
        tracing::warn!("{line}");
    }

    if findings.is_empty() {
        return Err(input_not_found(rust::nothing_found_advice(paths)));
    }

    // Each format keeps its own upload semantics — dSYM and PDB declare their
    // identity up front so the server can dedup before a byte is packed, while
    // ELF is keyed per-file by build-id with the Breakpad transform.
    if !findings.dsyms.is_empty() {
        run_dsym_upload(
            &findings.dsyms,
            endpoint,
            app_token,
            version,
            build,
            strategy,
            force,
            extra,
            dry_run,
        )
        .await?;
    }
    if !findings.pdbs.is_empty() {
        run_pdb_upload(
            &findings.pdbs,
            endpoint,
            app_token,
            version,
            build,
            strategy,
            force,
            extra,
            dry_run,
        )
        .await?;
    }
    if !findings.elves.is_empty() {
        run_rust_elf_upload(
            &findings.elves,
            endpoint,
            app_token,
            version,
            build,
            strategy,
            force,
            dry_run,
        )
        .await?;
    }

    tracing::info!(
        artifacts = findings.uploadable_count(),
        "Rust symbol upload complete"
    );
    Ok(())
}

/// Upload loose ELF binaries, one symbol document per file, keyed by build-id.
///
/// Distinct from [`run_elf_upload`], which takes AGP's pre-built
/// `native-debug-symbols.zip`: a Cargo build produces the binary directly on
/// disk, with no archive to unpack and no caller-supplied `--uuid` — the GNU
/// build-id inside each file is the identity, and it is the same value the
/// Rust SDK reports for that module at crash time.
#[allow(clippy::too_many_arguments)]
async fn run_rust_elf_upload(
    candidates: &[rust::ElfCandidate],
    endpoint: &str,
    app_token: &str,
    version: &str,
    build: &str,
    strategy: Strategy,
    force: bool,
    dry_run: bool,
) -> anyhow::Result<()> {
    let client = if dry_run {
        None
    } else {
        Some(http::build_client()?)
    };
    let work_dir = tempfile::tempdir()?;

    let mut uploaded = 0u32;
    let mut already_existed = 0u32;
    for (i, cand) in candidates.iter().enumerate() {
        tracing::info!(
            path = %cand.path.display(),
            build_id = %cand.build_id,
            arch = %cand.arch,
            debug_info = cand.has_debug_info,
            "identified ELF",
        );

        let entry_name = cand
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("binary");
        // Index-prefix the staging ZIP: two targets in one tree can share a
        // basename (`target/<triple-a>/release/app`, `.../<triple-b>/...`) and
        // would otherwise write the same staging path.
        let zip_path = work_dir.path().join(format!("{i}_{entry_name}.zip"));
        compress::pack_single_entry(&cand.path, entry_name, &zip_path, strategy)?;
        let hash = elf::sha1_hex_of_file(&zip_path)?;

        if dry_run {
            tracing::info!(
                path = %cand.path.display(),
                build_id = %cand.build_id,
                "dry-run: not uploading"
            );
            uploaded += 1;
            continue;
        }

        let metadata = presigned::Metadata {
            uuid: Some(&cand.build_id),
            version,
            build,
            hash: Some(&hash),
            transform: Some("breakpad"),
            format: Some("elf"),
            uuids: None,
            overwrite: if force { Some(true) } else { None },
            format_variant: None,
            replace_if_richer: None,
        };
        let outcome = presigned::upload(
            client.as_ref().expect("client built when not dry-run"),
            RetryPolicy::default(),
            endpoint,
            app_token,
            &metadata,
            &zip_path,
        )
        .await?;
        match outcome {
            presigned::Outcome::Uploaded => {
                tracing::info!(build_id = %cand.build_id, "uploaded");
                uploaded += 1;
            }
            presigned::Outcome::AlreadyExists => {
                tracing::info!(build_id = %cand.build_id, "already on server, skipped");
                already_existed += 1;
            }
        }
    }

    tracing::info!(uploaded, already_existed, "ELF upload complete");
    Ok(())
}

/// Recursively discover `.dSYM` bundles under the given paths. An explicit
/// `.dSYM` directory is taken as-is; a directory is walked for any `*.dSYM`
/// bundle (a directory named `*.dSYM` with a `Contents/Resources/DWARF`
/// subdirectory). The recursive scan lets a caller point at an Xcode archive's
/// `dSYMs/` folder (or a whole DerivedData tree) instead of enumerating bundles
/// itself. De-duplicated.
pub(crate) fn discover_dsyms(
    paths: &[PathBuf],
    extra: &ExtraSuffixes,
) -> anyhow::Result<Vec<PathBuf>> {
    let has_dsym_name = |p: &std::path::Path| {
        p.extension().and_then(|e| e.to_str()) == Some("dSYM") || extra.matches_path(p)
    };
    let is_dsym_bundle = |p: &std::path::Path| {
        p.is_dir()
            && has_dsym_name(p)
            && p.join("Contents").join("Resources").join("DWARF").is_dir()
    };

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for p in paths {
        // Explicit `.dSYM` bundle — trust it as-is (even if the DWARF subdir
        // is missing, so the caller gets a clear identify error later rather
        // than a silent skip).
        if p.is_dir() && has_dsym_name(p) {
            if seen.insert(p.clone()) {
                out.push(p.clone());
            }
            continue;
        }
        if !p.is_dir() {
            tracing::warn!(path = %p.display(), "not a .dSYM bundle or a directory; skipping");
            continue;
        }
        let entries = scan::walk(p, OnError::Warn).map_err(|e| scan::unreadable_root(p, &e))?;
        for entry in entries.flatten() {
            let ep = entry.path();
            if entry.file_type().is_dir() && is_dsym_bundle(ep) && seen.insert(ep.to_path_buf()) {
                out.push(ep.to_path_buf());
            }
        }
    }
    Ok(out)
}

/// Upload native libraries from one or more inputs: AGP's
/// `native-debug-symbols.zip` and/or directories walked recursively. Each
/// library becomes its own symbol document keyed by its GNU build-id.
#[allow(clippy::too_many_arguments)]
/// Max concurrent per-`.so` register+upload pipelines. A native archive can hold
/// dozens of libraries across ABIs; uploading them serially would dominate CI
/// time, so each `.so` runs its own (pack → register → dedup-or-PUT) pipeline
/// and they execute in parallel, bounded here.
const ELF_UPLOAD_CONCURRENCY: usize = 6;

/// How the default upload concurrency scales: one more upload in flight per this many maps.
///
/// `--concurrency` sets a CEILING, not a fixed width — `buffer_unordered` never opens more uploads
/// than there are maps, so a 3-map build already runs 3 at a time whatever the ceiling says. What
/// the ceiling should be depends on how much there is to send: a handful of maps is over in one
/// round-trip either way, while a chunked web app is where the waiting lives. Measured against a
/// mock with 50 ms of latency, 200 maps: 6.30 s at 4, 4.77 s at 6, 3.07 s at 12, 1.91 s at 24.
/// Every extra connection is also load on a shared API (whose throttling the metadata POST answers
/// with a 429) and bandwidth contention on a thin CI uplink, so the ramp is gentle and capped well
/// below the fastest value measured on a fast link.
const MAPS_PER_UPLOAD_SLOT: usize = 8;

/// Floor for the scaled default: below this, concurrency is bounded by the map count anyway.
const MIN_DEFAULT_UPLOAD_CONCURRENCY: usize = 4;

/// Ceiling for the scaled default. Deliberately conservative rather than the fastest value measured
/// here: on a fat link more streams keep helping (200 maps at 50 ms: 3.07 s at 12, 1.91 s at 24),
/// but the machine that suffers most from serial uploads is a CI box on a thin uplink, where the
/// transfer is bandwidth-bound and extra streams only add queueing and latency to each one. 8 keeps
/// most of the win on a good link without gambling on a bad one. `--concurrency N` (up to 32) is
/// there for anyone who has measured their own.
const MAX_DEFAULT_UPLOAD_CONCURRENCY: usize = 8;

/// The default ceiling for `map_count` maps: `map_count / MAPS_PER_UPLOAD_SLOT`, clamped.
fn default_upload_concurrency(map_count: usize) -> usize {
    map_count.div_ceil(MAPS_PER_UPLOAD_SLOT).clamp(
        MIN_DEFAULT_UPLOAD_CONCURRENCY,
        MAX_DEFAULT_UPLOAD_CONCURRENCY,
    )
}

/// Shared, cheaply-copyable parameters for a single `.so` upload pipeline.
#[derive(Clone, Copy)]
struct ElfUploadCtx<'a> {
    endpoint: &'a str,
    app_token: &'a str,
    version: &'a str,
    build: &'a str,
    strategy: Strategy,
    force: bool,
}

#[allow(clippy::too_many_arguments)]
async fn run_elf_upload(
    paths: &[PathBuf],
    endpoint: &str,
    app_token: &str,
    version: &str,
    build: &str,
    build_uuid: Uuid,
    force: bool,
    extra: &ExtraSuffixes,
    dry_run: bool,
) -> anyhow::Result<()> {
    if paths.is_empty() {
        return Err(input_not_found("no input paths supplied"));
    }
    // `build_uuid` (the SDK's runtime BUILD_UUID) is NO LONGER the native
    // symbol identity — each `.so` is keyed by its OWN GNU build-id (one file →
    // one symbol document → one S3 object). The BUILD_UUID belongs to the
    // ProGuard mapping; reusing it for native symbols was the source of the
    // symbol-record collision. Retained for call-site compatibility + logged
    // for correlation only.
    tracing::debug!(build_uuid = %build_uuid, "native upload (per-.so build-id keyed)");

    let client = if dry_run {
        None
    } else {
        Some(http::build_client()?)
    };
    let strategy = compress::Strategy::default();
    let ctx = ElfUploadCtx {
        endpoint,
        app_token,
        version,
        build,
        strategy,
        force,
    };

    let mut uploaded = 0u32;
    let mut already_existed = 0u32;
    // Skipped libraries that carry full debug info (`.so` / `.so.dbg`). The
    // server dedups on build-id alone, so one of these may have been skipped in
    // favour of an earlier `SYMBOL_TABLE` (`.so.sym`) upload of the same library.
    let mut upgraded = 0u32;
    let mut full_already_existed = 0u32;
    let mut skipped_no_build_id = 0u32;

    // Collect from EVERY input first so the one-per-build-id preference spans
    // paths (e.g. the same library under two variant folders), then upload once.
    let work_dir = tempfile::tempdir()?;
    let mut libs: Vec<elf::ElfLib> = Vec::new();
    for (n, input) in paths.iter().enumerate() {
        tracing::info!(path = %input.display(), "scanning for native libraries");
        // Own extraction dir per input: zip entries are staged as `<index>_<base>`,
        // and indices restart at 0 in every archive.
        let input_dir = work_dir.path().join(n.to_string());
        std::fs::create_dir_all(&input_dir)?;
        let found = elf::collect_libs(input, &input_dir, extra).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound && !input.exists() {
                input_not_found(format!("{} does not exist", input.display()))
            } else if input.is_dir() {
                input_invalid(format!("cannot scan {}: {e}", input.display()))
            } else {
                let hint = if input.extension().is_some_and(|x| x == "so") {
                    " (a single library is not accepted: pass its directory)"
                } else {
                    ""
                };
                input_invalid(format!(
                    "--type elf expects a directory or a native-debug-symbols zip; \
                     cannot read {}: {e}{hint}",
                    input.display()
                ))
            }
        })?;
        if found.is_empty() && input.is_dir() {
            // A directory is the build's own output: empty usually means a
            // miswired path or a task that ran before the libraries were merged,
            // and exit 0 would let the build go green with no native symbols.
            // (An empty ZIP stays a warning, as it always was.)
            let has_zip = std::fs::read_dir(input).is_ok_and(|mut d| {
                d.any(|e| e.is_ok_and(|e| e.path().extension().is_some_and(|x| x == "zip")))
            });
            let hint = if has_zip {
                " (it contains a .zip: zips inside a directory are not opened; pass the zip itself)"
            } else {
                ""
            };
            return Err(scan::nothing_found(
                ".so / .so.dbg / .so.sym files (or --extension suffix)",
                std::slice::from_ref(input),
                hint,
            ));
        }
        if found.is_empty() {
            // Nothing even matched by name — the one case `--extension` fixes.
            // Ahead of the dry-run exit: a dry run is how a caller checks this.
            tracing::warn!(
                path = %input.display(),
                "no files named .so / .so.dbg / .so.sym (or an --extension suffix) — \
                 nothing to upload. If your toolchain emits another suffix, pass it \
                 with --extension"
            );
        }
        libs.extend(found);
    }

    let libs = elf::keep_richest_per_build_id(libs);
    let total = libs.len();

    // A `.so` with no GNU build-id can never be matched at crash time, so
    // warn + skip rather than fake an identity (never the build UUID).
    let mut uploadable: Vec<elf::ElfLib> = Vec::new();
    for lib in libs {
        if lib.build_id.is_some() {
            uploadable.push(lib);
        } else {
            skipped_no_build_id += 1;
            tracing::warn!(
                lib = %lib.name,
                arch = %lib.arch,
                "native library has no GNU build-id; skipping — it cannot be \
                 symbolicated. Build the library with -Wl,--build-id."
            );
        }
    }
    tracing::info!(
        libraries = total,
        uploadable = uploadable.len(),
        "collected native libraries"
    );

    if total == 0 {
        // Already warned per input above.
    } else if dry_run {
        tracing::info!(
            "dry-run: would register + upload {} libraries",
            uploadable.len()
        );
    } else if uploadable.is_empty() {
        tracing::warn!("no native libraries with a GNU build-id — nothing to upload");
    } else {
        let client = client.as_ref().expect("client constructed when !dry_run");

        // Run each `.so`'s pack → register → dedup-or-PUT pipeline concurrently.
        let outcomes: Vec<(
            Option<&'static str>,
            anyhow::Result<presigned::UploadDetail>,
        )> = futures_util::stream::iter(uploadable.into_iter().enumerate())
            .map(|(i, lib)| {
                let client = client.clone();
                let work = work_dir.path().to_path_buf();
                async move {
                    let variant = lib.format_variant();
                    let detail = upload_one_so(&client, ctx, &lib, i, &work).await;
                    (variant, detail)
                }
            })
            .buffer_unordered(ELF_UPLOAD_CONCURRENCY)
            .collect()
            .await;

        for (variant, detail) in outcomes {
            let detail = detail?;
            match detail.outcome {
                presigned::Outcome::Uploaded => {
                    uploaded += 1;
                    if detail.upgraded {
                        upgraded += 1;
                    }
                }
                presigned::Outcome::AlreadyExists => {
                    already_existed += 1;
                    // A full-debug-info library skipped WITHOUT the server saying what
                    // it holds: a server that predates `replace_if_richer` (a current
                    // one replaces a poorer copy, or reports the richer one it keeps).
                    if variant == Some("dwarf") && detail.stored.is_none() {
                        full_already_existed += 1;
                    }
                }
            }
        }
    }

    if dry_run {
        tracing::info!("dry-run complete");
    } else {
        tracing::info!(
            uploaded,
            upgraded,
            already_existed,
            skipped_no_build_id,
            "native upload complete"
        );
        // A current server replaces a poorer stored copy on its own, so this
        // only fires against one that predates that: it skipped a library with
        // debug info without saying what it holds, and `--force` is then the
        // only way to replace it (it re-sends every library, so it is not the default).
        if full_already_existed > 0 && !force {
            tracing::info!(
                libraries = full_already_existed,
                "full-debug-info libraries were skipped as already on the server; if \
                 they were previously uploaded with ndk.debugSymbolLevel = \
                 'SYMBOL_TABLE' (.so.sym, no line info), this server cannot upgrade \
                 them on its own — re-run with --force to replace them"
            );
        }
    }
    Ok(())
}

/// Pack a single `.so` into its own upload ZIP and register+upload it, keyed by
/// its GNU build-id with `transform = "breakpad"`. The server dedups on the
/// build-id: an unchanged library already on the server returns `AlreadyExists`
/// (16004) and the bytes are never transferred.
async fn upload_one_so(
    client: &reqwest::Client,
    ctx: ElfUploadCtx<'_>,
    lib: &elf::ElfLib,
    index: usize,
    work_dir: &Path,
) -> anyhow::Result<presigned::UploadDetail> {
    let build_id = lib
        .build_id
        .as_deref()
        .expect("uploadable libs are filtered to Some(build_id)");
    let entry_name = Path::new(&lib.name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("lib.so");

    // Name the staging ZIP by the caller's per-library index, unique within the
    // run. Keying it on `build_id` would collide under the concurrent
    // `buffer_unordered` upload if two libraries shared a build-id, and the
    // basename alone collides across ABIs (a directory scan reads libraries in
    // place, so `lib/arm64-v8a/libfoo.so` and `lib/x86_64/libfoo.so` both end
    // in `libfoo.so`) — two tasks would `File::create` the same path and
    // interleave writes into a corrupt ZIP with the wrong SHA-1.
    let zip_path = work_dir.join(format!("{index}_{entry_name}.zip"));
    compress::pack_single_entry(&lib.path, entry_name, &zip_path, ctx.strategy)?;
    let hash = elf::sha1_hex_of_file(&zip_path)?;

    let metadata = presigned::Metadata {
        uuid: Some(build_id),
        version: ctx.version,
        build: ctx.build,
        hash: Some(&hash),
        transform: Some("breakpad"),
        format: Some("elf"),
        uuids: None,
        overwrite: if ctx.force { Some(true) } else { None },
        // Declare how rich this file is and let the server decide whether it
        // beats what it holds: a `symtab` -> `dwarf` upgrade transfers once, an
        // unchanged or poorer library transfers nothing. `--force` (overwrite)
        // still means "always replace".
        format_variant: lib.format_variant(),
        // Sent for EVERY library, not only `dwarf` ones. The server never lets a
        // `symtab` replace anything (a stored copy with no variant is replaceable only
        // by `dwarf`), so this cannot downgrade. It also opts a plain Android app out
        // of the legacy find-or-update, which has no duplicate check: without it an
        // unchanged symbol-table library would re-transfer on every build.
        replace_if_richer: Some(true),
    };
    let detail = presigned::upload_detailed(
        client,
        RetryPolicy::default(),
        ctx.endpoint,
        ctx.app_token,
        &metadata,
        &zip_path,
    )
    .await?;
    match detail.outcome {
        presigned::Outcome::Uploaded if detail.upgraded => {
            tracing::info!(
                lib = %lib.name,
                build_id,
                "uploaded (upgraded SYMBOL_TABLE -> FULL)"
            )
        }
        presigned::Outcome::Uploaded => {
            tracing::info!(lib = %lib.name, build_id, "uploaded")
        }
        // The server said what it keeps: it is the same as, or richer than, this file.
        presigned::Outcome::AlreadyExists if detail.stored.is_some() => {
            tracing::info!(
                lib = %lib.name,
                build_id,
                stored = detail.stored.map(presigned::Variant::as_str),
                "already on server at the same or better level, skipped"
            )
        }
        // It did not say (a server that predates this, or a copy with no variant), so
        // all that is known is that the build-id is held.
        presigned::Outcome::AlreadyExists => {
            tracing::info!(lib = %lib.name, build_id, "already on server, skipped")
        }
    }
    Ok(detail)
}

/// Pack and upload a Unity IL2CPP LineNumberMappings bundle.
///
/// Requires one or more module UUID(s) (`--uuid` / `--il2cpp-uuid`) — typically
/// all Android ABI build-ids for `libil2cpp.so`, or the UnityFramework Mach-O
/// UUID(s). Siblings `MethodMap.tsv` and `il2cppFileRoot.txt` are packed when
/// present next to the JSON.
#[allow(clippy::too_many_arguments)]
async fn run_il2cpp_linemap_upload(
    paths: &[PathBuf],
    endpoint: &str,
    app_token: &str,
    version: &str,
    build: &str,
    uuid_args: &[String],
    il2cpp_root: Option<&Path>,
    strategy: Strategy,
    force: bool,
    extra: &ExtraSuffixes,
    dry_run: bool,
) -> anyhow::Result<()> {
    let uuids = il2cpp_linemap::parse_uuids(uuid_args)?;
    let bundles = il2cpp_linemap::discover(paths, extra)?;
    il2cpp_linemap::require_bundles(paths, &bundles)?;

    if bundles.len() > 1 {
        return Err(input_invalid(format!(
            "found {} LineNumberMappings.json bundles under the given paths; \
             refuse to apply one UUID list to multiple maps (pass a single \
             bundle path, or upload each map separately with its own --uuid)",
            bundles.len()
        )));
    }

    let client = if dry_run {
        None
    } else {
        Some(http::build_client()?)
    };

    let mut uploaded = 0u32;
    let mut already_existed = 0u32;
    for bundle in &bundles {
        let _ = il2cpp_linemap::read_file_root(bundle, il2cpp_root)?;
        // Corrupt mappings must fail HERE, before anything is packed or sent.
        let mappings = il2cpp_linemap::validate_mappings(&bundle.json_path)?;
        tracing::info!(
            cpp_files = mappings.cpp_files,
            cs_files = mappings.cs_files,
            lines = mappings.lines,
            "validated the line-number map"
        );
        tracing::info!(
            path = %bundle.json_path.display(),
            uuids = ?uuids,
            has_method_map = bundle.method_map.is_some(),
            has_file_root = bundle.file_root.is_some() || il2cpp_root.is_some(),
            "identified il2cpp-linemap bundle"
        );

        let tmpdir = tempfile::tempdir()?;
        let zip_path = tmpdir.path().join("il2cpp-linemap.zip");
        let manifest_path = tmpdir.path().join(il2cpp_linemap::MANIFEST);
        let packed_items = il2cpp_linemap::packed_item_names(
            bundle.method_map.is_some(),
            bundle.file_root.is_some() || il2cpp_root.is_some(),
        );
        std::fs::write(
            &manifest_path,
            il2cpp_linemap::manifest_json(&uuids, None, &packed_items),
        )?;

        // If the caller passed --il2cpp-root, stage a copy so the zip always
        // carries il2cppFileRoot.txt even when the sibling was missing.
        let staged_root = if let Some(root) = il2cpp_root {
            let dest = tmpdir.path().join(il2cpp_linemap::FILE_ROOT);
            std::fs::copy(root, &dest)?;
            Some(dest)
        } else {
            None
        };

        let mut entries = vec![ZipEntry::compressed(
            il2cpp_linemap::LINE_NUMBER_MAPPINGS,
            &bundle.json_path,
        )];
        if let Some(ref mm) = bundle.method_map {
            entries.push(ZipEntry::compressed(il2cpp_linemap::METHOD_MAP, mm));
        }
        let root_src = staged_root.as_deref().or(bundle.file_root.as_deref());
        if let Some(root) = root_src {
            entries.push(ZipEntry::compressed(il2cpp_linemap::FILE_ROOT, root));
        }
        entries.push(ZipEntry::compressed(
            il2cpp_linemap::MANIFEST,
            &manifest_path,
        ));

        let zip_size = compress::pack_entries(&entries, &zip_path, strategy)?;
        let hash = elf::sha1_hex_of_file(&zip_path)?;
        tracing::info!(zip_size, ?strategy, sha1 = %hash, "packed");

        if dry_run {
            tracing::info!(path = %bundle.json_path.display(), "dry-run: not uploading");
            uploaded += 1;
            continue;
        }

        let primary = &uuids[0];
        let metadata = presigned::Metadata {
            uuid: Some(primary),
            version,
            build,
            hash: Some(&hash),
            transform: None,
            format: Some("il2cpp-linemap"),
            uuids: Some(&uuids),
            overwrite: if force { Some(true) } else { None },
            format_variant: None,
            replace_if_richer: None,
        };
        let outcome = presigned::upload(
            client.as_ref().expect("client built when not dry-run"),
            RetryPolicy::default(),
            endpoint,
            app_token,
            &metadata,
            &zip_path,
        )
        .await?;
        match outcome {
            presigned::Outcome::Uploaded => {
                tracing::info!(uuids = ?uuids, "uploaded il2cpp-linemap");
                uploaded += 1;
            }
            presigned::Outcome::AlreadyExists => {
                tracing::info!(uuids = ?uuids, "already on server, skipped");
                already_existed += 1;
            }
        }
    }

    tracing::info!(uploaded, already_existed, "il2cpp-linemap upload complete");
    Ok(())
}

/// Shared, cheaply-copyable parameters for one source-map upload.
#[derive(Clone, Copy)]
struct SourcemapUploadCtx<'a> {
    endpoint: &'a str,
    app_token: &'a str,
    version: &'a str,
    build: &'a str,
    strategy: Strategy,
    force: bool,
    /// Drop `sourcesContent` from the COPY that is uploaded. The file on disk is the caller's build
    /// output and is never rewritten.
    strip_sources_content: bool,
}

/// Turn a `spawn_blocking` join failure into an error, EXCEPT a panic: that is re-raised on this task
/// so it unwinds to `main`'s `catch_unwind` and is classified by phase (exit 1 before any request,
/// 50 after). Returned as an `anyhow` error it would be the generic `Unexpected` (exit 1, "fall
/// back") even when other maps' requests had already gone out.
fn blocking_failed(e: tokio::task::JoinError, what: &str, map_path: &Path) -> anyhow::Error {
    match e.try_into_panic() {
        Ok(payload) => std::panic::resume_unwind(payload),
        Err(e) => anyhow::anyhow!("{what} {} failed to run: {e}", map_path.display()),
    }
}

/// Pack ONE `.map` and register + PUT it. `None` when this was a dry run (packed, never sent).
async fn upload_one_sourcemap(
    client: Option<&reqwest::Client>,
    ctx: SourcemapUploadCtx<'_>,
    map_path: &Path,
    identity: &sourcemap::SourcemapIdentity,
    resolved_id: &str,
    dry_run: bool,
) -> anyhow::Result<Option<presigned::Outcome>> {
    let tmpdir = tempfile::tempdir()?;
    let zip_path = tmpdir.path().join("sourcemap.zip");

    // Single entry: just the `.map`. Keeping the zip to one file means the
    // worker's first-file extraction always lands on the map, and its
    // content-based format detection classifies it as `sourcemap`.
    let entry_name = map_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bundle.js.map");

    // `--strip-sources-content`: pack a COPY without the embedded original source. The file on disk
    // is the caller's build output — rewriting it would take away their own debugging, and the
    // bundler plugins delete these maps after a successful upload anyway.
    //
    // On the blocking pool for the same reason the packing is: parsing and re-serializing a
    // multi-megabyte map costs more than the zstd does, and every upload future is polled by ONE
    // task.
    let stripped = {
        let (owned_path, tmp_owned, strip) = (
            map_path.to_path_buf(),
            tmpdir.path().to_path_buf(),
            ctx.strip_sources_content,
        );
        tokio::task::spawn_blocking(move || {
            stripped_copy_without_sources(&owned_path, &tmp_owned, strip)
        })
        .await
        .map_err(|e| blocking_failed(e, "stripping", map_path))??
    };
    let (map_path, identity) = match stripped.as_ref() {
        Some((path, id)) => (path.as_path(), id),
        None => (map_path, identity),
    };
    // zstd-11 over a source map is real CPU work (~6 ms for a typical map, ~22 ms for a 1.6 MB
    // one). All these futures are polled by ONE task, so packing inline would serialise across
    // concurrent uploads and stall the in-flight requests' I/O while it ran.
    let (entry_name, map_owned, zip_owned, strategy) = (
        entry_name.to_string(),
        map_path.to_path_buf(),
        zip_path.clone(),
        ctx.strategy,
    );
    let zip_size = tokio::task::spawn_blocking(move || {
        http::test_panic_in_blocking();
        let entries = vec![ZipEntry::compressed(&entry_name, &map_owned)];
        compress::pack_entries(&entries, &zip_owned, strategy)
    })
    .await
    .map_err(|e| blocking_failed(e, "packing", map_path))??;
    tracing::info!(path = %map_path.display(), zip_size, strategy = ?ctx.strategy, "packed");

    if dry_run {
        tracing::info!(
            "dry-run: would POST metadata + PUT {} ({} bytes)",
            zip_path.display(),
            zip_size
        );
        return Ok(None);
    }

    let metadata = presigned::Metadata {
        uuid: Some(resolved_id),
        version: ctx.version,
        build: ctx.build,
        hash: Some(&identity.content_sha1_hex),
        transform: None,
        format: Some("sourcemap"),
        uuids: None,
        overwrite: if ctx.force { Some(true) } else { None },
        format_variant: None,
        replace_if_richer: None,
    };
    let client = client.expect("client constructed when !dry_run");
    let outcome = presigned::upload(
        client,
        RetryPolicy::default(),
        ctx.endpoint,
        ctx.app_token,
        &metadata,
        &zip_path,
    )
    .await?;
    match outcome {
        presigned::Outcome::Uploaded => {
            tracing::info!(debug_id = %resolved_id, "uploaded");
        }
        presigned::Outcome::AlreadyExists => {
            tracing::info!(debug_id = %resolved_id, "already on server, skipped");
        }
    }
    Ok(Some(outcome))
}

/// Pack and upload one or more JS source maps, keyed by their debug-id.
///
/// Each `.map` is keyed on the server by the debug-id `sourcemaps inject`
/// embedded (`debug_id` / `debugId`, legacy `uuid` fallback) — read back here
/// via [`sourcemap::identify`]. A map carrying no id is a hard error — the
/// caller must run `sourcemaps inject` first, or pass `--uuid` to key by a
/// caller-owned id — with ONE exception: a map reached by walking a directory
/// whose NAME marks it as a stylesheet or type-declaration map
/// ([`is_stylesheet_or_declaration_map`]). Those never carry a debug-id and are
/// never symbolicated, so they are skipped, unread, instead of aborting every
/// JS map in the build. A walk that leaves nothing to upload is still an error.
///
/// Every map is identified and keyed BEFORE the first upload, so a map that
/// cannot be keyed fails the run without leaving a partial upload behind.
///
/// A map the server already has is a per-file no-op (`already_existed`); the
/// batch continues, which is what lets a second build of an app with unchanged
/// chunks upload its changed ones. `force` asks the server to replace it.
#[allow(clippy::too_many_arguments)]
async fn run_sourcemap_upload(
    paths: &[PathBuf],
    endpoint: &str,
    app_token: &str,
    version: &str,
    build: &str,
    uuid_override: Option<Uuid>,
    strategy: Strategy,
    force: bool,
    concurrency: Option<usize>,
    allow_empty: bool,
    dry_run: bool,
    strip_sources_content: bool,
    extra: &ExtraSuffixes,
) -> anyhow::Result<()> {
    // A path that does not exist is a typo, not an empty build: it must not be swallowed by
    // `--allow-empty`, and naming it beats the "no .map files found under …" it used to produce.
    for path in paths {
        if !path.exists() {
            return Err(input_not_found(format!(
                "path does not exist: {}",
                path.display()
            )));
        }
    }

    let candidates = discover_sourcemaps(paths, extra)?;
    if candidates.is_empty() {
        return scan::empty_input(".map source-map files", paths, "", allow_empty);
    }

    let client = if dry_run {
        None
    } else {
        Some(http::build_client()?)
    };

    // Pass 1: identify and key every map, uploading nothing.
    let mut planned = Vec::with_capacity(candidates.len());
    let mut skipped = 0usize;
    // Maps a DRY RUN found with no debug-id. Always 0 on a real run: that returns on the first one.
    let mut unkeyed = 0usize;
    for SourcemapCandidate {
        path: map_path,
        explicit,
    } in candidates
    {
        if !explicit
            && uuid_override.is_none()
            && is_stylesheet_or_declaration_map(&map_path, extra)
        {
            skipped += 1;
            tracing::info!(
                path = %map_path.display(),
                "skipping a stylesheet / type-declaration map (it carries no debug id and is never \
                 symbolicated)"
            );
            continue;
        }
        tracing::info!(path = %map_path.display(), "processing source map");
        let identity = sourcemap::identify(&map_path)?;

        // Resolve the keying id: an explicit --uuid override wins; otherwise the
        // embedded debug-id. A map with neither cannot be keyed — fail loudly
        // rather than uploading an unfindable symbol.
        let resolved_id = match uuid_override {
            Some(supplied) => {
                let supplied_str = supplied.to_string();
                if let Some(embedded) = identity.debug_id.as_deref() {
                    if embedded != supplied_str {
                        tracing::warn!(
                            supplied = %supplied_str,
                            embedded = %embedded,
                            "supplied --uuid differs from the map's embedded debug-id; \
                             using the supplied value"
                        );
                    }
                }
                supplied_str
            }
            None => match identity.debug_id.clone() {
                Some(id) => id,
                // A dry run sends nothing, so an un-keyed map cannot produce the unfindable symbol
                // the real run refuses over. Failing here made the documented SAFE diagnostic
                // unusable on a freshly built directory: `sourcemaps inject --dry-run` writes
                // nothing by design, so every map is still un-keyed and the preview died on the
                // first one. Reported and counted instead.
                None if dry_run => {
                    unkeyed += 1;
                    tracing::warn!(
                        path = %map_path.display(),
                        "dry run: no debug_id — `sourcemaps inject` keys it before a real upload"
                    );
                    continue;
                }
                None => {
                    return Err(input_invalid(format!(
                        "source map has no debug_id/debugId/uuid: {} — nothing was uploaded. Run \
                         `bugsee-cli sourcemaps inject <dir>` over the directory holding its JS \
                         bundle first: inject stamps a `.js`/`.cjs`/`.mjs` bundle's map when it \
                         sits beside the bundle as `<bundle>.map`, or when the bundle's \
                         `//# sourceMappingURL=` names it by a relative path inside the bundle's \
                         directory. For a single map whose id you own (e.g. a React Native \
                         bundle's), pass that file with --uuid",
                        map_path.display()
                    )));
                }
            },
        };
        tracing::info!(
            debug_id = %resolved_id,
            sha1 = %identity.content_sha1_hex,
            size_bytes = identity.size_bytes,
            "identified"
        );
        planned.push((map_path, identity, resolved_id));
    }

    if planned.is_empty() {
        // A dry run over a freshly built directory: every map is un-keyed because `inject --dry-run`
        // wrote nothing. That is the preview working, not a failure — and the stylesheet message
        // below would be plainly wrong ("all 0 source maps are stylesheet maps").
        if dry_run && unkeyed > 0 {
            tracing::info!(
                unkeyed,
                skipped,
                "dry-run complete: no map carries a debug_id yet — `sourcemaps inject` keys them"
            );
            return Ok(());
        }
        if allow_empty {
            tracing::info!(
                skipped,
                "every source map found is a stylesheet / type-declaration map — nothing to upload \
                 (--allow-empty)"
            );
            return Ok(());
        }
        return Err(input_invalid(format!(
            "nothing to upload under {}: all {skipped} source maps are stylesheet or \
             type-declaration maps (`.css.map`, `.d.ts.map`, `.d.mts.map`, `.d.cts.map`), which carry no debug id — point the \
             upload at the directory holding your JS bundles' maps",
            paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }

    // Pass 2: pack and upload, several at a time. Each map is an independent register + PUT pair, so
    // the only thing serial uploads bought was waiting: the identification above is where ordering
    // matters (it is sorted, and it fails before anything is uploaded), not here.
    // `buffer_unordered` never opens more than there are maps, so this is a ceiling: the actual
    // width is `min(ceiling, planned.len())`.
    let ceiling = if uuid_override.is_some() {
        // `--uuid` keys every map in the scan under the SAME id, so these uploads are not
        // independent: concurrent registrations of one id race each other (the server dedups among
        // READY records, so a POST arriving while the first is still uploading can leave a second
        // record). Sequential, whatever the ceiling says.
        1
    } else {
        concurrency.unwrap_or_else(|| default_upload_concurrency(planned.len()))
    };
    tracing::info!(
        maps = planned.len(),
        concurrency = ceiling.min(planned.len()),
        "uploading"
    );
    let uploads: Vec<Option<presigned::Outcome>> = futures_util::stream::iter(planned)
        // `Ok(async move { … })` makes this a stream of fallible futures, which is what
        // `try_buffer_unordered` consumes.
        .map(|(map_path, identity, resolved_id)| {
            let client = client.clone();
            Ok(async move {
                upload_one_sourcemap(
                    client.as_ref(),
                    SourcemapUploadCtx {
                        endpoint,
                        app_token,
                        version,
                        build,
                        strategy,
                        force,
                        strip_sources_content,
                    },
                    &map_path,
                    &identity,
                    &resolved_id,
                    dry_run,
                )
                .await
            })
        })
        // `try_buffer_unordered`, not `buffer_unordered`: the first failure stops the batch rather
        // than letting every remaining map pack, register and PUT into a server that has already
        // said no. The serial loop this replaced stopped at the first error too.
        .try_buffer_unordered(ceiling)
        .try_collect()
        .await?;

    let mut uploaded = 0u32;
    let mut already_existed = 0u32;
    for outcome in uploads {
        match outcome {
            Some(presigned::Outcome::Uploaded) => uploaded += 1,
            Some(presigned::Outcome::AlreadyExists) => already_existed += 1,
            None => {} // dry run: packed, not sent
        }
    }

    if dry_run {
        tracing::info!(skipped, unkeyed, "dry-run complete");
    } else {
        tracing::info!(uploaded, already_existed, skipped, "upload complete");
    }
    Ok(())
}

/// Whether a `.map`'s name marks it as a stylesheet (`.css.map`) or TypeScript
/// declaration (`.d.ts.map` / `.d.mts.map` / `.d.cts.map`) source map. The same
/// holds under each `--extension` map suffix (`main.css.sourcemap` for
/// `--extension sourcemap`): discovery accepts those maps, so the skip must
/// recognize them too, or one stylesheet map fails the whole run.
///
/// Deliberately by NAME only. Deciding "this map belongs to no bundle" by
/// pairing maps with the bundles in the walk looked more general, but every gap
/// in the pairing — a maps directory uploaded on its own, a React Native
/// `.bundle`, a `../` or absolute `sourceMappingURL` — silently skipped a real
/// JS map and let CI pass with that bundle unsymbolicated. A name can only
/// prove a map is NOT JavaScript, which is the one case that is safe to skip.
fn is_stylesheet_or_declaration_map(path: &Path, extra: &ExtraSuffixes) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    std::iter::once(".map")
        .chain(extra.as_slice().iter().map(String::as_str))
        .any(|map_suffix| {
            let map_suffix = map_suffix.to_ascii_lowercase();
            [".css", ".d.ts", ".d.mts", ".d.cts"]
                .iter()
                .any(|kind| name.ends_with(&format!("{kind}{map_suffix}")))
        })
}

/// A copy of `map_path` with `sourcesContent` removed, plus its recomputed identity — or `None`
/// when nothing needs stripping (flag off, no `sourcesContent`, or the map is not the JSON object we
/// expect, which is a privacy preference's business to ignore rather than to fail over).
///
/// The identity is recomputed because the declared `hash` must describe what is UPLOADED. The
/// debug-id is carried over untouched: it is the key, and re-deriving it here would break the pair
/// with the bundle that `sourcemaps inject` stamped.
fn stripped_copy_without_sources(
    map_path: &Path,
    tmpdir: &Path,
    strip: bool,
) -> anyhow::Result<Option<(PathBuf, sourcemap::SourcemapIdentity)>> {
    if !strip {
        return Ok(None);
    }
    // Typed, not a bare `?` into anyhow: an I/O failure on the map must classify the way
    // `sourcemap::identify` classifies one on the SAME file moments earlier — exit 10, which
    // integrators are documented not to fall back on — rather than exit 1 ("unexpected").
    let name = map_path
        .file_name()
        .map(Path::new)
        .unwrap_or_else(|| Path::new("bundle.js.map"));
    let out = tmpdir.join(name);
    // Streamed input -> output: only the dropped `sourcesContent` values (the bulk of a
    // map) are never held, and nothing else is either, so memory is flat however big the map.
    let before_bytes = std::fs::metadata(map_path)
        .map_err(crate::error::Error::Io)?
        .len();
    let input =
        std::io::BufReader::new(std::fs::File::open(map_path).map_err(crate::error::Error::Io)?);
    let output =
        std::io::BufWriter::new(std::fs::File::create(&out).map_err(crate::error::Error::Io)?);
    match crate::inject::mapjson::strip_sources_content(input, output) {
        Ok(true) => {}
        // Nothing to strip: the copy is moot.
        Ok(false) => {
            let _ = std::fs::remove_file(&out);
            return Ok(None);
        }
        // Not the JSON object we expect. A privacy preference is not a reason to fail the
        // upload, but it must not fail SILENTLY either: say that the sources are NOT stripped.
        Err(crate::inject::mapjson::MapJsonError::Json(why)) => {
            tracing::warn!(
                path = %map_path.display(),
                reason = %why,
                "--strip-sources-content could not process this map; uploading it UNSTRIPPED"
            );
            let _ = std::fs::remove_file(&out);
            return Ok(None);
        }
        Err(crate::inject::mapjson::MapJsonError::Io(e)) => {
            let _ = std::fs::remove_file(&out);
            return Err(crate::error::Error::Io(e).into());
        }
    }
    // The identity describes what is UPLOADED (the stripped copy): its streamed hash and size.
    // The debug-id is carried over untouched: it is the key, and re-deriving it here would
    // break the pair with the bundle that `sourcemaps inject` stamped.
    let identity = sourcemap::identify(&out)?;
    tracing::info!(
        path = %map_path.display(),
        before_bytes,
        after_bytes = identity.size_bytes,
        "stripped sourcesContent from the uploaded copy"
    );
    Ok(Some((out, identity)))
}

/// Pack a `.dSYM` bundle's entries into a temp zip with the chosen strategy.
/// Returns the tempdir guard (keep it alive until the PUT finishes), the zip
/// path, and the zip size. Called only once the server has confirmed it wants
/// the bundle, so an already-uploaded dSYM is never read/compressed.
fn pack_dsym_bundle(
    dsym_path: &std::path::Path,
    bundle_name: &str,
    strategy: Strategy,
) -> anyhow::Result<(tempfile::TempDir, PathBuf, u64)> {
    let entries = dsym::enumerate_bundle_entries(dsym_path)?;
    let zip_entries: Vec<ZipEntry<'_>> = entries
        .iter()
        .map(|(name, path)| ZipEntry::compressed(name.as_str(), path.as_path()))
        .collect();
    let tmpdir = tempfile::tempdir()?;
    let zip_path = tmpdir.path().join(format!("{}.zip", bundle_name));
    let zip_size = compress::pack_entries(&zip_entries, &zip_path, strategy)?;
    Ok((tmpdir, zip_path, zip_size))
}

/// Pack and upload Apple `.dSYM` bundles, discovered recursively.
///
/// Input paths are scanned for `.dSYM` bundles via [`discover_dsyms`] (an
/// explicit `.dSYM` is taken as-is; a folder — e.g. an Xcode archive's
/// `dSYMs/` — is walked), so the caller need not enumerate bundles itself.
/// Each bundle is independently
/// identified (UUIDs per Mach-O slice extracted for logging), re-packed with
/// the chosen compression strategy, and uploaded; an unreadable `.dSYM` is
/// skipped with a warning rather than failing the run. The metadata POST
/// carries ONLY `version` + `build` — server-side `images[].uuid` extraction
/// matches BugseeAgent's wire protocol. (Pre-upload UUID dedup is a separate
/// follow-up.)
#[allow(clippy::too_many_arguments)]
// Visible to the `xcode` post-action orchestrator (`crate::cli::xcode`)
// so it can reuse the exact dSYM discovery + UUID-dedup + presigned PUT
// path instead of duplicating it. Still routed through the
// `debug-files upload --type dsym` subcommand for the standalone CLI
// surface.
pub(crate) async fn run_dsym_upload(
    paths: &[PathBuf],
    endpoint: &str,
    app_token: &str,
    version: &str,
    build: &str,
    strategy: Strategy,
    force: bool,
    extra: &ExtraSuffixes,
    dry_run: bool,
) -> anyhow::Result<DsymUploadSummary> {
    let candidates = discover_dsyms(paths, extra)?;
    if candidates.is_empty() {
        return Err(scan::nothing_found(".dSYM bundles", paths, ""));
    }
    tracing::info!(count = candidates.len(), "discovered dSYM bundles");

    let client = if dry_run {
        None
    } else {
        Some(http::build_client()?)
    };

    let mut uploaded = 0u32;
    let mut already_existed = 0u32;
    let mut skipped = 0u32;
    for dsym_path in &candidates {
        tracing::info!(path = %dsym_path.display(), "processing dSYM bundle");

        let identity = match dsym::identify(dsym_path) {
            Ok(id) => id,
            Err(e) => {
                tracing::warn!(path = %dsym_path.display(), error = %e, "not a readable dSYM bundle; skipping");
                skipped += 1;
                continue;
            }
        };
        for slice in &identity.slices {
            tracing::info!(
                uuid = %slice.uuid,
                arch = %slice.arch,
                "extracted Mach-O slice",
            );
        }

        let bundle_name = dsym_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("bundle.dSYM");

        // Declare the Mach-O slice UUIDs up front so the server can dedup
        // BEFORE we pack and PUT (skip already-uploaded bundles). When
        // every UUID is already present the server returns 16004 and we never
        // read or compress the (possibly large) DWARF bytes. `--force` (->
        // `overwrite`) bypasses the skip. After a real upload the worker
        // re-extracts and reconciles the per-arch UUIDs from the bundle.
        let slice_uuids: Vec<String> = identity.slices.iter().map(|s| s.uuid.to_string()).collect();
        let metadata = presigned::Metadata {
            uuid: None,
            version,
            build,
            hash: None,
            transform: None,
            format: Some("dsym"),
            uuids: Some(&slice_uuids),
            overwrite: if force { Some(true) } else { None },
            format_variant: None,
            replace_if_richer: None,
        };

        if dry_run {
            // Pack to validate the bundle is well-formed; skip all network.
            let (_guard, _zip, zip_size) = pack_dsym_bundle(dsym_path, bundle_name, strategy)?;
            tracing::info!(
                zip_size,
                slices = slice_uuids.len(),
                "dry-run: would POST metadata + PUT {}",
                bundle_name,
            );
            continue;
        }

        let client = client.as_ref().expect("client constructed when !dry_run");
        let presigned_url = match presigned::register(
            client,
            RetryPolicy::default(),
            endpoint,
            app_token,
            &metadata,
        )
        .await?
        {
            presigned::Registration::AlreadyExists { .. } => {
                already_existed += 1;
                tracing::info!(
                    bundle = bundle_name,
                    "already on server, skipped (not packed)"
                );
                continue;
            }
            presigned::Registration::Proceed { presigned_url, .. } => presigned_url,
        };

        // The server wants it — only NOW pack the (possibly large) bundle.
        let (_guard, zip_path, zip_size) = pack_dsym_bundle(dsym_path, bundle_name, strategy)?;
        tracing::info!(zip_size, slices = slice_uuids.len(), ?strategy, "packed");
        presigned::put_payload(client, RetryPolicy::default(), &presigned_url, &zip_path).await?;
        uploaded += 1;
        tracing::info!(bundle = bundle_name, "uploaded");
    }

    if dry_run {
        tracing::info!(skipped, "dry-run complete");
    } else {
        tracing::info!(uploaded, already_existed, skipped, "upload complete");
    }
    Ok(DsymUploadSummary {
        uploaded,
        already_existed,
        skipped,
        dry_run,
    })
}

/// What [`run_dsym_upload`] actually did.
///
/// Returned rather than only logged because "found bundles, uploaded none"
/// is indistinguishable from success at the call site otherwise — a bundle
/// `dsym::identify` cannot parse is skipped and the call still returns `Ok`.
/// `xcode upload-dsyms` turns that into a build failure; see its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DsymUploadSummary {
    pub uploaded: u32,
    pub already_existed: u32,
    /// Bundles found but not uploaded because they could not be read.
    pub skipped: u32,
    /// True when nothing was actually sent: a dry run validates and `continue`s
    /// without incrementing `uploaded`, so the counters describe what WOULD
    /// have happened, not what did. `debug-files upload --type dsym --dry-run`
    /// reaches this today (it discards the summary); the flag is here so a
    /// future caller cannot mistake a dry run's zeros for a failed upload.
    ///
    /// It deliberately does NOT weaken `upload-dsyms`'s unreadable-bundle gate:
    /// `skipped > 0` means "could not be read" in a dry run exactly as in a
    /// real one, and excusing it here would make that gate weaker than the one
    /// it replaced.
    pub dry_run: bool,
}

#[cfg(test)]
mod sourcemap_upload_tests {
    use super::*;
    use std::io::Read;
    use wiremock::matchers::{header, method, path as wm_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use zip::ZipArchive;

    fn write(dir: &std::path::Path, name: &str, content: &[u8]) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn discover_sourcemaps_walks_dirs_and_trusts_explicit_files() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "a.js.map", b"{}");
        write(tmp.path(), "bundle.js", b"console.log(1)");
        std::fs::create_dir(tmp.path().join("sub")).unwrap();
        write(&tmp.path().join("sub"), "c.map", b"{}");

        let mut found =
            discover_sourcemaps(&[tmp.path().to_path_buf()], &ExtraSuffixes::default()).unwrap();
        found.sort_by(|a, b| a.path.cmp(&b.path));
        assert!(found.iter().all(|c| !c.explicit), "walked, not named");
        let names: Vec<_> = found
            .iter()
            .map(|c| c.path.file_name().unwrap().to_str().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            vec!["a.js.map", "c.map"],
            "only .map files discovered"
        );

        // An explicit non-.map file is trusted as-is.
        let explicit = write(tmp.path(), "weird-name", b"{}");
        let found2 =
            discover_sourcemaps(std::slice::from_ref(&explicit), &ExtraSuffixes::default())
                .unwrap();
        assert_eq!(
            found2,
            vec![SourcemapCandidate {
                path: explicit,
                explicit: true
            }]
        );
    }

    /// Drives the two-stage presigned upload and returns the captured metadata
    /// POST body plus the PUT'd zip bytes.
    async fn run_upload_capture(
        map_path: &std::path::Path,
        uuid_override: Option<Uuid>,
    ) -> (serde_json::Value, Vec<u8>) {
        let server = MockServer::start().await;
        let put_url = format!("{}/sourcemap-put", server.uri());

        Mock::given(method("POST"))
            .and(wm_path("/apps/TKN/symbols"))
            .and(header("X-Bugsee-Uploader", "cli"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "code": 0, "endpoint": put_url
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wm_path("/sourcemap-put"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let uri = server.uri();
        run_sourcemap_upload(
            &[map_path.to_path_buf()],
            &uri,
            "TKN",
            "1.2.3",
            "42",
            uuid_override,
            Strategy::Zstd(11),
            false,
            None,
            false,
            false,
            false,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap();

        let received = server.received_requests().await.unwrap();
        let post = received
            .iter()
            .find(|r| r.url.path() == "/apps/TKN/symbols")
            .unwrap();
        let put = received
            .iter()
            .find(|r| r.url.path() == "/sourcemap-put")
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
        (body, put.body.clone())
    }

    #[tokio::test]
    async fn keys_by_embedded_debug_id_and_puts_the_map() {
        let tmp = tempfile::tempdir().unwrap();
        let map = write(
            tmp.path(),
            "app.js.map",
            br#"{"version":3,"debug_id":"did-embedded","mappings":"AAAA"}"#,
        );

        let (body, put_zip) = run_upload_capture(&map, None).await;

        // Metadata keys the symbol by the embedded debug-id, with version/build.
        assert_eq!(body["uuid"], "did-embedded");
        assert_eq!(body["version"], "1.2.3");
        assert_eq!(body["build"], "42");
        // SHA-1 hash present for dedup.
        assert!(body["hash"].as_str().is_some_and(|h| h.len() == 40));

        // PUT body is a zip whose single entry is the map content, Zstd-compressed.
        let mut zip = ZipArchive::new(std::io::Cursor::new(put_zip)).unwrap();
        assert_eq!(zip.len(), 1);
        let mut entry = zip.by_name("app.js.map").unwrap();
        assert_eq!(entry.compression(), zip::CompressionMethod::Zstd);
        let mut got = String::new();
        entry.read_to_string(&mut got).unwrap();
        assert!(got.contains("\"debug_id\":\"did-embedded\""));
    }

    #[tokio::test]
    async fn uuid_override_wins_over_embedded() {
        let tmp = tempfile::tempdir().unwrap();
        let map = write(
            tmp.path(),
            "app.js.map",
            br#"{"version":3,"debug_id":"did-embedded","mappings":""}"#,
        );
        let override_id: Uuid = "11111111-1111-1111-1111-111111111111".parse().unwrap();

        let (body, _) = run_upload_capture(&map, Some(override_id)).await;
        assert_eq!(body["uuid"], "11111111-1111-1111-1111-111111111111");
    }

    #[tokio::test]
    async fn reads_legacy_top_level_uuid_when_no_debug_id() {
        let tmp = tempfile::tempdir().unwrap();
        let map = write(
            tmp.path(),
            "legacy.map",
            br#"{"version":3,"uuid":"legacy-sha1-key","mappings":""}"#,
        );
        let (body, _) = run_upload_capture(&map, None).await;
        assert_eq!(body["uuid"], "legacy-sha1-key");
    }

    #[tokio::test]
    async fn errors_when_map_has_no_id_and_no_override() {
        let tmp = tempfile::tempdir().unwrap();
        let map = write(tmp.path(), "nokey.map", br#"{"version":3,"mappings":""}"#);
        let err = run_sourcemap_upload(
            &[map],
            "http://127.0.0.1:1",
            "TKN",
            "1.0",
            "1",
            None,
            Strategy::Zstd(11),
            false,
            None,
            false,
            false,
            false,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("no debug_id") && msg.contains("sourcemaps inject"),
            "error should guide the user to inject first: {msg}"
        );
    }

    #[tokio::test]
    async fn dry_run_packs_without_network() {
        let tmp = tempfile::tempdir().unwrap();
        let map = write(
            tmp.path(),
            "app.js.map",
            br#"{"version":3,"debug_id":"did-1","mappings":""}"#,
        );
        // Unroutable endpoint — a network call would error. dry-run must not make one.
        run_sourcemap_upload(
            &[map],
            "http://127.0.0.1:1",
            "TKN",
            "1.0",
            "1",
            None,
            Strategy::Zstd(11),
            false,
            None,
            false,
            true,
            false,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap();
    }

    /// A mock collector that signs every metadata POST and accepts every PUT,
    /// except POSTs whose `uuid` is in `already_there`, which get the appserver's
    /// real duplicate envelope.
    async fn collector(already_there: &[&str]) -> MockServer {
        use wiremock::matchers::body_partial_json;
        let server = MockServer::start().await;
        for id in already_there {
            Mock::given(method("POST"))
                .and(wm_path("/apps/TKN/symbols"))
                .and(body_partial_json(serde_json::json!({ "uuid": id })))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "ok": false,
                    "error": {
                        "type": "DuplicateSymbolsFoundError",
                        "message": "A symbol file with the same identifier already exists",
                        "code": 16004
                    }
                })))
                .with_priority(1)
                .mount(&server)
                .await;
        }
        let put_url = format!("{}/sourcemap-put", server.uri());
        Mock::given(method("POST"))
            .and(wm_path("/apps/TKN/symbols"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "code": 0, "endpoint": put_url
            })))
            .with_priority(5)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wm_path("/sourcemap-put"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        server
    }

    async fn posted_ids(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "POST")
            .map(|r| {
                let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                body["uuid"].as_str().unwrap().to_string()
            })
            .collect()
    }

    async fn puts(server: &MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "PUT")
            .count()
    }

    /// Sequential on purpose: several of these tests assert the POST order, which is only
    /// meaningful when the uploads are not racing. Concurrency has its own tests.
    async fn upload_dir(dir: &std::path::Path, endpoint: &str) -> anyhow::Result<()> {
        upload_paths(
            &[dir.to_path_buf()],
            endpoint,
            SourcemapUploadTweak {
                concurrency: Some(1),
                ..SourcemapUploadTweak::default()
            },
        )
        .await
    }

    /// The knobs the newer tests vary; everything else matches `upload_dir`. Defaults are the
    /// production ones: no explicit ceiling (so the scaled default applies), no `--allow-empty`,
    /// not a dry run.
    #[derive(Clone, Copy, Default)]
    struct SourcemapUploadTweak {
        concurrency: Option<usize>,
        allow_empty: bool,
        dry_run: bool,
        strip_sources_content: bool,
        /// `--extension` values.
        extensions: &'static [&'static str],
    }

    async fn upload_paths(
        paths: &[PathBuf],
        endpoint: &str,
        tweak: SourcemapUploadTweak,
    ) -> anyhow::Result<()> {
        run_sourcemap_upload(
            paths,
            endpoint,
            "TKN",
            "1.0",
            "1",
            None,
            Strategy::Zstd(11),
            false,
            tweak.concurrency,
            tweak.allow_empty,
            tweak.dry_run,
            tweak.strip_sources_content,
            &ExtraSuffixes::parse(
                &tweak
                    .extensions
                    .iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
        )
        .await
    }

    /// Records the ORDER in which requests arrive. With the metadata response delayed, the pattern is
    /// decisive without measuring any duration: overlapping uploads put several POSTs on the wire before
    /// the first PUT, while sequential ones strictly alternate POST, PUT, POST, PUT.
    #[derive(Clone)]
    struct ArrivalLog(std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>);

    impl ArrivalLog {
        fn new() -> Self {
            Self(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())))
        }
        fn snapshot(&self) -> Vec<&'static str> {
            self.0.lock().unwrap().clone()
        }
    }

    struct RecordArrival {
        log: ArrivalLog,
        kind: &'static str,
        response: ResponseTemplate,
    }

    impl wiremock::Respond for RecordArrival {
        fn respond(&self, _req: &wiremock::Request) -> ResponseTemplate {
            self.log.0.lock().unwrap().push(self.kind);
            self.response.clone()
        }
    }

    /// A webpack build with extracted CSS emits `main.css.map` beside the JS
    /// map, and a TypeScript library emits `.d.ts.map`s. Neither ever gets a
    /// debug-id and neither is symbolicated, but the upload walk reaches both —
    /// and used to abort the WHOLE batch on them (exit 11). They are skipped by
    /// NAME, before being read, so even one that is not parseable JSON (here: a
    /// BOM-prefixed CSS map) cannot stop the JS maps.
    #[tokio::test]
    async fn stylesheet_and_declaration_maps_are_skipped_and_the_js_maps_still_upload() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "main.js.map",
            br#"{"version":3,"debug_id":"did-js","mappings":""}"#,
        );
        write(
            tmp.path(),
            "main.css.map",
            br#"{"version":3,"sources":["a.css"],"mappings":""}"#,
        );
        write(tmp.path(), "theme.CSS.map", b"\xEF\xBB\xBF{\"version\":3}");
        for name in ["types.d.ts.map", "esm.d.mts.map", "cjs.d.cts.map"] {
            write(tmp.path(), name, br#"{"version":3,"mappings":""}"#);
        }

        let server = collector(&[]).await;
        upload_dir(tmp.path(), &server.uri()).await.unwrap();

        assert_eq!(posted_ids(&server).await, vec!["did-js"]);
        assert_eq!(puts(&server).await, 1);
    }

    /// `--extension sourcemap` (webpack `sourceMapFilename: '[file].sourcemap'`): the
    /// stylesheet / declaration skip must cover the custom spelling too. A
    /// `main.css.sourcemap` never carries a debug-id; without the skip it failed
    /// the run before the stamped JS map was uploaded.
    #[tokio::test]
    async fn extra_suffix_stylesheet_and_declaration_maps_are_skipped_too() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "main.js.sourcemap",
            br#"{"version":3,"debug_id":"did-js","mappings":""}"#,
        );
        write(
            tmp.path(),
            "main.css.sourcemap",
            br#"{"version":3,"sources":["a.css"],"mappings":""}"#,
        );
        write(
            tmp.path(),
            "theme.CSS.SourceMap",
            b"\xEF\xBB\xBF{\"version\":3}",
        );
        for name in [
            "types.d.ts.sourcemap",
            "esm.d.mts.sourcemap",
            "cjs.d.cts.sourcemap",
        ] {
            write(tmp.path(), name, br#"{"version":3,"mappings":""}"#);
        }

        let server = collector(&[]).await;
        upload_paths(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            SourcemapUploadTweak {
                concurrency: Some(1),
                extensions: &["sourcemap"],
                ..SourcemapUploadTweak::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(posted_ids(&server).await, vec!["did-js"]);
        assert_eq!(puts(&server).await, 1);
    }

    /// The extra-suffix skip is still a whole-segment SUFFIX match: an unstamped
    /// JS map under the custom spelling fails the run, as a `.map` one does.
    #[tokio::test]
    async fn extra_suffix_js_map_without_a_debug_id_still_fails_the_run() {
        for name in [
            "app.js.sourcemap",
            "precss.sourcemap",
            "main.css.sourcemap.js.sourcemap",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            write(tmp.path(), name, br#"{"version":3,"mappings":""}"#);
            let server = collector(&[]).await;
            let err = upload_paths(
                &[tmp.path().to_path_buf()],
                &server.uri(),
                SourcemapUploadTweak {
                    concurrency: Some(1),
                    extensions: &["sourcemap"],
                    ..SourcemapUploadTweak::default()
                },
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("no debug_id"), "{name}: {err}");
        }
    }

    /// Only a name can prove a map is not JavaScript. Anything else without a
    /// debug-id is a bundle `inject` did not stamp — its own map in the walk, a
    /// map kept in a separate directory, a React Native `.bundle` map — and
    /// uploading the rest would leave that bundle's crashes unsymbolicated while
    /// CI stays green. So it fails the run, as before, even when siblings have ids.
    #[tokio::test]
    async fn a_js_map_without_a_debug_id_fails_the_run_wherever_its_bundle_is() {
        for (dir, name) in [
            (".", "app.js.map"),
            ("maps", "app.js.map"),
            (".", "index.android.bundle.map"),
            (".", "chunk.mjs.map"),
            // Only a SUFFIX marks a stylesheet map; these are JS maps.
            (".", "legacy.css.map.js.map"),
            (".", "types.d.ts.mapper.js.map"),
            // ...and the suffix must be the whole segment, dot included.
            (".", "precss.map"),
            (".", "types.ts.map"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            write(
                tmp.path(),
                "aaa-stamped.js.map",
                br#"{"version":3,"debug_id":"did-ok","mappings":""}"#,
            );
            std::fs::create_dir_all(tmp.path().join(dir)).unwrap();
            write(
                &tmp.path().join(dir),
                name,
                br#"{"version":3,"mappings":""}"#,
            );

            let server = collector(&[]).await;
            let err = upload_dir(tmp.path(), &server.uri()).await.unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("no debug_id") && msg.contains(name), "{msg}");
            assert!(msg.contains("sourcemaps inject"), "{msg}");
            assert_eq!(
                crate::error::classify(&err),
                crate::exit_code::ExitCode::InputInvalid
            );
            // Checked BEFORE anything is uploaded: `aaa-stamped` sorts first, and a
            // failing run must not leave a partial upload behind.
            assert!(
                posted_ids(&server).await.is_empty(),
                "{name}: nothing uploaded"
            );
        }
    }

    /// A file named on the command line is what the caller asked for, whatever
    /// its name — it is never skipped.
    #[tokio::test]
    async fn an_explicitly_named_stylesheet_map_is_not_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let css = write(
            tmp.path(),
            "main.css.map",
            br#"{"version":3,"mappings":""}"#,
        );
        let server = collector(&[]).await;
        let err = run_sourcemap_upload(
            &[css],
            &server.uri(),
            "TKN",
            "1.0",
            "1",
            None,
            Strategy::Zstd(11),
            false,
            None,
            false,
            false,
            false,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no debug_id"), "{err}");
    }

    /// Skipping must never turn "nothing was uploadable" into a silent success —
    /// dry-run included, since that is how a CI config gets checked.
    #[tokio::test]
    async fn a_walk_with_only_stylesheet_maps_fails_loudly_even_in_dry_run() {
        for dry_run in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            write(
                tmp.path(),
                "main.css.map",
                br#"{"version":3,"mappings":""}"#,
            );
            write(
                tmp.path(),
                "types.d.ts.map",
                br#"{"version":3,"mappings":""}"#,
            );

            let server = collector(&[]).await;
            let err = run_sourcemap_upload(
                &[tmp.path().to_path_buf()],
                &server.uri(),
                "TKN",
                "1.0",
                "1",
                None,
                Strategy::Zstd(11),
                false,
                None,
                false,
                dry_run,
                false,
                &ExtraSuffixes::default(),
            )
            .await
            .unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("nothing to upload") && msg.contains("all 2 source maps"),
                "{msg}"
            );
            assert_eq!(
                crate::error::classify(&err),
                crate::exit_code::ExitCode::InputInvalid
            );
            assert!(posted_ids(&server).await.is_empty());
        }
    }

    /// A second production build: an unchanged chunk's map is already on the
    /// server. That is a successful no-op for that file, and must not stop its
    /// siblings — `a` sorts first, so the changed `b` is reached only if the
    /// duplicate is treated as a skip.
    #[tokio::test]
    async fn an_unchanged_map_the_server_already_has_does_not_stop_its_siblings() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "a.js.map",
            br#"{"version":3,"debug_id":"did-unchanged","mappings":""}"#,
        );
        write(
            tmp.path(),
            "b.js.map",
            br#"{"version":3,"debug_id":"did-changed","mappings":""}"#,
        );

        let server = collector(&["did-unchanged"]).await;
        // `--concurrency 1`: the sorted walk order is then the UPLOAD order too, which is what makes
        // "the duplicate did not stop its sibling" observable as a sequence.
        upload_paths(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            SourcemapUploadTweak {
                concurrency: Some(1),
                ..SourcemapUploadTweak::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(
            posted_ids(&server).await,
            vec!["did-unchanged", "did-changed"]
        );
        assert_eq!(puts(&server).await, 1, "only the changed map is PUT");
    }

    /// The duplicate reply reaches every format through the shared client; this
    /// pins it for a format with its own loop — an unchanged `mapping.txt` on a
    /// CI re-run.
    #[tokio::test]
    async fn an_unchanged_proguard_mapping_the_server_already_has_is_a_success() {
        let tmp = tempfile::tempdir().unwrap();
        let mapping = write(
            tmp.path(),
            "mapping.txt",
            b"com.example.Foo -> a:\n    void bar() -> b\n",
        );
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(wm_path("/apps/TKN/symbols"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": false,
                "error": { "type": "DuplicateSymbolsFoundError", "code": 16004 }
            })))
            .expect(1)
            .mount(&server)
            .await;
        run_proguard_upload(
            &[mapping],
            &server.uri(),
            "TKN",
            "1.0",
            "1",
            Some("33333333-3333-3333-3333-333333333333".parse().unwrap()),
            None,
            Strategy::Zstd(11),
            &ExtraSuffixes::default(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(puts(&server).await, 0);
    }

    /// A CI re-run of an unchanged build: every map is already there. That is a
    /// success with nothing transferred, not "nothing uploaded".
    #[tokio::test]
    async fn a_rerun_where_every_map_is_already_on_the_server_succeeds_without_a_put() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "a.js.map",
            br#"{"version":3,"debug_id":"did-a","mappings":""}"#,
        );
        write(
            tmp.path(),
            "b.js.map",
            br#"{"version":3,"debug_id":"did-b","mappings":""}"#,
        );

        let server = collector(&["did-a", "did-b"]).await;
        upload_dir(tmp.path(), &server.uri()).await.unwrap();

        assert_eq!(posted_ids(&server).await, vec!["did-a", "did-b"]);
        assert_eq!(puts(&server).await, 0);
    }

    /// `--force` through the real CLI surface: parsed, dispatched, and on the wire.
    /// Calling `run_sourcemap_upload` directly cannot catch `dispatch` dropping it.
    #[tokio::test]
    async fn the_force_flag_reaches_a_source_map_upload_through_dispatch() {
        use clap::Parser;
        for force in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            write(
                tmp.path(),
                "app.js.map",
                br#"{"version":3,"debug_id":"did-1","mappings":""}"#,
            );
            let server = collector(&[]).await;
            let uri = server.uri();
            let dir = tmp.path().to_str().unwrap();
            let mut args = vec![
                "bugsee-cli",
                "--endpoint",
                &uri,
                "--app-token",
                "TKN",
                "debug-files",
                "upload",
                "--type",
                "sourcemaps",
                dir,
                "--version",
                "1",
                "--build",
                "1",
            ];
            if force {
                args.push("--force");
            }
            crate::cli::dispatch(crate::cli::Cli::try_parse_from(args).unwrap())
                .await
                .unwrap();
            let requests = server.received_requests().await.unwrap();
            let post = requests
                .iter()
                .find(|r| r.method.as_str() == "POST")
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
            assert_eq!(
                body.get("overwrite").cloned(),
                force.then_some(serde_json::Value::Bool(true))
            );
        }
    }

    /// `--force` is the escape hatch for a map the server would dedup: it must
    /// reach the wire as `overwrite`, and stay absent without the flag.
    #[tokio::test]
    async fn force_asks_the_server_to_overwrite_a_source_map() {
        for force in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            write(
                tmp.path(),
                "app.js.map",
                br#"{"version":3,"debug_id":"did-1","mappings":""}"#,
            );
            let server = collector(&[]).await;
            run_sourcemap_upload(
                &[tmp.path().to_path_buf()],
                &server.uri(),
                "TKN",
                "1.0",
                "1",
                None,
                Strategy::Zstd(11),
                force,
                None,
                false,
                false,
                false,
                &ExtraSuffixes::default(),
            )
            .await
            .unwrap();
            let requests = server.received_requests().await.unwrap();
            let post = requests
                .iter()
                .find(|r| r.method.as_str() == "POST")
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
            if force {
                assert_eq!(body["overwrite"], serde_json::json!(true));
            } else {
                assert!(body.get("overwrite").is_none(), "{body}");
            }
        }
    }

    /// `--uuid` keys every map by the caller's id, so there is nothing to skip:
    /// an unkeyed map in a scanned directory still uploads, as it always did.
    #[tokio::test]
    async fn uuid_override_still_uploads_maps_that_carry_no_id_of_their_own() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "main.css.map",
            br#"{"version":3,"mappings":""}"#,
        );
        let server = collector(&[]).await;
        run_sourcemap_upload(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            "TKN",
            "1.0",
            "1",
            Some("22222222-2222-2222-2222-222222222222".parse().unwrap()),
            Strategy::Zstd(11),
            false,
            None,
            false,
            false,
            false,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            posted_ids(&server).await,
            vec!["22222222-2222-2222-2222-222222222222"]
        );
        assert_eq!(puts(&server).await, 1);
    }

    /// The ceiling scales with how much there is to send, floor 4, cap 8.
    #[test]
    fn the_default_ceiling_scales_with_the_number_of_maps() {
        // A small build is bounded by its own map count anyway, so the floor is what applies.
        assert_eq!(default_upload_concurrency(0), 4);
        assert_eq!(default_upload_concurrency(1), 4);
        assert_eq!(default_upload_concurrency(32), 4);
        // Past the floor it ramps one slot per 8 maps …
        assert_eq!(default_upload_concurrency(33), 5);
        assert_eq!(default_upload_concurrency(60), 8);
        assert_eq!(default_upload_concurrency(64), 8);
        // … and stops there. A faster link keeps rewarding more streams, but a CI box on a thin
        // uplink does not, and that is the machine this exists for. `--concurrency` goes higher.
        assert_eq!(default_upload_concurrency(200), 8);
        assert_eq!(default_upload_concurrency(100_000), 8);
    }

    /// A map is two round-trips and they used to run strictly one after another: 60 maps took 7.15 s
    /// against a mock with 50 ms of latency (120 requests, the serial floor), and a 200-chunk app at a
    /// realistic RTT spends ~40 s of build time on uploads alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn uploads_overlap_unless_concurrency_is_one() {
        async fn arrivals(concurrency: Option<usize>) -> Vec<&'static str> {
            let tmp = tempfile::tempdir().unwrap();
            for i in 0..6 {
                write(
                    tmp.path(),
                    &format!("c{i}.js.map"),
                    format!(r#"{{"version":3,"debug_id":"did-{i}","mappings":""}}"#).as_bytes(),
                );
            }
            let server = MockServer::start().await;
            let log = ArrivalLog::new();
            let put_url = format!("{}/sourcemap-put", server.uri());
            Mock::given(method("POST"))
                .and(wm_path("/apps/TKN/symbols"))
                .respond_with(RecordArrival {
                    log: log.clone(),
                    kind: "POST",
                    // Delaying the RESPONSE holds each upload open, so a second one can only start if
                    // the uploads genuinely overlap.
                    response: ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "code": 0, "endpoint": put_url }))
                        .set_delay(std::time::Duration::from_millis(150)),
                })
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(wm_path("/sourcemap-put"))
                .respond_with(RecordArrival {
                    log: log.clone(),
                    kind: "PUT",
                    response: ResponseTemplate::new(200),
                })
                .mount(&server)
                .await;

            upload_paths(
                &[tmp.path().to_path_buf()],
                &server.uri(),
                SourcemapUploadTweak {
                    concurrency,
                    ..SourcemapUploadTweak::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(
                posted_ids(&server).await.len(),
                6,
                "every map is still uploaded"
            );
            log.snapshot()
        }

        // No flag: 6 maps sit under the floor, so the ceiling is 4 — NOT the map count, and not a
        // fixed 6. Exactly 4 POSTs go out before the first PUT.
        let defaulted = arrivals(None).await;
        assert_eq!(
            defaulted.iter().position(|k| *k == "PUT"),
            Some(4),
            "the default ceiling should be the ramp's floor of 4 ({defaulted:?})"
        );

        // Exactly 4 — the same reasoning as the None case above. A band ("more than one, no more
        // than four") would also be satisfied by an implementation that silently capped an
        // explicit ceiling at 2.
        let parallel = arrivals(Some(4)).await;
        assert_eq!(
            parallel.iter().position(|k| *k == "PUT"),
            Some(4),
            "an explicit ceiling of 4 must put exactly 4 POSTs on the wire first ({parallel:?})"
        );

        let sequential = arrivals(Some(1)).await;
        assert_eq!(
            sequential,
            vec![
                "POST", "PUT", "POST", "PUT", "POST", "PUT", "POST", "PUT", "POST", "PUT", "POST",
                "PUT"
            ],
            "concurrency 1 must stay strictly sequential"
        );
    }

    #[tokio::test]
    async fn a_failing_upload_still_fails_the_run_when_uploads_overlap() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..6 {
            write(
                tmp.path(),
                &format!("c{i}.js.map"),
                format!(r#"{{"version":3,"debug_id":"did-{i}","mappings":""}}"#).as_bytes(),
            );
        }
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(wm_path("/apps/TKN/symbols"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({ "uuid": "did-3" }),
            ))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .with_priority(1)
            .mount(&server)
            .await;
        let put_url = format!("{}/sourcemap-put", server.uri());
        Mock::given(method("POST"))
            .and(wm_path("/apps/TKN/symbols"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "code": 0, "endpoint": put_url
            })))
            .with_priority(5)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wm_path("/sourcemap-put"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let err = upload_dir(tmp.path(), &server.uri()).await.unwrap_err();
        assert_eq!(
            crate::error::classify(&err),
            crate::exit_code::ExitCode::UploadServer
        );
    }

    /// `--uuid` keys EVERY map in the scan under the same id, so those uploads are not
    /// independent any more: concurrent registrations of one id race each other (the server dedups
    /// among READY records — see `presigned::upload` — so a second POST arriving while the first is
    /// still uploading can leave a second record, and with `--force` the winner decides what ends
    /// up under that id). The override therefore forces sequential uploads, whatever the ceiling.
    #[tokio::test]
    async fn a_uuid_override_uploads_sequentially_however_high_the_ceiling() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..4 {
            write(
                tmp.path(),
                &format!("c{i}.js.map"),
                br#"{"version":3,"mappings":""}"#,
            );
            let _ = i;
        }
        let server = MockServer::start().await;
        let log = ArrivalLog::new();
        let put_url = format!("{}/sourcemap-put", server.uri());
        Mock::given(method("POST"))
            .and(wm_path("/apps/TKN/symbols"))
            .respond_with(RecordArrival {
                log: log.clone(),
                kind: "POST",
                response: ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "code": 0, "endpoint": put_url }))
                    .set_delay(std::time::Duration::from_millis(80)),
            })
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wm_path("/sourcemap-put"))
            .respond_with(RecordArrival {
                log: log.clone(),
                kind: "PUT",
                response: ResponseTemplate::new(200),
            })
            .mount(&server)
            .await;

        run_sourcemap_upload(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            "TKN",
            "1.0",
            "1",
            Some(Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap()),
            Strategy::Zstd(11),
            false,
            Some(8),
            false,
            false,
            false,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap();

        assert_eq!(
            log.snapshot(),
            vec!["POST", "PUT", "POST", "PUT", "POST", "PUT", "POST", "PUT"],
            "an explicit --uuid must not race registrations of the same id"
        );
    }

    /// A failure must STOP the batch, not merely fail the exit code at the end of it. The serial
    /// loop this replaced stopped at the first error; a `buffer_unordered` that collects every
    /// result would keep packing and sending every remaining map — 200 doomed round-trips on a
    /// rejected token — and would discard every error but the first to complete.
    #[tokio::test]
    async fn a_failing_upload_stops_the_batch() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..6 {
            write(
                tmp.path(),
                &format!("c{i}.js.map"),
                format!(r#"{{"version":3,"debug_id":"did-{i}","mappings":""}}"#).as_bytes(),
            );
        }
        let server = MockServer::start().await;
        // The maps are identified in sorted order, so `did-1` is the second upload.
        Mock::given(method("POST"))
            .and(wm_path("/apps/TKN/symbols"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({ "uuid": "did-1" }),
            ))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .with_priority(1)
            .mount(&server)
            .await;
        let put_url = format!("{}/sourcemap-put", server.uri());
        Mock::given(method("POST"))
            .and(wm_path("/apps/TKN/symbols"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "code": 0, "endpoint": put_url
            })))
            .with_priority(5)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wm_path("/sourcemap-put"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let err = upload_paths(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            SourcemapUploadTweak {
                concurrency: Some(1),
                ..SourcemapUploadTweak::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            crate::error::classify(&err),
            crate::exit_code::ExitCode::UploadServer
        );
        // Sequentially that is exactly what the old loop did: register c0, PUT it, register c1,
        // fail — c2..c5 are never touched.
        assert_eq!(posted_ids(&server).await, vec!["did-0", "did-1"]);
        assert_eq!(puts(&server).await, 1);
    }

    /// `--dry-run` is documented as the safe diagnostic, and it could not be used on a freshly built
    /// output directory at all: `sourcemaps inject --dry-run` writes nothing by design, so the maps
    /// still carry no debug-id and the upload then failed with exit 11 on the FIRST one. The JS
    /// bundler plugin works around it by skipping the upload step entirely on a dry run, which means
    /// the one safe way to preview the flow never exercises the flow.
    ///
    /// A dry run sends nothing, so an un-keyed map cannot produce an unfindable symbol — the reason
    /// the real run refuses. It is now reported and counted instead.
    #[tokio::test]
    async fn a_dry_run_reports_maps_with_no_debug_id_instead_of_failing() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "keyed.js.map",
            br#"{"version":3,"debug_id":"11111111-1111-1111-1111-111111111111","mappings":""}"#,
        );
        write(tmp.path(), "bare.js.map", br#"{"version":3,"mappings":""}"#);
        let server = collector(&[]).await;

        // The real run still refuses: uploading an un-keyed map registers a symbol nothing can find.
        let err = upload_paths(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            SourcemapUploadTweak::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            crate::error::classify(&err),
            crate::exit_code::ExitCode::InputInvalid
        );
        assert!(
            posted_ids(&server).await.is_empty(),
            "nothing is registered"
        );

        // The dry run succeeds, and still packs the map that IS keyed.
        upload_paths(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            SourcemapUploadTweak {
                dry_run: true,
                ..SourcemapUploadTweak::default()
            },
        )
        .await
        .unwrap();
        assert!(
            posted_ids(&server).await.is_empty(),
            "a dry run sends nothing"
        );
    }

    /// …and when NOTHING is keyed, the dry run is still a success: there is nothing to warn about
    /// twice, and failing here would put the workaround back.
    #[tokio::test]
    async fn a_dry_run_over_an_entirely_uninjected_build_still_succeeds() {
        let tmp = tempfile::tempdir().unwrap();
        for name in ["a.js.map", "b.js.map"] {
            write(tmp.path(), name, br#"{"version":3,"mappings":""}"#);
        }
        let server = collector(&[]).await;

        upload_paths(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            SourcemapUploadTweak {
                dry_run: true,
                ..SourcemapUploadTweak::default()
            },
        )
        .await
        .unwrap();
        assert!(puts(&server).await == 0 && posted_ids(&server).await.is_empty());
    }

    /// An explicit `--uuid` still wins on a dry run — the override is what keys the map, so it is
    /// not "missing" at all.
    #[tokio::test]
    async fn a_dry_run_with_a_uuid_override_keys_the_map_as_usual() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "bare.js.map", br#"{"version":3,"mappings":""}"#);
        let server = collector(&[]).await;

        run_sourcemap_upload(
            &[tmp.path().join("bare.js.map")],
            &server.uri(),
            "TKN",
            "1.0",
            "1",
            Some(Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap()),
            Strategy::Zstd(11),
            false,
            None,
            false,
            true,
            false,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap();
    }

    /// What we actually PUT: the single `.map` entry, decompressed out of the uploaded zip. The
    /// only way to assert on the bytes that leave the machine rather than on the ones on disk.
    async fn uploaded_map_bytes(server: &MockServer) -> Vec<u8> {
        let requests = server.received_requests().await.unwrap();
        let put = requests
            .iter()
            .find(|r| r.method.as_str() == "PUT")
            .expect("no PUT");
        let mut archive =
            zip::ZipArchive::new(std::io::Cursor::new(put.body.clone())).expect("not a zip");
        assert_eq!(archive.len(), 1, "one entry: just the map");
        let mut entry = archive.by_index(0).unwrap();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut body).unwrap();
        body
    }

    async fn uploaded_map_json(server: &MockServer) -> serde_json::Value {
        serde_json::from_slice(&uploaded_map_bytes(server).await).expect("uploaded map is not JSON")
    }

    /// `sourcesContent` embeds the ORIGINAL SOURCE in the map, which is how symbolication shows
    /// source lines — and also means the upload ships the customer's code to the backend. Teams who
    /// would rather it did not can strip it; they keep file/line/column symbolication and lose the
    /// source snippet.
    #[tokio::test]
    async fn strip_sources_content_removes_the_source_from_what_is_uploaded() {
        let tmp = tempfile::tempdir().unwrap();
        let original = br#"{"version":3,"file":"app.js","debug_id":"11111111-1111-1111-1111-111111111111","sources":["src/app.ts"],"sourcesContent":["const secret = 'hunter2';\n"],"names":[],"mappings":"AAAA"}"#;
        write(tmp.path(), "app.js.map", original);
        let server = collector(&[]).await;

        run_sourcemap_upload(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            "TKN",
            "1.0",
            "1",
            None,
            Strategy::Zstd(11),
            false,
            None,
            false,
            false,
            true,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap();

        let uploaded = uploaded_map_json(&server).await;
        assert!(
            uploaded.get("sourcesContent").is_none(),
            "sourcesContent must not leave the machine: {uploaded}"
        );
        // Everything symbolication needs is still there.
        assert_eq!(uploaded["mappings"], "AAAA");
        assert_eq!(uploaded["sources"], serde_json::json!(["src/app.ts"]));
        assert_eq!(uploaded["debug_id"], "11111111-1111-1111-1111-111111111111");

        // The user's own file is untouched — it is their build output, and their local debugging.
        let on_disk = std::fs::read(tmp.path().join("app.js.map")).unwrap();
        assert_eq!(on_disk, original, "the map on disk must not be rewritten");
    }

    /// The declared `hash` must describe what was UPLOADED, not the file we read.
    #[tokio::test]
    async fn stripping_updates_the_declared_hash() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "app.js.map",
            br#"{"version":3,"debug_id":"22222222-2222-2222-2222-222222222222","sources":["a.ts"],"sourcesContent":["x"],"names":[],"mappings":"AAAA"}"#,
        );
        let server = collector(&[]).await;

        run_sourcemap_upload(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            "TKN",
            "1.0",
            "1",
            None,
            Strategy::Zstd(11),
            false,
            None,
            false,
            false,
            true,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap();

        let requests = server.received_requests().await.unwrap();
        let post: serde_json::Value = serde_json::from_slice(
            &requests
                .iter()
                .find(|r| r.method.as_str() == "POST")
                .unwrap()
                .body,
        )
        .unwrap();
        let uploaded = uploaded_map_bytes(&server).await;
        let expected = {
            use sha1::Digest;
            let digest: [u8; 20] = sha1::Sha1::digest(&uploaded).into();
            hex::encode(digest)
        };
        assert_eq!(post["hash"].as_str().unwrap(), expected);
        assert!(
            !String::from_utf8_lossy(&uploaded).contains("sourcesContent"),
            "and the hash is of the STRIPPED bytes"
        );
    }

    /// Without the flag, the source rides along exactly as before — that is what makes the
    /// symbolicated frame show a source line.
    #[tokio::test]
    async fn sources_content_is_kept_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "app.js.map",
            br#"{"version":3,"debug_id":"33333333-3333-3333-3333-333333333333","sources":["a.ts"],"sourcesContent":["const x = 1;"],"names":[],"mappings":"AAAA"}"#,
        );
        let server = collector(&[]).await;

        upload_dir(tmp.path(), &server.uri()).await.unwrap();

        assert_eq!(
            uploaded_map_json(&server).await["sourcesContent"],
            serde_json::json!(["const x = 1;"])
        );
    }

    /// An INDEXED map (spec §Index-Map: `{"version":3,"sections":[{"offset":…,"map":{…}}]}`) keeps
    /// its source inside each section, not at the top level. Removing only the top-level key left
    /// the source in the upload while reporting success — the flag's entire promise, failing
    /// silently. Webpack emits these for `devtool: 'source-map'` with certain plugins, and the
    /// worker symbolicates them.
    #[tokio::test]
    async fn strip_reaches_inside_an_indexed_map() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "app.js.map",
            br#"{"version":3,"debug_id":"55555555-5555-5555-5555-555555555555","sections":[
                {"offset":{"line":0,"column":0},"map":{"version":3,"sources":["a.ts"],"sourcesContent":["const password = 'hunter2';"],"names":[],"mappings":"AAAA"}},
                {"offset":{"line":9,"column":0},"map":{"version":3,"sources":["b.ts"],"sourcesContent":["const other = 2;"],"names":[],"mappings":"AACA"}}
            ]}"#,
        );
        let server = collector(&[]).await;

        run_sourcemap_upload(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            "TKN",
            "1.0",
            "1",
            None,
            Strategy::Zstd(11),
            false,
            None,
            false,
            false,
            true,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap();

        let body = String::from_utf8(uploaded_map_bytes(&server).await).unwrap();
        assert!(
            !body.contains("hunter2") && !body.contains("sourcesContent"),
            "source must not leave the machine in a section either: {body}"
        );
        // …and the map is still usable: sections, offsets, mappings and the key survive.
        let uploaded: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(uploaded["sections"].as_array().unwrap().len(), 2);
        assert_eq!(uploaded["sections"][1]["offset"]["line"], 9);
        assert_eq!(uploaded["sections"][0]["map"]["mappings"], "AAAA");
        assert_eq!(uploaded["debug_id"], "55555555-5555-5555-5555-555555555555");
    }

    /// The exit code is an integrator contract: 10 means "input not found, do not fall back", 1
    /// means "unexpected, you may fall back". Reading the map through a bare `?` into `anyhow`
    /// classified an I/O failure as 1, unlike `sourcemap::identify` reading the very same file
    /// moments earlier. Driven at the function, because `run_sourcemap_upload` reads the map through
    /// `identify` FIRST — which is exactly why the misclassification could sit here unnoticed.
    ///
    /// Unix-only, like `an_unreadable_map_fails_before_the_bundle_is_modified`: the permission
    /// technique has no Windows equivalent, and `PermissionsExt` does not exist there.
    #[cfg(unix)]
    #[test]
    fn a_strip_that_cannot_read_or_write_is_input_not_found() {
        // As root, chmod 000 does not stop a read; there is nothing to assert.
        if std::env::var_os("USER").is_some_and(|u| u == "root") {
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();

        // 1. The map vanished between `identify` and here (the TOCTOU window).
        let missing = tmp.path().join("gone.js.map");
        let err = stripped_copy_without_sources(&missing, tmp.path(), true).unwrap_err();
        assert_eq!(
            crate::error::classify(&err),
            crate::exit_code::ExitCode::InputNotFound,
            "{err:#}"
        );

        // 2. …or is unreadable.
        let locked = tmp.path().join("locked.js.map");
        std::fs::write(
            &locked,
            br#"{"version":3,"sourcesContent":["x"],"mappings":""}"#,
        )
        .unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let err = stripped_copy_without_sources(&locked, tmp.path(), true).unwrap_err();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            crate::error::classify(&err),
            crate::exit_code::ExitCode::InputNotFound,
            "{err:#}"
        );

        // 3. …or the copy cannot be written.
        let readable = tmp.path().join("ok.js.map");
        std::fs::write(
            &readable,
            br#"{"version":3,"sourcesContent":["x"],"mappings":""}"#,
        )
        .unwrap();
        let out_dir = tmp.path().join("readonly");
        std::fs::create_dir(&out_dir).unwrap();
        std::fs::set_permissions(&out_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let err = stripped_copy_without_sources(&readable, &out_dir, true).unwrap_err();
        std::fs::set_permissions(&out_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            crate::error::classify(&err),
            crate::exit_code::ExitCode::InputNotFound,
            "{err:#}"
        );
    }

    /// A map that carries no `sourcesContent` — or is not the JSON we expect — uploads unchanged
    /// rather than failing: the flag is a privacy preference, not a validator.
    #[tokio::test]
    async fn stripping_a_map_with_no_sources_content_changes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "app.js.map",
            br#"{"version":3,"debug_id":"44444444-4444-4444-4444-444444444444","sources":["a.ts"],"names":[],"mappings":"AAAA"}"#,
        );
        let server = collector(&[]).await;

        run_sourcemap_upload(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            "TKN",
            "1.0",
            "1",
            None,
            Strategy::Zstd(11),
            false,
            None,
            false,
            false,
            true,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap();

        // BYTE-identical: with nothing to strip there is no reason to re-serialize the map, and
        // doing so would change the bytes (and the hash) of a file we were asked to leave alone.
        assert_eq!(
            uploaded_map_bytes(&server).await,
            std::fs::read(tmp.path().join("app.js.map")).unwrap()
        );
    }

    /// A build step that legitimately produces no maps — a monorepo package built without them, a
    /// framework whose server output has none — must not fail the caller's build. Opt-in, because a
    /// scan that finds nothing is a configuration mistake as often as it is a legitimate no-op.
    #[tokio::test]
    async fn allow_empty_turns_an_empty_scan_into_a_success() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "app.js", b"console.log(1)");
        let server = collector(&[]).await;

        let err = upload_dir(tmp.path(), &server.uri()).await.unwrap_err();
        assert_eq!(
            crate::error::classify(&err),
            crate::exit_code::ExitCode::InputNotFound
        );

        upload_paths(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            SourcemapUploadTweak {
                allow_empty: true,
                ..SourcemapUploadTweak::default()
            },
        )
        .await
        .unwrap();
        assert!(posted_ids(&server).await.is_empty());
    }

    #[tokio::test]
    async fn allow_empty_also_covers_a_walk_of_only_stylesheet_maps() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "main.css.map",
            br#"{"version":3,"mappings":""}"#,
        );
        let server = collector(&[]).await;
        upload_paths(
            &[tmp.path().to_path_buf()],
            &server.uri(),
            SourcemapUploadTweak {
                allow_empty: true,
                ..SourcemapUploadTweak::default()
            },
        )
        .await
        .unwrap();
        assert!(posted_ids(&server).await.is_empty());
    }

    /// A path that does not exist is a typo, not an empty build: `--allow-empty` must not swallow it.
    #[tokio::test]
    async fn allow_empty_does_not_swallow_a_path_that_does_not_exist() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("nope");
        let server = collector(&[]).await;
        let err = upload_paths(
            &[missing],
            &server.uri(),
            SourcemapUploadTweak {
                allow_empty: true,
                ..SourcemapUploadTweak::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            crate::error::classify(&err),
            crate::exit_code::ExitCode::InputNotFound
        );
        assert!(err.to_string().contains("does not exist"), "{err}");
    }

    #[test]
    fn discover_sourcemaps_returns_a_deterministic_order() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("m")).unwrap();
        for name in ["z.js.map", "a.js.map", "k.js.map"] {
            write(tmp.path(), name, b"{}");
        }
        write(&tmp.path().join("m"), "b.js.map", b"{}");

        let found =
            discover_sourcemaps(&[tmp.path().to_path_buf()], &ExtraSuffixes::default()).unwrap();
        let rel: Vec<_> = found
            .iter()
            .map(|c| {
                c.path
                    .strip_prefix(tmp.path())
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(rel, vec!["a.js.map", "k.js.map", "m/b.js.map", "z.js.map"]);
    }

    #[tokio::test]
    async fn errors_when_no_maps_found() {
        let tmp = tempfile::tempdir().unwrap();
        let err = run_sourcemap_upload(
            &[tmp.path().to_path_buf()],
            "http://127.0.0.1:1",
            "TKN",
            "1.0",
            "1",
            None,
            Strategy::Zstd(11),
            false,
            None,
            false,
            true,
            false,
            &ExtraSuffixes::default(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no .map source-map files found"));
    }
}

#[cfg(test)]
mod dsym_discovery_tests {
    use super::*;

    /// Build a structurally-valid `.dSYM` skeleton under `dir`
    /// (`<name>.dSYM/Contents/Resources/DWARF/<binary>`). discover_dsyms only
    /// checks structure, not Mach-O validity, so a stub DWARF file suffices.
    fn make_dsym(dir: &std::path::Path, name: &str) -> PathBuf {
        let bundle = dir.join(format!("{name}.dSYM"));
        let dwarf = bundle.join("Contents").join("Resources").join("DWARF");
        std::fs::create_dir_all(&dwarf).unwrap();
        std::fs::write(dwarf.join(name), b"\xcf\xfa\xed\xfe stub macho").unwrap();
        bundle
    }

    fn names(found: &[PathBuf]) -> Vec<String> {
        let mut v: Vec<String> = found
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn discovers_bundles_recursively_in_a_folder() {
        let tmp = tempfile::tempdir().unwrap();
        make_dsym(tmp.path(), "App");
        std::fs::create_dir_all(tmp.path().join("sub")).unwrap();
        make_dsym(&tmp.path().join("sub"), "Framework");
        // Noise: a non-.dSYM dir and a stray file are ignored.
        std::fs::create_dir_all(tmp.path().join("NotADsym")).unwrap();
        std::fs::write(tmp.path().join("readme.txt"), b"x").unwrap();

        let found = discover_dsyms(&[tmp.path().to_path_buf()], &ExtraSuffixes::default()).unwrap();
        assert_eq!(names(&found), vec!["App.dSYM", "Framework.dSYM"]);
    }

    #[test]
    fn explicit_dsym_path_is_taken_as_is() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = make_dsym(tmp.path(), "Direct");
        assert_eq!(
            discover_dsyms(std::slice::from_ref(&bundle), &ExtraSuffixes::default()).unwrap(),
            vec![bundle]
        );
    }

    #[test]
    fn explicit_dsym_without_dwarf_subdir_is_still_trusted() {
        // A caller pointing at a specific (malformed) bundle should get a clear
        // identify error later, not a silent skip — so discovery keeps it.
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("Empty.dSYM");
        std::fs::create_dir_all(&bundle).unwrap();
        assert_eq!(
            discover_dsyms(std::slice::from_ref(&bundle), &ExtraSuffixes::default()).unwrap(),
            vec![bundle]
        );
    }

    #[test]
    fn dir_named_dsym_without_dwarf_is_not_discovered_by_walk() {
        // A `*.dSYM` directory found via a WALK must carry the DWARF subdir to
        // count — avoids false positives on oddly-named folders.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("Bogus.dSYM")).unwrap();
        make_dsym(tmp.path(), "Real");
        let found = discover_dsyms(&[tmp.path().to_path_buf()], &ExtraSuffixes::default()).unwrap();
        assert_eq!(names(&found), vec!["Real.dSYM"]);
    }

    #[test]
    fn deduplicates_when_a_bundle_is_reachable_twice() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = make_dsym(tmp.path(), "Once");
        // Pass both the containing folder (walk finds it) and the explicit bundle.
        let found = discover_dsyms(
            &[tmp.path().to_path_buf(), bundle.clone()],
            &ExtraSuffixes::default(),
        )
        .unwrap();
        assert_eq!(found.iter().filter(|p| **p == bundle).count(), 1);
    }

    #[test]
    fn nonexistent_or_file_path_yields_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"x").unwrap();
        assert!(
            discover_dsyms(&[f, tmp.path().join("nope")], &ExtraSuffixes::default())
                .unwrap()
                .is_empty()
        );
    }
}

#[cfg(test)]
mod rust_upload_tests {
    use super::*;
    use crate::error::classify;
    use crate::exit_code::ExitCode;
    use crate::symbols::pdb::fixture::{synth_pdb, MACHINE_AMD64};
    use std::io::Read;
    use wiremock::matchers::{header, method, path as wm_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use zip::ZipArchive;

    /// The committed aarch64 ELF fixture. `file(1)` reports
    /// BuildID=bca64abfec40dbb631bb8f1c37414472 — the identity the upload must
    /// be keyed by, and the same `code_id` the Rust SDK reports for a module.
    const FIXTURE_BUILD_ID: &str = "bca64abfec40dbb631bb8f1c37414472";

    fn write_elf(dir: &std::path::Path, name: &str) -> PathBuf {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/elf/libsymbol1.so"),
        )
        .unwrap();
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    /// `--force` reaches the wire as `overwrite` for a Rust ELF too (it was
    /// dropped on this path while dSYM and PDB honoured it), and stays absent
    /// without the flag.
    #[tokio::test]
    async fn elf_force_asks_the_server_to_overwrite() {
        for force in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            write_elf(tmp.path(), "myapp");
            let server = MockServer::start().await;
            let put_url = format!("{}/elf-put", server.uri());
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "code": 0, "endpoint": put_url
                })))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let uri = server.uri();
            run_rust_upload(
                &[tmp.path().to_path_buf()],
                &uri,
                "TKN",
                "1",
                "1",
                Strategy::Zstd(11),
                force,
                &ExtraSuffixes::default(),
                false,
            )
            .await
            .unwrap();

            let received = server.received_requests().await.unwrap();
            let post = received
                .iter()
                .find(|r| r.method.as_str() == "POST")
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
            if force {
                assert_eq!(body["overwrite"], true, "{body}");
            } else {
                assert!(body.get("overwrite").is_none(), "{body}");
            }
        }
    }

    /// An ELF binary keyed by its own build-id, packed as a single Zstd entry
    /// and declared with the Breakpad transform — the same contract the NDK
    /// `.so` path uses, so the worker needs no Rust-specific handling.
    #[tokio::test]
    async fn elf_is_keyed_by_build_id_with_the_breakpad_transform() {
        let tmp = tempfile::tempdir().unwrap();
        write_elf(tmp.path(), "myapp");

        let server = MockServer::start().await;
        let put_url = format!("{}/elf-put", server.uri());
        Mock::given(method("POST"))
            .and(wm_path("/apps/TKN/symbols"))
            .and(header("X-Bugsee-Uploader", "cli"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "code": 0, "endpoint": put_url
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wm_path("/elf-put"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let uri = server.uri();
        run_rust_upload(
            &[tmp.path().to_path_buf()],
            &uri,
            "TKN",
            "1.2.3",
            "42",
            Strategy::Zstd(11),
            false,
            &ExtraSuffixes::default(),
            false,
        )
        .await
        .unwrap();

        let received = server.received_requests().await.unwrap();
        let post = received
            .iter()
            .find(|r| r.url.path() == "/apps/TKN/symbols")
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
        assert_eq!(body["uuid"], FIXTURE_BUILD_ID);
        assert_eq!(body["transform"], "breakpad");
        assert_eq!(body["version"], "1.2.3");
        assert_eq!(body["build"], "42");
        assert!(body["hash"].as_str().is_some_and(|h| h.len() == 40));

        let put = received
            .iter()
            .find(|r| r.url.path() == "/elf-put")
            .unwrap();
        let mut zip = ZipArchive::new(std::io::Cursor::new(put.body.clone())).unwrap();
        assert_eq!(zip.len(), 1);
        let mut entry = zip.by_name("myapp").unwrap();
        assert_eq!(entry.compression(), zip::CompressionMethod::Zstd);
        let mut got = Vec::new();
        entry.read_to_end(&mut got).unwrap();
        assert!(got.starts_with(b"\x7fELF"), "the ELF itself is the payload");
    }

    /// Cargo's intermediates hold a hash-suffixed copy of the binary and an
    /// object per dependency. Uploading them would register a symbol document
    /// per crate — so the walk must reach exactly one artifact here.
    #[tokio::test]
    async fn cargo_intermediates_do_not_become_uploads() {
        let tmp = tempfile::tempdir().unwrap();
        write_elf(tmp.path(), "myapp");
        std::fs::create_dir_all(tmp.path().join("deps")).unwrap();
        write_elf(&tmp.path().join("deps"), "myapp-9f8a7b6c");
        std::fs::create_dir_all(tmp.path().join("build/foo-123")).unwrap();
        write_elf(&tmp.path().join("build/foo-123"), "build-script-build");

        let server = MockServer::start().await;
        let put_url = format!("{}/elf-put", server.uri());
        Mock::given(method("POST"))
            .and(wm_path("/apps/TKN/symbols"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "code": 0, "endpoint": put_url
            })))
            .expect(1) // <- exactly one registration, not three
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wm_path("/elf-put"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let uri = server.uri();
        run_rust_upload(
            &[tmp.path().to_path_buf()],
            &uri,
            "TKN",
            "1.0",
            "1",
            Strategy::Zstd(11),
            false,
            &ExtraSuffixes::default(),
            false,
        )
        .await
        .unwrap();
    }

    /// The headline ergonomic fix: a stock `cargo build --release` produces
    /// nothing uploadable, and the failure must hand back the whole recipe
    /// rather than "not found".
    #[tokio::test]
    async fn nothing_found_returns_the_full_cargo_recipe() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("myapp.d"), b"myapp: src/main.rs").unwrap();

        let err = run_rust_upload(
            &[tmp.path().to_path_buf()],
            "http://127.0.0.1:1",
            "TKN",
            "1.0",
            "1",
            Strategy::Zstd(11),
            false,
            &ExtraSuffixes::default(),
            true,
        )
        .await
        .unwrap_err();

        let msg = err.to_string();
        assert!(msg.contains("debug = 1"), "names the DWARF setting: {msg}");
        assert!(msg.contains("split-debuginfo"), "names the Apple setting");
        assert!(msg.contains("--build-id"), "names the ELF setting");
        // Substantive, not structural — a caller must not silently fall back.
        assert_eq!(classify(&err), ExitCode::InputNotFound);
    }

    /// A mixed tree (cross-compiled workspace) routes each format to its own
    /// upload path in one invocation.
    #[tokio::test]
    async fn a_mixed_tree_uploads_every_format_in_one_run() {
        let tmp = tempfile::tempdir().unwrap();
        write_elf(tmp.path(), "linux-app");
        std::fs::write(
            tmp.path().join("win-app.pdb"),
            synth_pdb(
                "dfb8e43a-f242-3d73-a453-aeb6a777ef75".parse().unwrap(),
                1,
                1,
                MACHINE_AMD64,
            ),
        )
        .unwrap();
        let dwarf = tmp.path().join("mac-app.dSYM/Contents/Resources/DWARF");
        std::fs::create_dir_all(&dwarf).unwrap();
        std::fs::write(dwarf.join("mac-app"), b"\xcf\xfa\xed\xfe stub").unwrap();

        // Dry-run: the dSYM stub is not a parseable Mach-O, so this asserts
        // routing + discovery without depending on a real fat binary fixture.
        let findings = rust::discover(&[tmp.path().to_path_buf()], &ExtraSuffixes::default());
        assert_eq!(findings.elves.len(), 1);
        assert_eq!(findings.pdbs.len(), 1);
        assert_eq!(findings.dsyms.len(), 1);
        assert_eq!(findings.uploadable_count(), 3);
    }

    #[tokio::test]
    async fn dry_run_makes_no_network_calls() {
        let tmp = tempfile::tempdir().unwrap();
        write_elf(tmp.path(), "myapp");
        // Unroutable endpoint — any real request would error the run.
        run_rust_upload(
            &[tmp.path().to_path_buf()],
            "http://127.0.0.1:1",
            "TKN",
            "1.0",
            "1",
            Strategy::Zstd(11),
            false,
            &ExtraSuffixes::default(),
            true,
        )
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod pdb_upload_tests {
    use super::*;
    use crate::error::{classify, Error};
    use crate::exit_code::ExitCode;
    use crate::symbols::pdb::fixture::{synth_pdb, MACHINE_AMD64};
    use std::io::Read;
    use uuid::Uuid;
    use wiremock::matchers::{header, method, path as wm_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use zip::ZipArchive;

    const GUID: &str = "dfb8e43a-f242-3d73-a453-aeb6a777ef75";
    /// What `synth_pdb` below resolves to — GUID + DBI age.
    const DEBUG_ID: &str = "dfb8e43a-f242-3d73-a453-aeb6a777ef75-1";

    fn write_pdb(dir: &std::path::Path, name: &str) -> PathBuf {
        let guid: Uuid = GUID.parse().unwrap();
        let p = dir.join(name);
        std::fs::write(&p, synth_pdb(guid, 1, 1, MACHINE_AMD64)).unwrap();
        p
    }

    fn names(found: &[PathBuf]) -> Vec<String> {
        let mut n: Vec<_> = found
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
            .collect();
        n.sort();
        n
    }

    #[test]
    fn discovery_is_case_insensitive_and_confirmed_by_the_magic() {
        let tmp = tempfile::tempdir().unwrap();
        write_pdb(tmp.path(), "app.pdb");
        // Windows filesystems are case-insensitive and older toolchains emit
        // an uppercase extension — skipping it would lose the only symbol file.
        write_pdb(tmp.path(), "OTHER.PDB");
        std::fs::create_dir(tmp.path().join("deps")).unwrap();
        write_pdb(&tmp.path().join("deps"), "nested.pdb");
        // Right extension, not an MSF container.
        std::fs::write(tmp.path().join("notes.pdb"), b"just text").unwrap();
        // Real container, but `target/<profile>/` is full of files we must not
        // treat as symbols.
        std::fs::write(
            tmp.path().join("app.exe"),
            synth_pdb(GUID.parse().unwrap(), 1, 1, MACHINE_AMD64),
        )
        .unwrap();

        let found = discover_pdbs(&[tmp.path().to_path_buf()], &ExtraSuffixes::default()).unwrap();
        assert_eq!(names(&found), vec!["OTHER.PDB", "app.pdb", "nested.pdb"]);
    }

    #[test]
    fn extra_suffix_widens_the_name_match_but_the_magic_still_decides() {
        let tmp = tempfile::tempdir().unwrap();
        write_pdb(tmp.path(), "app.pdb");
        write_pdb(tmp.path(), "APP.DBGPDB");
        // Matches the suffix, not an MSF container.
        std::fs::write(tmp.path().join("notes.dbgpdb"), b"just text").unwrap();

        let without =
            discover_pdbs(&[tmp.path().to_path_buf()], &ExtraSuffixes::default()).unwrap();
        assert_eq!(names(&without), vec!["app.pdb"]);

        let extra = ExtraSuffixes::parse(&[".dbgpdb".to_string()]).unwrap();
        let with = discover_pdbs(&[tmp.path().to_path_buf()], &extra).unwrap();
        assert_eq!(
            names(&with),
            vec!["APP.DBGPDB", "app.pdb"],
            "case-insensitive like the built-in `.pdb`, and confirmed by the magic"
        );
    }

    #[test]
    fn explicit_file_is_trusted_and_reachable_twice_only_once() {
        let tmp = tempfile::tempdir().unwrap();
        let pdb = write_pdb(tmp.path(), "app.pdb");
        // An explicitly-named file bypasses the sniff, so a bad one produces a
        // clear parse error instead of a silent skip.
        let odd = tmp.path().join("no-extension");
        std::fs::write(&odd, b"not a container").unwrap();
        assert_eq!(
            discover_pdbs(std::slice::from_ref(&odd), &ExtraSuffixes::default()).unwrap(),
            vec![odd]
        );

        let found = discover_pdbs(
            &[tmp.path().to_path_buf(), pdb.clone()],
            &ExtraSuffixes::default(),
        )
        .unwrap();
        assert_eq!(found.iter().filter(|p| **p == pdb).count(), 1);
    }

    /// Drives the two-stage presigned upload and returns the captured metadata
    /// POST body plus the PUT'd zip bytes.
    async fn run_upload_capture(
        dir: &std::path::Path,
        force: bool,
    ) -> (serde_json::Value, Vec<u8>) {
        let server = MockServer::start().await;
        let put_url = format!("{}/pdb-put", server.uri());

        Mock::given(method("POST"))
            .and(wm_path("/apps/TKN/symbols"))
            .and(header("X-Bugsee-Uploader", "cli"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "code": 0, "endpoint": put_url
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wm_path("/pdb-put"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let uri = server.uri();
        run_pdb_upload(
            &[dir.to_path_buf()],
            &uri,
            "TKN",
            "1.2.3",
            "42",
            Strategy::Zstd(11),
            force,
            &ExtraSuffixes::default(),
            false,
        )
        .await
        .unwrap();

        let received = server.received_requests().await.unwrap();
        let post = received
            .iter()
            .find(|r| r.url.path() == "/apps/TKN/symbols")
            .unwrap();
        let put = received
            .iter()
            .find(|r| r.url.path() == "/pdb-put")
            .unwrap();
        (
            serde_json::from_slice(&post.body).unwrap(),
            put.body.clone(),
        )
    }

    /// The wire shape the appserver and worker consume. The `uuid` is the PDB's
    /// own debug id — the key a crashing Windows module resolves against.
    #[tokio::test]
    async fn keys_the_upload_by_the_pdb_debug_id() {
        let tmp = tempfile::tempdir().unwrap();
        write_pdb(tmp.path(), "app.pdb");

        let (body, put_zip) = run_upload_capture(tmp.path(), false).await;

        assert_eq!(body["uuid"], DEBUG_ID);
        assert_eq!(body["version"], "1.2.3");
        assert_eq!(body["build"], "42");
        assert!(body["hash"].as_str().is_some_and(|h| h.len() == 40));
        // PDBs carry no Breakpad transform and declare a single id, not a list.
        assert!(body.get("transform").is_none());
        assert!(body.get("uuids").is_none());
        // Absent (not `false`) unless --force: the server dedups by default.
        assert!(body.get("overwrite").is_none());

        // PUT body is a zip whose single entry is the PDB, Zstd-compressed.
        let mut zip = ZipArchive::new(std::io::Cursor::new(put_zip)).unwrap();
        assert_eq!(zip.len(), 1);
        let mut entry = zip.by_name("app.pdb").unwrap();
        assert_eq!(entry.compression(), zip::CompressionMethod::Zstd);
        let mut got = Vec::new();
        entry.read_to_end(&mut got).unwrap();
        assert!(got.starts_with(b"Microsoft C/C++ MSF 7.00"));
    }

    /// `--force` must reach the wire: the pdb POST declares its uuid up front,
    /// so without `overwrite` the server skips signing an upload URL and there
    /// is no way to replace a bad artefact.
    #[tokio::test]
    async fn force_asks_the_server_to_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        write_pdb(tmp.path(), "app.pdb");

        let (body, _) = run_upload_capture(tmp.path(), true).await;
        assert_eq!(body["overwrite"], true);
    }

    #[tokio::test]
    async fn dry_run_packs_without_network() {
        let tmp = tempfile::tempdir().unwrap();
        write_pdb(tmp.path(), "app.pdb");
        // Unroutable endpoint — a network call would error.
        run_pdb_upload(
            &[tmp.path().to_path_buf()],
            "http://127.0.0.1:1",
            "TKN",
            "1.0",
            "1",
            Strategy::Zstd(11),
            false,
            &ExtraSuffixes::default(),
            true,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn no_pdbs_found_is_a_substantive_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let err = run_pdb_upload(
            &[tmp.path().to_path_buf()],
            "http://127.0.0.1:1",
            "TKN",
            "1.0",
            "1",
            Strategy::Zstd(11),
            false,
            &ExtraSuffixes::default(),
            true,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no .pdb files found"));
        // Not a structural error — the caller must NOT fall back to its own path.
        assert_eq!(classify(&err), ExitCode::InputNotFound);
    }

    /// A `.pdb` that cannot be parsed is warned about and skipped, but a run in
    /// which nothing at all was identified must still fail loudly.
    #[tokio::test]
    async fn unparseable_pdbs_fail_the_run() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("broken.pdb"), b"not a container").unwrap();
        let err = run_pdb_upload(
            &[tmp.path().join("broken.pdb")],
            "http://127.0.0.1:1",
            "TKN",
            "1.0",
            "1",
            Strategy::Zstd(11),
            false,
            &ExtraSuffixes::default(),
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<Error>(),
            Some(Error::InputInvalid(_))
        ));
        assert_eq!(classify(&err), ExitCode::InputInvalid);
    }
}

/// `--extension` for the name-matched types whose discovery lives in this file.
/// (`pdb` is covered next to its fixtures above; `elf`, `rust` and
/// `il2cpp-linemap` next to their own discovery.)
#[cfg(test)]
mod extra_suffix_discovery_tests {
    use super::*;

    fn extra(values: &[&str]) -> ExtraSuffixes {
        ExtraSuffixes::parse(&values.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    fn sorted_names(paths: impl IntoIterator<Item = PathBuf>) -> Vec<String> {
        let mut n: Vec<String> = paths
            .into_iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        n.sort();
        n
    }

    #[test]
    fn proguard_picks_up_extra_suffix_alongside_built_in_names() {
        let tmp = tempfile::tempdir().unwrap();
        for name in ["mapping.txt", "r8-release.map.txt", "unrelated.txt"] {
            std::fs::write(tmp.path().join(name), b"a -> b:\n").unwrap();
        }
        let root = vec![tmp.path().to_path_buf()];

        assert_eq!(
            sorted_names(discover_mappings(&root, &ExtraSuffixes::default()).unwrap()),
            vec!["mapping.txt"]
        );
        assert_eq!(
            sorted_names(discover_mappings(&root, &extra(&[".map.txt"])).unwrap()),
            vec!["mapping.txt", "r8-release.map.txt"]
        );
    }

    #[test]
    fn sourcemaps_pick_up_extra_suffix_alongside_dot_map() {
        let tmp = tempfile::tempdir().unwrap();
        for name in ["app.js.map", "main.jsbundle.sourcemap", "app.js"] {
            std::fs::write(tmp.path().join(name), b"{}").unwrap();
        }
        let root = vec![tmp.path().to_path_buf()];
        let names = |found: Vec<SourcemapCandidate>| {
            assert!(found.iter().all(|c| !c.explicit), "walked, not explicit");
            sorted_names(found.into_iter().map(|c| c.path))
        };

        assert_eq!(
            names(discover_sourcemaps(&root, &ExtraSuffixes::default()).unwrap()),
            vec!["app.js.map"]
        );
        assert_eq!(
            names(discover_sourcemaps(&root, &extra(&["sourcemap"])).unwrap()),
            vec!["app.js.map", "main.jsbundle.sourcemap"]
        );
    }

    #[test]
    fn dsyms_pick_up_extra_suffix_bundles_that_still_have_dwarf() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = |name: &str, dwarf: bool| {
            let b = tmp.path().join(name);
            if dwarf {
                std::fs::create_dir_all(b.join("Contents/Resources/DWARF")).unwrap();
            } else {
                std::fs::create_dir_all(&b).unwrap();
            }
            b
        };
        bundle("App.dSYM", true);
        let custom = bundle("App.symbols", true);
        bundle("Empty.symbols", false);
        let root = vec![tmp.path().to_path_buf()];

        assert_eq!(
            sorted_names(discover_dsyms(&root, &ExtraSuffixes::default()).unwrap()),
            vec!["App.dSYM"]
        );
        assert_eq!(
            sorted_names(discover_dsyms(&root, &extra(&[".symbols"])).unwrap()),
            vec!["App.dSYM", "App.symbols"],
            "a suffix match without Contents/Resources/DWARF is not a bundle"
        );
        // An explicit bundle with the custom suffix is trusted as-is, like `.dSYM`.
        assert_eq!(
            discover_dsyms(std::slice::from_ref(&custom), &extra(&[".symbols"])).unwrap(),
            vec![custom]
        );
    }
}

#[cfg(test)]
mod blocking_failed_tests {
    use super::*;

    /// A panic inside `spawn_blocking` must surface as a PANIC on the awaiting task (so `main`
    /// classifies it by phase), not as a generic error that would map to exit 1 after requests went out.
    #[tokio::test]
    #[should_panic(expected = "boom in blocking")]
    async fn a_blocking_panic_is_reraised_not_wrapped() {
        let join = tokio::task::spawn_blocking(|| -> u8 { panic!("boom in blocking") })
            .await
            .map_err(|e| blocking_failed(e, "packing", Path::new("x.map")));
        // Unreachable if the panic is re-raised from inside the map_err above.
        panic!("expected a re-raised panic, got {join:?}");
    }

    #[tokio::test]
    async fn a_cancelled_blocking_task_is_an_error() {
        let handle = tokio::spawn(async {
            tokio::task::spawn_blocking(|| std::thread::sleep(std::time::Duration::from_millis(50)))
                .await
        });
        handle.abort();
        // Build a cancelled JoinError the supported way: abort a task and await it.
        let e = handle.await.unwrap_err();
        assert!(e.is_cancelled());
        let err = blocking_failed(e, "packing", Path::new("x.map"));
        assert!(err.to_string().contains("packing x.map failed to run"));
    }
}

/// How each walker treats symlinks (issue #71). They were written one at a time and disagreed:
/// these pin the answers so the shared scanner changes them knowingly.
#[cfg(all(test, unix))]
mod symlink_policy_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// `root/real/<name>` (a file), `root/linked/<name>` -> it (the name is what each type
    /// matches, so the link carries it too), `outside/<name>` reachable only through the
    /// directory symlink `root/link_dir`.
    fn tree(name: &str) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::write(root.join("real").join(name), b"{}").unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join(name), b"{}").unwrap();
        std::fs::create_dir_all(root.join("linked")).unwrap();
        symlink(root.join("real").join(name), root.join("linked").join(name)).unwrap();
        symlink(&outside, root.join("link_dir")).unwrap();
        // A link to a DIFFERENT file is a candidate of its own.
        std::fs::create_dir_all(root.join("solo")).unwrap();
        symlink(outside.join(name), root.join("solo").join(name)).unwrap();
        (tmp, root)
    }

    fn names(found: impl IntoIterator<Item = PathBuf>, root: &Path) -> Vec<String> {
        let mut n: Vec<String> = found
            .into_iter()
            .map(|p| {
                p.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        n.sort();
        n
    }

    #[test]
    fn proguard_symlink_policy() {
        let (_tmp, root) = tree("mapping.txt");
        let found =
            discover_mappings(std::slice::from_ref(&root), &ExtraSuffixes::default()).unwrap();
        // A directory symlink is not descended; a link to a file inside the root is the same
        // file as its target, reported once (as the real path); a link out of the root is not
        // read at all (a checkout must not be able to point the upload at, say, a secrets file).
        assert_eq!(names(found, &root), vec!["real/mapping.txt"]);
    }

    #[test]
    fn explicit_sourcemaps_are_never_swapped_for_another_name_of_the_same_file() {
        let (_tmp, root) = tree("app.js.map");
        let link = root.join("linked/app.js.map");
        let found = discover_sourcemaps(&[link.clone(), root], &ExtraSuffixes::default()).unwrap();
        let named: Vec<_> = found
            .iter()
            .filter(|c| c.path.ends_with("app.js.map"))
            .collect();
        assert_eq!(named.len(), 1, "{found:?}");
        assert!(named[0].explicit && named[0].path == link, "{found:?}");
    }

    #[test]
    fn a_link_into_another_root_counts_once() {
        // `il2cpp-linemap` reads links wherever they point, so it is where one file can be reached
        // under two roots.
        let name = "LineNumberMappings.json";
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join(name), b"{}").unwrap();
        symlink(b.join(name), a.join(name)).unwrap();
        let found =
            crate::symbols::il2cpp_linemap::discover(&[a, b.clone()], &ExtraSuffixes::default())
                .unwrap();
        let paths: Vec<_> = found.into_iter().map(|c| c.json_path).collect();
        assert_eq!(paths, vec![b.join(name)]);
    }

    #[test]
    fn sourcemaps_symlink_policy() {
        let (_tmp, root) = tree("app.js.map");
        let found =
            discover_sourcemaps(std::slice::from_ref(&root), &ExtraSuffixes::default()).unwrap();
        assert_eq!(
            names(found.into_iter().map(|c| c.path), &root),
            vec!["real/app.js.map"]
        );
    }

    #[test]
    fn il2cpp_symlink_policy() {
        let (_tmp, root) = tree("LineNumberMappings.json");
        let found = crate::symbols::il2cpp_linemap::discover(
            std::slice::from_ref(&root),
            &ExtraSuffixes::default(),
        )
        .unwrap();
        assert_eq!(
            names(found.into_iter().map(|b| b.json_path), &root),
            vec![
                "real/LineNumberMappings.json",
                "solo/LineNumberMappings.json"
            ]
        );
    }

    #[test]
    fn dsym_symlink_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let bundle = |dir: &Path| {
            let b = dir.join("App.dSYM");
            std::fs::create_dir_all(b.join("Contents/Resources/DWARF")).unwrap();
            b
        };
        let real = bundle(&root.join("real"));
        let outside = tmp.path().join("outside");
        bundle(&outside);
        symlink(&real, root.join("link_App.dSYM")).unwrap();
        symlink(&outside, root.join("link_dir")).unwrap();
        let found = discover_dsyms(std::slice::from_ref(&root), &ExtraSuffixes::default()).unwrap();
        assert_eq!(names(found, &root), vec!["real/App.dSYM"]);
    }
}
