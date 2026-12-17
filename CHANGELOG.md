# Changelog

All notable changes to `bugsee-cli` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.0] - 2026-12-17

### Changed
- **One directory scanner for every `debug-files upload` type (#71).** `proguard`, `sourcemaps`, `pdb`,
  `dsym`, `il2cpp-linemap`, `elf` and `portable-pdb` now share `symbols::scan`: sorted walk, directory
  symlinks never descended, one empty-input policy. Exit codes are unchanged except:
  an unreadable root directory now fails with exit 10 (11 for `elf`, as before) instead of reading as
  "empty" -- so `sourcemaps --allow-empty` on an unreadable directory exits 10, not 0.
  File symlinks stay as they were: skipped by `proguard`, `sourcemaps`, `pdb` and `portable-pdb`, read by
  `elf` and `il2cpp-linemap`. A root that cannot even be stat'ed (a parent denying search) now fails with
  exit 10 for `proguard`, `pdb`, `dsym` and `il2cpp-linemap` instead of being skipped with a warning. An unreadable entry below the root is now logged
  as a warning (`elf` and `portable-pdb` still fail). `rust` discovery keeps its own walker.
  `xcode upload-dsyms` follows the same rule for a `DWARF_DSYM_FOLDER_PATH` that lists but is not
  searchable (mode 0644): with a `.dSYM` inside it still exits 11 with the
  `ENABLE_USER_SCRIPT_SANDBOXING` hint (as in 0.9.0); with no `.dSYM` it now exits 11 with that hint
  instead of 0. Every other `upload-dsyms` outcome is unchanged (#151).

### Security
- **Response bodies and request URLs no longer leak the app token, API keys or presigned query strings (#137).**
  The `xcode post-action` size-check skip notice used to carry a 200-character preview of the baseline
  response body; a proxy or captive-portal error page that echoes the request URL
  (`/v2/apps/<token>/builds/baseline?...`) put the app token on stderr, where CI logs keep it. The notice now
  names only the status and a reason class (non-2xx or error response, unparseable response, unreachable).
  Every other place that showed server text -- registration, chunk-options, chunk-check, chunked-submit and
  symbol-metadata errors, including those in `upload ... --json` output -- now runs it through one redactor
  (the `/apps/<token>` segment, any query string or fragment, `key=value` credential pairs, long token-like
  runs and the known app token are masked; a server-supplied error `type`/`message` too, and the text is flattened to one line before it is truncated), and
  the HTTP-client error text no longer carries the request URL. Storage-PUT error handling from #136 is unchanged.
- **Failed storage uploads no longer echo the storage response body (security).** A failed PUT to object
  storage (artefact, chunk, symbol, build-info and sidecar PUTs) used to put up to 512 bytes of the raw
  response into the error text (stderr, `sidecar_failures[].reason`; the `--json` `error` added by #135
  would have carried it too). An S3
  `SignatureDoesNotMatch` body echoes the presigned query (`X-Amz-Credential`, `X-Amz-Security-Token`,
  `X-Amz-Signature`) and the signing inputs. The error now carries only the HTTP status, the parsed
  S3 `<Code>` and a `<Message>` that holds no request data (else just the code; a body with no valid
  code gives a fixed "storage rejected the upload" text).
- **`ios-deps` no longer sends credentials embedded in a Swift package URL ([#113]).** The
  `url` of an SPM dependency (`Package.resolved` `location` / `repositoryURL`) was copied
  verbatim into `dependencies.json`, so a private-package pin such as
  `https://<token>@host/org/repo.git` reached the backend. It is now redacted with the build-info
  contract's URL-redaction algorithm (`sdk/build-info/dependencies.md`, the same rule in every
  producer): userinfo, query and fragment are dropped and scheme, host, port and path are kept
  (so OSV `SwiftURL` lookups are unaffected); an scp-style `git@host:org/repo` becomes
  `ssh://host/org/repo`; local paths and package specifiers (`github:acme/lib`) only lose query
  and fragment. Anything ambiguous (an `@` after the first slash, such as `/org/pkg@1.0.git`; a
  `?`/`#`/`\` inside a URL credential; an encoded `@`, `%40`; a control character) is omitted, never
  guessed: the entry stays, without `url`, and a warning names the package. A Cartfile
  `git "<url>"` / `binary "<url>"` line, whose URL becomes the dependency `name`/`id`, goes through
  the same redaction (every origin, including an encoded `user%3Apass%40host/repo`); an
  unredactable value drops that entry, and a name that is redacted (userinfo or query cut, scp rewritten to `ssh://host/org/repo`) gets a
  new dependency id once.

### Fixed
- **`upload build` no longer reports an in-band rejected registration as `build_registered:true` (#144).**
  A registration answered HTTP 200 with `{"ok":false,"error":{...}}` (how the appserver reports errors) now
  registers nothing on either transport: `--chunked` no longer prints `build_registered:true` (which means
  "do not retry"), `ApplicationNotFoundError` exits 21, and other errors exit 30 with the redacted type and
  message. A 2xx with an unusable body now answers the same on both paths: `build_registered:true`.
- **TLS trust failures name their cause (#145).** A server certificate from an untrusted CA used to end
  as `upload failed: ...: error sending request`. A failed request (send-time transport error) now appends its `source()` chain
  (`invalid peer certificate: UnknownIssuer`), redacted like every server-derived text, and an unknown-issuer
  failure adds a hint about the OS store and `SSL_CERT_FILE` / `SSL_CERT_DIR` (now in `--help`). Exit
  codes are unchanged (31).
- **`upload build --chunked --json` prints its object when the submit's 2xx body is unusable (#138).** The
  final `/builds/chunked` request creates the build; when it answered 2xx but the body was unreadable, not
  JSON or had no `build_id`, stdout stayed empty although the server may have created the build. It now
  carries the same object as the single-PUT path (`build_registered: true`, `build_id: null`, `error`,
  server text redacted) and the exit stays non-zero. A failure in an earlier chunked step (options, check,
  a chunk PUT) registered nothing and prints nothing; a refused (non-2xx) or transport-failed submit also
  prints nothing, which does not prove the server never created the build.
- **`xcode post-action` size check: an unusable baseline is a skip with a notice (#133).** When the baseline
  lookup cannot be used (an unparseable or `build`-less response body, a non-2xx answer, an unreachable
  server), a `Bugsee size check skipped: baseline unavailable (...)` line now goes to stderr instead of
  only a low-level log line, so a broken or proxied response no longer looks like a first build. The exit
  code is unchanged.
- **`upload build --json` prints its object on a failure after registration too (#135).** When the build
  registered but the artefact PUT then failed (the default single-PUT path; `--chunked` followed in #138), stdout now carries the JSON object with
  `build_registered: true`, the `build_id` and an `error` field; the exit code stays non-zero. `build_id` is
  now `null` (not `""`) in both objects when the server returned no id. An error
  before registration still prints nothing.
- **`xcode post-action` size check: send `exclude_uuid` on the baseline request (#123).** The uuid of the
  build about to be registered is now passed as `exclude_uuid` (only when non-blank; the server answers a
  blank value with 400), so a CI re-run of a build that failed its size check no longer picks up its own
  first attempt as the baseline (zero growth, silent pass). This holds when the main executable's
  `LC_UUID` is readable; with the random fallback uuid a re-run cannot match its first attempt. `build size-check` already forwards
  `--exclude-uuid`.
- **`ios-deps`: Carthage `git`/`binary` entries use the repo basename as `name`/`id` ([#117], [#130]).**
  `name` (so `id`, the dedupe and build-over-build diff key) was the whole redacted url, so the same
  `Cartfile.resolved` produced different entries with and without the CLI. It is now the last path
  segment of the redacted location (`.git` stripped for `git`), exactly as the Python agent: `git
  "https://h/org/Foo.git"` is `library::Foo`, `binary ".../Bin.json"` is `library::Bin.json`, a
  `github "owner/repo"` shorthand keeps `owner/repo`. The remote `url` (redacted; never for a local
  path or `file:` url) and `spm` ecosystem are unchanged; `binary` has neither. Lines of any other
  kind are skipped, as the agent does. Two repos with the same basename now share an `id` (the first is kept and a warning is logged). An entry with no derivable name (`.../.git`, `/`) is dropped with a warning; the Python agent now drops these too (bugsee-cocoa #368), so the two agree.
- **`xcode post-action` size check: a percent threshold is now inclusive at exact equality (#122).** The
  gate compared a rounded float percentage, so 10000 -> 12900 bytes (28.999999999999996%) missed a 29%
  gate. It now compares `delta * 100 >= threshold * base` in exact integer math on the threshold's decimal
  form (up to 12 fractional digits), so fractional thresholds such as 0.27% and 1.0000006% are exact too.
- **`ios-deps` entries now carry an `ecosystem` ([#111]), so iOS dependencies are
  vulnerability-scanned.** The worker builds a scan query only for a library entry whose
  `ecosystem` maps to an OSV one, and the CLI emitted none, so whenever the CLI was present (the
  normal case) an iOS build got a Dependencies list but zero findings. `Podfile.lock` entries are
  `cocoapods` (not a pod listed under `EXTERNAL SOURCES` / `CHECKOUT OPTIONS`: a `:git` / `:path`
  fork or development pod is not the public pod of that name, so it is not tagged); `Package.resolved` (v1/v2/v3) entries and Carthage `github`/`git` entries are
  `spm`, only with a remote `url` (what that lookup is keyed on). A Carthage `binary` entry, a
  local-path Carthage `git` remote and `otool` vendored frameworks have neither `url` nor
  ecosystem (nothing to scan); the same now holds for a `Package.resolved` pin whose `location`
  is local (a path or `file:`) or a registry identity, whose `url` is no longer sent (it was a
  filesystem path or a non-URL) so a same-id CocoaPods entry stays scannable. A `Package.resolved` pin resolved only to a branch
  or revision (no `state.version`) is listed with its `url` and version but not tagged, since OSV
  matches a branch name as an ordinary version (bugsee-background-worker#206); Carthage versions
  are sent as written, as the agent does. Carthage
  `github`/`git` entries also gain a `url` (the OSV `SwiftURL` key), as the Python agent already
  emitted; it is derived from the already credential-sanitised `name` ([#113]), so no
  secret-bearing value is added. When dedup adopts an SPM `url` over a CocoaPods entry, the
  ecosystem follows the url, but a url-bearing yet unscannable entry (a branch-only pin) never
  displaces a scannable CocoaPods one. The Python agent
  (bugsee-cocoa#365, #368) now matches this CLI for forked/local pods, `Package.resolved` pins and
  Carthage `git` entries that are not a remote `scheme://` origin (kept with no `url` and no `ecosystem`).
- **Behaviour change: `upload build --deps` / `--timings` no longer fails the run when a sidecar upload fails (#112, #119).**
  A failing build-info bundle PUT used to exit 30/31 with no build id printed (plain `--deps`, no `--json`);
  a sidecar failure after a successful registration now exits 0, prints the build id on stdout and logs a stderr
  warning (`--json` lists it in `sidecar_failures`; `xcode post-action`'s report gains `sidecar_failures`
  and `build_registered` stays true). Integrators on an old version floor get this without opting in: a
  caller that relied on a non-zero exit to detect a lost deps/timings upload must read the warning or
  `sidecar_failures` instead. Also: `upload build` no longer drops `--deps`/`--timings` when the server's
  build-info bundle is switched off: it also requests the per-sidecar uploads and PUTs gzipped sidecars to
  them (also as a fallback if the bundle PUT fails), and warns when a supplied sidecar cannot be uploaded.
- **`build baseline` / `build size-check` / `xcode post-action` baseline request and `upload build --chunked` chunk-options request send the `X-Bugsee-Uploader: cli` header (#146, #151).**
  The baseline GET was one of two API requests without the telemetry header; the other, the `upload build
  --chunked` `GET .../builds/chunk-options`, now sends it too (#151). Storage PUTs to presigned URLs
  deliberately carry no Bugsee header.
- **A size-check percent threshold below 1e-12 is rejected instead of firing on any growth (#146).** The
  gate resolves 12 fractional digits, so e.g. `--fail-pct 1e-13` truncated to 0 and failed on any growth
  ("exceeds fail threshold 0.0%"). `build size-check --warning-pct/--fail-pct` now exit 20 and
  `xcode post-action --size-check-{warning,fail}-pct` exit 2 (clap) for a positive value below 1e-12. A
  nonzero value that underflows to 0.0, such as `1e-999`, counts as below 1e-12; `0` and `0e-999` are a
  genuine zero and still disable that percent threshold (the byte thresholds stay active). The same value in
  `BUGSEE_SIZE_CHECK_{WARNING,FAIL}_PCT` is ignored (that percent threshold is off; the byte thresholds
  stay active) with a stderr warning, unless a valid matching flag overrides the variable first, in which
  case the variable is never parsed and nothing is warned.

### Added
- **Custom CA bundles: the OS trust store and `SSL_CERT_FILE` / `SSL_CERT_DIR` (#127).** The shared HTTP
  client trusted only the bundled webpki roots, so every call failed behind a TLS-intercepting corporate
  proxy. It now also trusts, on top of the bundled roots, the PEM certificates named by
  `SSL_CERT_FILE` / `SSL_CERT_DIR` when they yield at least one usable certificate, and the OS trust store otherwise (the
  variables replace the OS store, not the bundled roots; a stale or empty value falls back to the OS store). `update` now uses the same TLS trust
  configuration. An unreadable or invalid CA file, directory or certificate logs a warning (once per run) naming
  the path and the CLI continues with the remaining roots. No OpenSSL or native-tls dependency: the OS store is read through
  `rustls-native-certs` (Keychain, schannel, openssl-probe path discovery).
- **`upload build --json`: a stable machine-readable outcome (#110).** Prints one JSON object on stdout:
  `{"build_registered", "build_id", "sidecar_failures":[{"sidecar","reason"}], "dry_run"}`. A build-info
  sidecar (deps/timings) failure after a successful registration still exits 0 (the build IS registered)
  and is listed in `sidecar_failures`, so callers such as the JavaScript bundler plugins can tell
  "registered, sidecar failed" from a failed registration without parsing stderr, and know not to retry
  (a second registration POST can double-register). Without `--json` stdout is unchanged (the bare build
  id) and the `build registered` log line stays. `sidecar` is `"dependencies"` or `"timings"`. Since
  #135 the object is also printed when a step after a successful registration fails (see Fixed); an error
  before registration prints nothing and exits non-zero.
- **`build baseline` and `build size-check`: the size check for every artefact format (#121).** The check
  was reachable only through `xcode post-action` (and hardcoded `format=ipa`), so the JavaScript bundler
  plugins queried the endpoint with a plain `fetch` and lost the CLI's `HTTP_PROXY`/`HTTPS_PROXY`
  handling and its retry of 408/429/5xx and transport errors. `build baseline` prints the baseline;
  `build size-check --artifact-size N` evaluates the `BUGSEE_SIZE_CHECK_*` thresholds (or flags) with the
  same evaluator and prints a `pass`/`warn`/`fail`/`skipped` verdict (`--json`). Exit 0 for pass, warn and
  skipped, 40 for fail; an unreachable server is `skipped` (`baseline_unavailable`) and never fails the
  build unless `--fail-on-error` (21/30/31). `--exclude-uuid` is forwarded to the baseline lookup only
  when given. `xcode post-action`'s own baseline lookup now also retries (2 attempts, shared with `build`). **New capability: an integrator
  must raise its minimum CLI version to the release containing it.**

## [0.9.0] - 2026-11-04

### Added
- **Unity Mono Release builds now symbolicate: `debug-files upload --type portable-pdb` and
  `convert --to bmf` ([#86], [#99]).** A Unity Mono Release build ships no pdb, so the runtime
  prints a managed frame as `at Ns.Class.Method (args) [0x0000b] in <module-id>:0`. The CLI pairs
  each assembly the compiler produced with its portable pdb, converts them to a BMF mapping keyed
  by method signature and IL offset, and uploads it under the module id (MVID) the app actually
  ships. `--shipped-dir` covers the builds whose linker rewrites the assemblies (managed stripping
  Low or higher): the BMF is keyed by the shipped MVID. A pdb that does not belong to its assembly
  exits 11 and uploads nothing, and a failed run leaves no partial set of results. The worker
  side (bugsee/bugsee-background-worker#143) is deployed to staging. See
  `docs/unity-mono-portable-pdb.md`. **New capability: an integrator must raise its minimum CLI
  version to 0.9.0 before using it.**

### Fixed
- **`bugsee-cli update` on Windows no longer accumulates leftover binaries ([#103]).**
  `self-replace`'s helper makes one attempt to delete the old binary after the updater exits and
  never retries, so a file scanner holding it at that moment left an 8 MB copy in `%TEMP%` for
  good, once per update. `update` now removes such leftovers from earlier runs before replacing
  itself (only the crate's own names for this binary, in any case, with the exact 32-letter random
  part; errors ignored). Windows only; nothing changes on macOS or Linux.
- **A Rust panic no longer exits 101 ([#98]).** 101 is outside the exit-code contract, so every integrator
  read it as a substantive failure: the Gradle plugin (bugsee/bugsee-android-gradle-plugin#96) did
  not fall back to its Kotlin uploader, and the iOS `BugseeAgent` did not either. A panic is now
  caught in `main` and mapped by phase. Before any network request was sent (a read-only GET counts too, so
  the answer errs towards "may have been sent") it exits **1** (`Unexpected`), which every integrator already treats as "fall back". Once a request may have
  been sent it exits the new code **50** (`InternalAfterSend`): the server's state is unknown, so
  nothing may redo the work blindly (a build registration would be duplicated). 50 is in the
  reserved no-fallback range, so an older integrator treats it as a substantive failure, exactly as
  it treated 101. A panic inside a `spawn_blocking` task (sourcemap strip/pack) is re-raised so it is
  classified the same way. The message and location still go to stderr. No other exit code changes.

### Changed
- `self-replace` 1.5.0 -> 1.5.1 ([#97]): widens its `windows-sys` range to avoid duplicate versions in the
  tree. The Windows `update` path is now exercised for real in CI, on x64 and ARM64, in a dedicated
  `self-update` check ([#100], [#102], [#103]).

[#86]: https://github.com/bugsee/bugsee-cli/issues/86
[#97]: https://github.com/bugsee/bugsee-cli/pull/97
[#98]: https://github.com/bugsee/bugsee-cli/pull/98
[#99]: https://github.com/bugsee/bugsee-cli/pull/99
[#100]: https://github.com/bugsee/bugsee-cli/pull/100
[#102]: https://github.com/bugsee/bugsee-cli/pull/102
[#103]: https://github.com/bugsee/bugsee-cli/pull/103
[#111]: https://github.com/bugsee/bugsee-cli/issues/111
[#113]: https://github.com/bugsee/bugsee-cli/issues/113
[#117]: https://github.com/bugsee/bugsee-cli/issues/117
[#130]: https://github.com/bugsee/bugsee-cli/issues/130

## [0.8.2] - 2026-10-30

### Security
- **`zip` 8.6.0 -> 9.1.2, and no `zip` 7.x left in the tree.** `symbolic-debuginfo` 13.9.0 pulled
  in `zip` 7.2.0 through its default `sourcebundle` feature, inside the advisories' vulnerable
  range (<9.0.0), and neither 13.9.0 nor 14.0.0-alpha.4 builds with that feature off. The CLI now
  takes `symbolic-common` / `symbolic-debuginfo` from `bugsee/symbolic` (upstream 13.9.0 plus
  getsentry/symbolic#1097, the zip 7.2.0 -> 9 bump, and a `zstd` 0.13 -> 0.14 bump) as a pinned
  git dependency, until a `symbolic` release includes those changes ([#96]). Also refreshes `rustls` (0.23.46), `tokio` (1.54),
  `uuid`, `plist`, `memmap2`, `zstd-sys` and other transitive dependencies.
- **Nine more RustSec advisories cleared; `cargo audit` reports none.** Each bump was read
  against its upstream changelog and exercised against the live endpoints and real symbol files
  (see Verification).
  - `h2` 0.4.14 -> 0.4.20 (RUSTSEC-2026-0258). HTTP/2 client used by every upload. Hardening
    only: bounded small-DATA-frame floods, a cap on HPACK table size, validated `content-length` /
    `:status` / GOAWAY frames, flow-control and reset-limit accounting fixes. A compliant server
    sees no change.
  - `rustls-webpki` 0.103.15 -> 0.103.16 (RUSTSEC-2026-0382): rejects certificate paths through a
    small set of distrusted intermediate public keys.
  - `webpki-roots` 1.0.7 -> 1.0.11 (RUSTSEC-2026-0381): the bundled root store drops Atos
    TrustedRoot 2011, SecureSign Root CA12 and three eMudhra emSign roots, and adds SECOM and Telia
    TLS roots. None of them are in the chains of `api.bugsee.com`, `download.bugsee.com` or S3.
  - `quinn-proto` 0.11.17 -> 0.11.19 (RUSTSEC-2026-0338, -0340, -0343). Lockfile-only: reached
    through reqwest's optional HTTP/3 feature, which this crate does not enable, so it is never
    compiled; bumped so the lockfile stops advertising it.
  - `zstd` 0.13 -> 0.14.3, `zstd-safe` 7.2 -> 8.2 (RUSTSEC-2026-0391, -0398, -0403). Pulled in by
    `symbolic-debuginfo`, not by this crate (which already used 0.14), so the fix is in the
    fork. The only use is decompressing zstd-compressed ELF sections; the 0.14 breaking changes
    (dictionary borrowing, license, bindgen) do not touch that call.

### Verification
- The stock-`symbolic` build and this build were compared on the same inputs: 2,160 CLI
  invocations over 315 files and 45 directories (system Mach-O fat binaries and the `symbolic` and
  repo fixtures) gave identical exit code, stdout and stderr; 30 real uploads (ELF, PDB, dSYM and
  Rust flows) gave byte-identical registration bodies and uploaded packages.
- `scripts/e2e_flows.py` passes against both, inside its peak-memory budgets; the new build reaches
  `api.bugsee.com` and `download.bugsee.com` over TLS/HTTP2 with the same responses as before.

### Changed
- **Symbol parsing comes from a pinned fork of `symbolic`** (see Security above); behaviour is
  unchanged.
- **MSRV raised to 1.89** (`rust-version`): `uuid` 1.29 requires it. Verified with
  `cargo +1.89 check --all-targets`.
- **No ANSI colour codes in logs unless stderr is a terminal.** Xcode and Gradle build logs, CI
  logs and the detached `bugsee-cli.log` no longer contain escape codes; a non-empty `NO_COLOR`
  also turns colour off.
- **The legacy `@bugsee/bugsee-cli` npm package is no longer published.** Use `@bugsee/cli`.

[#96]: https://github.com/bugsee/bugsee-cli/issues/96

## [0.8.1] - 2026-10-08

### Changed
- **`debug-files upload --type elf` upgrades a stored symbol table to DWARF without `--force`.**
  A library first uploaded as an AGP `SYMBOL_TABLE` (`.so.sym`) and later available with debug
  info shares one GNU build-id, so the server skipped the richer file and `--force` (which re-sends
  every library in the run) was the only remedy. Each library now declares what it can symbolicate —
  `format_variant` = `dwarf` or `symtab`, read from the file itself, never its name — and asks the
  server to replace a poorer stored copy (`replace_if_richer`). A symbol table replaced by an
  unstripped library transfers once and logs `upgraded SYMBOL_TABLE -> FULL` (`upgraded=N` in the
  run summary); re-running with the same file, or offering a symbol table when the server holds
  debug info, transfers nothing — the server never downgrades. `--force` still means "always
  replace" and still declares the variant. See [#78].
  - Needs the appserver change in bugsee-appserver#65-#67 (deployed to production before this
    release is adopted). Against a server without it the new fields are ignored and behaviour is
    unchanged; a skipped library with debug info then still gets the "re-run with `--force`" advice,
    which a current server no longer prints because it would be wrong.
  - The new fields are sent only for `--type elf`. Every other upload flow's wire body is unchanged.
  - Known limits: `--type rust` ELF does not send the fields yet, and a library carrying only
    `.dynsym` symbols is labelled `symtab`, so a later true `SYMBOL_TABLE` for it does not replace
    it (a missed upgrade, never a lost symbol).

[#78]: https://github.com/bugsee/bugsee-cli/issues/78

## [0.8.0] - 2026-10-07

### Added
- **`debug-files upload --type elf` accepts directories.** One or more directories (and/or
  `native-debug-symbols.zip` files) are scanned; directories are walked recursively for `.so` /
  `.so.dbg` / `.so.sym` (+ `--extension`) and read in place, so a Gradle build can point it at
  `merged_native_libs/<variant>` without re-zipping. One upload per GNU build-id across all
  paths. A directory with no matching libraries exits 10; an empty zip still only warns. Directory
  symlinks are not descended (file symlinks are read), and any I/O error while scanning (an
  unreadable subdirectory or library, a dangling link) fails with exit 11 rather than uploading a
  partial set. See [#69].

### Changed
- **`debug-files upload --type il2cpp-linemap` validates `LineNumberMappings.json` before packing
  it.** It is checked as a stream (these files run to tens of MB) against the shape the
  symbolicator reads, `{cpp_path: {cs_path: {cpp_line: cs_line}}}` with non-negative integer line
  numbers. A truncated, wrong or otherwise corrupt file now exits 11 naming the file and the
  problem, in a dry run too, and uploads nothing; it used to upload "successfully" and leave every
  IL2CPP crash unsymbolicated. The optional top-level `__debug-id__` sentinel is ignored, as the
  symbolicator ignores it. An empty map is still accepted (with a warning). Integrators that
  treated this command's success as proof of a usable map can now rely on it.
- **`--type elf` collects every input before uploading anything.** A corrupt second zip now aborts
  (exit 11) before the first zip uploads, instead of after. A path that does not exist now exits
  10 (input not found) rather than 11; both are in the no-fallback range.
- **Presigned symbol uploads no longer hold the whole archive in memory.** The PUT body and the
  SHA-1 are streamed from disk in 64 KiB chunks (the PUT keeps an exact `Content-Length`,
  re-opens the file per retry and follows 307/308 redirects itself, which reqwest cannot do for a
  streamed body), and the ELF identity scan memory-maps libraries instead of reading
  them. Peak RSS for four 100 MB libraries dropped from 564 MB to 36 MB. Wire format unchanged.
  The one new constraint: a directory passed to `--type elf` must not be written to while it is
  scanned (a library truncated under its mapping is undefined behaviour, in practice SIGBUS), so
  run it after the native build task has finished, as the Gradle task graph does.
- **The rest of the whole-file reads are gone too.** The build artefact PUT (`upload build`, an
  IPA/APK/AAB) and the build-info PUT stream from disk; ProGuard identification hashes in one
  streamed pass; dSYM, PDB, Rust and `xcode` identity reads memory-map the file instead of copying
  it; zip-input extraction streams entries to disk; source-map identification streams its hash.
  Peak RSS: `upload build` with a 300 MB artefact + 200 MB mapping 661 MB -> 32 MB, a 200 MB
  ProGuard mapping 241 MB -> 32 MB, an ELF zip of four 100 MB libraries 463 MB -> 36 MB. Wire
  format and exit codes unchanged.
- **Source maps are streamed instead of parsed into a JSON tree.** Reading a map's debug-id,
  stripping `sourcesContent` (`--strip-sources-content`, including nested indexed-map sections) and
  `sourcemaps inject` rewriting a map's ids now walk the document with `struson`, and the inject
  debug-id hash is computed incrementally instead of over a concatenated copy. Peak RSS for an
  89 MB map: upload 183 MB -> 32 MB, `--strip-sources-content` 262 MB -> 32 MB, `inject` 298 MB ->
  6 MB. Debug-ids are unchanged. Two byte-level differences: a stripped copy keeps the map's
  original key order (it was alphabetical), and `inject` writes `debug_id` / `debugId` last. Both
  are still valid maps; an invalid-UTF-8 map outside a string value now reports as invalid JSON
  (exit 11) rather than I/O (exit 10).
- **`sourcemaps inject` edits bundles in place.** The debug-id stub is appended (or, to re-key, our
  own trailing stub is swapped) without copying the bundle: a 150 MB bundle's dirty memory went
  from 317 MB to 2.4 MB. Output bytes are identical, and permissions and symlinks survive as before.
  A map that cannot take the id (not a JSON object, invalid, read-only) is now refused BEFORE the
  bundle is touched, so a failed run no longer leaves a stamped bundle beside an un-keyed map.

### Fixed
- **`dsym uuid` and `debug-files upload --type dsym` no longer report a Mach-O with no `LC_UUID`
  as the nil UUID** (`00000000-0000-0000-0000-000000000000`). Such a slice can never match a crash
  report and every one would collide on the same all-zero key, so it is skipped; a bundle with no
  usable slice is rejected (and fails an `xcode upload-dsyms` build phase, as any unreadable
  bundle does). The app-binary path already treated nil as absent.
- **`--type elf` only treats real ELF files as ELF.** `symbolic` identifies Mach-O, PE and PDB just
  as readily, so a macOS-built `.so` found by a directory scan would have been uploaded as an "elf"
  symbol keyed by its Mach-O UUID. A file without the `\x7fELF` magic now has no build-id and is
  skipped with the usual warning.
- **`build-env read-plist` (and the `xcode` flows that read `Info.plist`) no longer crash on a
  deeply nested plist.** Tens of thousands of nested arrays overflowed the stack and aborted the
  process with SIGABRT; it now reads as `{}` like any other unusable plist. Plists over 1 MiB are
  refused up front.
- **`ios-deps` no longer reports a nameless dependency** (`library::`) for a truncated or mangled
  `Podfile.lock` line such as `- (2.0)`.

[#69]: https://github.com/bugsee/bugsee-cli/issues/69

## [0.7.13] - 2026-10-07

### Added
- **Licensed under MIT.** The repository has a `LICENSE`, the crate declares `license = "MIT"`,
  and every published artefact carries it: the release archives, the Homebrew formula, and all
  eight npm packages (`@bugsee/cli`, its six platform packages and `@bugsee/bugsee-cli`), which
  previously had no `license` field. See [#67].

### Changed
- **The `@bugsee/cli` npm page shows the corrected README**: run it once as `npx @bugsee/cli`
  (a bare `npx bugsee-cli` outside a project that installed it is an `E404`), and the
  `postinstall` fallback is described accurately. Docs only. See [#65].

### Fixed
- **`build-env machine-label` falls back to the hostname on macOS and Windows.** Outside CI it
  shelled out to `/usr/bin/hostname`, which does not exist on macOS (`/bin/hostname`) or Windows,
  so it printed an empty line, `CI=true` without `$HOSTNAME` gave a bare `ci`, and a local
  `xcode post-action` registered builds without `build_metadata.machine`. The hostname is now read
  with `gethostname(2)` on Unix and `COMPUTERNAME` on Windows. See [#66].

[#65]: https://github.com/bugsee/bugsee-cli/pull/65
[#66]: https://github.com/bugsee/bugsee-cli/pull/66
[#67]: https://github.com/bugsee/bugsee-cli/pull/67

## [0.7.12] - 2026-10-07

### Added
- **`upload build` can register a build without shipping the artefact's bytes** — omit `--artifact`.
  That is the normal case on every platform that has not opted into size analysis (Android unless
  `sizeAnalysis.enabled`, the iOS post-action unless `BUGSEE_SIZE_ANALYSIS_ENABLED`), and it is the
  only case a **web build** can express, having no single artefact to ship. The mode already existed
  inside `build::Params` and `xcode post-action` used it; nothing on the command line could reach it,
  because `--artifact` was required and `request_artifact_upload` was hard-coded `true`.

  `--deps` and `--timings` still travel without an artefact — the build-info bundle is a separate
  upload. The flags that only describe how artefact bytes move (`--mapping`, `--chunked`, `--out`) are
  rejected with exit 20 rather than ignored: silently dropping a `--mapping` would cost symbolication,
  and a caller who passed `--chunked` is saying they expect bytes to move.

  Groundwork for web-build registration — the design and its decisions are in the JS repo,
  `docs/design/web-build-registration.md`. See [#52].

  `format` is forwarded from the payload, not validated here, so a web build's `format: "web"`
  needs the backend to accept it (bugsee-appserver#42) — this release adds no new format value.
- **`debug-files upload --extension <SUFFIX>`** picks up files under a spelling the CLI does not
  know yet, for any `--type` — so a toolchain change no longer needs a CLI release before its
  symbols upload. Repeat the flag or comma-separate values; the leading `.` is optional. Suffixes
  ADD to each type's built-in names and match the end of the whole name (`.so.sym` works).
  Content checks still apply (ELF build-id, PDB container, dSYM `DWARF`), and stylesheet /
  type-declaration source maps are still skipped under the new spelling. An empty, dot-only or
  path-like value is exit 20. See [#63].

### Changed
- **zstd 0.14** (direct dependency). No effect on what is uploaded: every zstd frame is written by
  `zip`, which stays on zstd 0.13, over the same libzstd 1.5.7 — packed output is byte-identical to
  0.13 at levels 9, 11 and 19. See [#38].

### Fixed
- **`npm/bootstrap-names.sh` can read a package's trust state on a session that needs 2FA.** The
  read captured npm's output with `$(...)`, which swallowed npm's interactive "Authenticate your
  account at: <url>" challenge; npm failed with `EOTP` and the script stopped at `unknown`. On
  `unknown` the state is now re-read once uncaptured, with the terminal attached. A maintainer-only
  script — the published binary is unchanged by it. See [#53].
- **`--type elf` uploads AGP `SYMBOL_TABLE` symbols.** With `ndk.debugSymbolLevel =
  'SYMBOL_TABLE'` (what the React Native config plugin sets), `native-debug-symbols.zip` holds only
  `lib*.so.sym`; every entry was dropped and the upload exited 0 having sent nothing. `.so.sym` is
  now keyed by its GNU build-id like `.so`. It carries function names only — `file:line` frames
  still need `FULL`. See [#61], [#62].
- **`--force` is honoured by `--type elf` and Rust ELF uploads.** It was dropped on both paths, so
  switching a library from `SYMBOL_TABLE` to `FULL` (same build-id) was silently skipped as already
  on the server. When full-debug libraries are skipped that way, the run now says to pass `--force`.
  See [#62].
- **`--type elf` uploads one file per GNU build-id**, preferring the one with DWARF, then a symbol
  table, then the larger file. Two entries for one library (a stripped `.so` beside its split-debug
  companion) were registered concurrently, and the stripped one could win. See [#63].

[#38]: https://github.com/bugsee/bugsee-cli/pull/38
[#52]: https://github.com/bugsee/bugsee-cli/pull/52
[#53]: https://github.com/bugsee/bugsee-cli/pull/53
[#61]: https://github.com/bugsee/bugsee-cli/issues/61
[#62]: https://github.com/bugsee/bugsee-cli/pull/62
[#63]: https://github.com/bugsee/bugsee-cli/pull/63

## [0.7.11] - 2026-09-18

### Added
- **`sourcemaps inject` refuses a build that pins its own script hashes** (Subresource Integrity),
  exit 20. Injecting appends bytes to every `.js`, so a hash the HTML already carries stops matching
  and the browser refuses to run the script: measured on a real webpack +
  `webpack-subresource-integrity` build in Chromium 151, the page loaded and executed **nothing**
  after injecting, where before it ran clean. Angular's `subresourceIntegrity: true` is the same
  mechanism, and Angular/esbuild/Deno users drive this binary directly — the JS bundler plugins
  carry their own copy of this guard, but they only cover vite and rollup.

  Detected: `<script integrity src=…>` and `<link rel=modulepreload|preload integrity href=…>` in
  any `.html`/`.htm`/`.xhtml` under the given paths. The URL is resolved literally first and then by
  file name, so a `publicPath` — a CDN origin, `/static/`, `/_next/` — still resolves to the local
  bytes it names; that is the canonical SRI deployment (hash locally, serve from a CDN) and treating
  every absolute URL as somebody else's file would have missed it entirely.

  The guard refuses only over a file this run would really REWRITE — so re-running `inject` stays a
  no-op, including on a build stamped once with `--allow-sri` — and it shares one list with the walk
  that does the stamping: an `--exclude`d file, a stale page pinning a deleted bundle, a pin on
  something outside the output, and a file argument naming an unpinned bundle all proceed. Also not
  flagged: a third-party CDN script (unless it shares a file name with one of your bundles, in
  which case it is treated as yours — the safer error), a non-JS target, an empty `integrity`,
  `data-integrity`/`data-src`, an inline script, a commented-out tag, and `rel=prefetch` (a failed
  prefetch is discarded, not fatal).

  Pages are read from anywhere under the given paths, plus any sitting directly in a given path's
  parent (the usual layout is `dist/index.html` beside `dist/assets/*.js`). `--dry-run` refuses too:
  the preview of a run that would refuse is a refusal, and it says why.

  See [#49]. It cannot see SRI that never reaches the emitted HTML — a manifest consumed by a server template,
  a page rendered at request time (Next.js `experimental.sri`), or HTML written outside the directory
  it was pointed at.

  `--allow-sri` proceeds anyway, for a build that recomputes its hashes afterwards.
- **`sourcemaps inject --exclude <glob>`** (repeatable) — leave part of a build output alone. A
  stock `next build` with browser source maps on has 39 JS files and 12 maps, and a Nuxt
  `.output/server/node_modules` holds 22 vendored `.mjs`; `--exclude '**/node_modules/**'` keeps
  `inject` out of third-party code inside the build output. Matched against the absolute path, the path
  relative to the current directory, and the path relative to each walked root, so
  `dist/vendor/**`, `vendor/**` and an absolute path all work whether the root is passed as `dist`,
  `./dist` or absolute. `*` crosses `/` (globset's default). An unparseable OR EMPTY pattern is a configuration error
  (exit 20), never a silent "matches nothing" that would rewrite the files you meant to protect.
  `js_excluded` is reported in the completion log. See [#45].

  Stamping a bundle that has NO map stays the default and is deliberate: the backend marks a crash
  carrying an unresolvable debug-id `missing_sym`, which is what prompts an upload — an unstamped
  bundle is silently unsymbolicated instead.

- **`debug-files upload --strip-sources-content`** (`--type sourcemaps`) — upload each map without
  its embedded original source. `sourcesContent` carries your code verbatim, and it is what lets a
  symbolicated crash show source lines; stripping it keeps file/line/column resolution and drops the
  snippet, for teams who would rather their source did not leave the build machine.

  The map on disk is never modified — only the copy that is uploaded — and the declared `hash`
  describes the stripped bytes rather than the file that was read. A map that carries no
  `sourcesContent` (or is not the JSON object we expect) is uploaded byte-for-byte unchanged: this
  is a privacy preference, not a validator. An INDEXED map (spec §Index-Map) keeps its source inside
  `sections[].map`, and those are stripped too — removing only the top-level key would have shipped
  the source while reporting success. Rejected (exit 20) for every other `--type`, since no
  other symbol format embeds source.

  Measured on a real esbuild bundle: 253 → 181 bytes uploaded, local map untouched. See [#48].

### Fixed
- **`debug-files upload --type sourcemaps --dry-run` no longer fails on a map that has no
  debug-id.** A dry run sends nothing, so an un-keyed map cannot register the unfindable symbol the
  real run refuses over — but it exited 11 on the first one, which made the documented SAFE
  diagnostic unusable on a freshly built directory: `sourcemaps inject --dry-run` writes nothing by
  design, so every map is still un-keyed when the preview reaches it. (`@bugsee/bundler-plugin-core`
  works around this by skipping the upload step entirely on a dry run, so the one safe way to
  preview the flow never exercised the flow.)

  Such a map is now reported (`dry run: no debug_id — …`) and counted (`unkeyed` in the completion
  log) instead. A build where NOTHING is keyed completes as a success saying so, rather than falling
  into the "all 0 source maps are stylesheet maps" branch, which was plainly wrong there. A real run
  still exits 11 on the first un-keyed map, and `--uuid` still keys a map on a dry run as usual.
  See [#47].

### Changed
- **The test suite now runs on Windows** — both x64 and the native ARM64 runner, not just a release
  build. It had never executed there, and the first run found three real defects: `cargo test` did
  not compile at all (a helper used only by `#[cfg(unix)]` tests is dead code, which `-D warnings`
  makes fatal); `env_clear()` in the integration tests strips `SystemRoot`, without which WinSock
  cannot initialise, so every request from the child failed with "error sending request"; and the
  updater's e2e harness only ever built the Unix release artifact, so the Windows run asked its own
  mock for a file it had never mounted. All three were in the tests, not the product. See [#50].

[#45]: https://github.com/bugsee/bugsee-cli/pull/45
[#47]: https://github.com/bugsee/bugsee-cli/pull/47
[#48]: https://github.com/bugsee/bugsee-cli/pull/48
[#49]: https://github.com/bugsee/bugsee-cli/pull/49
[#50]: https://github.com/bugsee/bugsee-cli/pull/50

## [0.7.10] - 2026-09-18

### Added
- **`debug-files upload --type sourcemaps` uploads several maps at a time.**
  Each map is an independent metadata POST + presigned PUT pair and the loop was
  strictly sequential, so a web build with one map per chunk spent its upload
  time waiting on round-trips. Measured against a mock with 50 ms of injected
  latency: 60 maps **7.09 s → 1.31 s**, 200 maps **23.58 s → 4.10 s**. A
  few-hundred-chunk app on a CI runner paid the serial floor every build. See [#42].

  `--concurrency N` (1..=32) sets a **ceiling**, not a fixed width — no more
  uploads run than there are maps. Left unset it scales with the batch: one
  upload per 8 maps, at least 4, at most 8. The cap sits below the fastest value
  measured here (200 maps run in 2.75 s at `--concurrency 16`) on purpose: the
  machine that suffers most from serial uploads is a CI box on a thin uplink,
  where the transfer is bandwidth-bound and more streams only add latency.
  `--concurrency 1` restores the old sequential ordering; the identification
  pass stays sorted and still fails before anything is uploaded. An explicit
  `--uuid` forces sequential uploads whatever the ceiling, because it keys every
  map in the scan under the same id and those registrations must not race.
- **`debug-files upload --allow-empty`** treats "nothing to upload" as success
  instead of exit 10 (`--type sourcemaps`). A monorepo package built without
  maps, or a framework whose server output has none, is a legitimate no-op — but
  it failed the caller's build, or (with the plugin's default) warned while the
  maps that DID exist elsewhere went unuploaded, because the pass had aborted.
  `xcode upload-dsyms` already treats nothing-to-upload as success by design.
  A path that does not exist is an error regardless (`path does not exist: …`),
  so a typo'd output directory is not swallowed by the flag — see Changed.

[#42]: https://github.com/bugsee/bugsee-cli/pull/42

### Changed
- **A path that does not exist is now an error, even when other paths hold maps.**
  `debug-files upload --type sourcemaps dist/ missing/` used to warn about
  `missing/`, upload what it found under `dist/` and exit 0. It now exits 10
  with `path does not exist: …` before uploading anything. A path the caller
  named and the tool cannot find is a typo or a build that did not run, and
  half-uploading a build's symbols hides that until a crash is unsymbolicated.
  Callers that relied on the old leniency should drop the missing path from the
  invocation. (The bundler plugins pass a single output directory and are
  unaffected.)
- **A failed upload stops the batch.** With the uploads now concurrent, the
  first failure cancels the rest instead of letting every remaining map pack,
  register and PUT into a server that has already refused one — a rejected token
  on a 200-chunk build was 400 doomed round-trips. At `--concurrency 1` this is
  exactly what the old sequential loop did.
- **`--concurrency` and `--allow-empty` are rejected for other `--type`s**
  (exit 20), rather than accepted and ignored: a caller who passed
  `--allow-empty` to keep a build green would otherwise still get exit 10.

### Fixed
- **A 429 no longer fails a non-idempotent upload request.** The symbol metadata
  POST and the build registration POST are sent with status-retries disabled,
  because a 5xx may mean the server processed the request and only the response
  was lost. A 429 carries no such ambiguity — the request was rejected without
  being processed — so it is now retried with the usual backoff even for those
  requests. They are also the first thing a server throttles when several
  uploads run at once, which concurrent source-map uploads make likelier.

## [0.7.9] - 2026-09-17

### Fixed
- **`sourcemaps inject` now registers a debug-id another tool already wrote.**
  A bundle carrying its own `//# debugId=` — Rollup 4 writes one with
  `output.sourcemapDebugIds: true` — counted as already injected, so it never
  got the `globalThis._bugseeDebugIds` runtime registration and the SDK could
  not attach its debug-id to a crash frame. Such a bundle now keeps its id (its
  map already carries it) and gains only the registration, without a second
  comment; it is still never re-keyed. `js_registered` in the log counts them.
  Verified against real Rollup 4.60 output: after inject, loading the bundle
  registers Rollup's id. See [#40].

[#40]: https://github.com/bugsee/bugsee-cli/pull/40

## [0.7.8] - 2026-09-17

### Fixed
- **Re-uploading a symbol the server already has no longer fails.** The
  appserver answers a duplicate with HTTP 200 and the code nested in its error
  envelope — `{ok: false, error: {type: "DuplicateSymbolsFoundError", code:
  16004}}` — but the client only recognised a top-level `code: 16004`, which no
  current route sends. Every already-uploaded symbol was therefore a hard failure
  (exit `30`) instead of an `already_existed` skip (exit `0`), and a
  `debug-files upload` over a directory stopped there: the second production
  build of a web app with one unchanged chunk could not upload its changed ones.
  The fix is in the shared presigned client, so it reaches every format that
  registers through it: dSYM, PDB, Rust, IL2CPP line maps, source maps, ProGuard
  and ELF. One exception on the server side: for an Android app with NO subtype,
  the appserver re-registers every ProGuard, ELF and source-map upload instead of
  deduping it, so those never received the duplicate reply (any subtype —
  Flutter, React Native, Unity, KMP, Cordova, Xamarin, .NET — and every
  non-Android app does).
  See [#35]. Visible effects beyond `debug-files upload`:
  - `xcode upload-dsyms` no longer **fails the Xcode build** on every rebuild
    whose dSYM is unchanged.
  - `xcode post-action` now reports `dsym_uploaded: true` when every dSYM was
    already on the server, instead of `false`.
- **`debug-files upload --type sourcemaps` no longer aborts on a CSS source
  map.** In a scanned directory, maps named as stylesheet or type-declaration
  maps (`.css.map`, `.d.ts.map`, `.d.mts.map`, `.d.cts.map`) are skipped without
  being read, instead of failing every other map with exit `11`. Any other map
  without a debug-id still fails the run — now BEFORE anything is uploaded, so
  that failure no longer leaves a partial upload (a network or server error
  mid-batch still can) — as does a map named explicitly
  on the command line and a scan that leaves nothing to upload. Directory scans
  are processed in sorted order.

### Changed
- **`sourcemaps inject` derives a bundle's debug-id from its paired map as well
  as its own bytes.** The server dedups source maps by id alone, and a minifier
  routinely emits byte-identical JS for a source edit that moves original lines,
  so a bundle-only id kept the STALE map on the server — silently, now that a
  duplicate is a success. That includes webpack 5's default rebuild with
  `[contenthash]` filenames: the JS is kept on disk unchanged — still carrying
  its stub and old id — and only the map is re-emitted, so `inject` now
  re-keys a bundle whose OWN stub is present when its map comes back without an
  id and with different content (`js_restamped` in the log). A `//# debugId=`
  another tool wrote is never re-keyed. A bundle with no map keeps its
  bundle-only id. Ids are
  never recomputed downstream (the runtime and the worker both read the embedded
  id), so nothing else changes — except that, once, after upgrading, every
  bundle that has a map gets a new id and its map uploads again. When a bundle
  is freshly injected beside a map that already carries a DIFFERENT id (a
  stamped map left beside a re-emitted bundle), the map is rewritten to the
  bundle's id with a warning instead of being left mismatched; a map that
  disagrees with a bundle which ALREADY had its id (e.g. one map named by two
  bundles) is left as is, with a warning, so `inject` stays idempotent. A map
  missing one of `debug_id` / `debugId` gains it. Bundles are walked in sorted
  order.
- **`debug-files upload --type sourcemaps --force`** now asks the server to
  replace a map it already has (`overwrite`), as it already did for dSYM, PDB,
  Rust and IL2CPP line maps.

[#35]: https://github.com/bugsee/bugsee-cli/pull/35

## [0.7.7] - 2026-09-16

### Added
- **Windows ARM64 (`aarch64-pc-windows-msvc`) is now a published target** — the
  sixth triple, bringing a seventh npm package (`@bugsee/cli-win32-arm64`).
  Closes [#20]. That leg builds NATIVELY on a `windows-11-arm` runner rather
  than cross-compiling: under cargo-xwin, `ring` assembles its ARM64 Windows
  `.S` files with the plain `clang` driver, which reads MSVC-style `/imsvc`
  include flags as filenames. `installer/install.ps1` now resolves ARM64 hosts
  (preferring `PROCESSOR_ARCHITEW6432`, so a 32-bit PowerShell on 64-bit Windows
  is not misread as x86), and `ci.yml` build-checks and e2e-tests the target on
  every PR so a broken leg cannot reach a tag push.
- **`bugsee-cli xcode upload-dsyms`** — dSYM upload from an Xcode Run Script
  build phase, with none of the `BUGSEE_BUILD_INFO_*` gating. It neither
  registers a build nor uploads build-info, so it is safe to run on every build,
  and it is the shape a React Native / Flutter config plugin can generate
  (`withXcodeProject`) rather than a scheme post-action. Closes [#19].

  A genuine failure **fails the build** by design — a missing, empty or rejected
  token (`20`/`21`), a server or network error (`30`/`31`), or a dSYM folder or
  bundle that could not be read (`10`/`11`) — because a build phase that
  swallows errors means symbolication silently stops working and nobody notices
  until a crash report is unreadable. "Nothing to upload" (no dSYM folder, or no
  `.dSYM` bundles in it) is a success, not a failure; "found bundles, uploaded
  none" is not.

  Failing the build and detaching the upload are **independent**, each with an
  on/off pair (`--fail`/`--no-fail`, `--background`/`--no-background`) and an env
  var (`BUGSEE_DSYM_UPLOAD_NO_FAIL`, `BUGSEE_DSYM_UPLOAD_BACKGROUND`); a flag
  overrides its env var. The default is strict and synchronous; `--no-fail`
  selects detaching unless `--no-background` says otherwise, which is usually
  what CI wants — never break the build, but still wait, so a runner tearing
  down its process tree cannot kill the upload mid-flight. Asking to fail the
  build *and* detach is refused (`2` as flags, `20` from the environment) rather
  than honoured, because a detached process's exit code reaches nobody. See
  [#28].

  `xcode post-action` is unchanged: `BUGSEE_BUILD_INFO_ENABLED=0` still disables
  dSYM upload there.

### Fixed
- **A non-UTF-8 environment variable no longer crashes the CLI.** `vcs-metadata`,
  `build-env machine-label` and `xcode post-action` collected the environment
  with `std::env::vars()`, which PANICS on a non-Unicode key or value anywhere
  in it — not just in a variable this CLI reads. They exited **101**, a code
  outside the documented contract entirely, so an integrator re-deriving
  `should_fallback` got neither a structural failure to fall back on nor a
  substantive one to propagate. Xcode and CI environments are large and not
  curated; a variable set by any other tool in the build was enough. Closes [#29].
- **`bugsee-cli update` on Windows ARM64** refused to run: `host_triple()` had
  no `("windows", "aarch64")` arm and returned `None`. The mapping is now a
  table rather than `match` arms — a `match` can only ever be exercised for the
  host it compiled on, which is how the platform went missing — and two tests
  pin it against `[workspace.metadata.dist].targets` so the two cannot drift
  again.

[0.7.7]: https://github.com/bugsee/bugsee-cli/compare/v0.7.6...v0.7.7

[#19]: https://github.com/bugsee/bugsee-cli/issues/19
[#20]: https://github.com/bugsee/bugsee-cli/issues/20
[#28]: https://github.com/bugsee/bugsee-cli/issues/28
[#29]: https://github.com/bugsee/bugsee-cli/issues/29


## [0.7.6] - 2026-09-16

Packaging and CI release. **No functional changes to the binary** — the CLI
surface, exit codes, stdout JSON shapes, and upload wire format are identical to
0.7.5, so no integrator needs to move its version floor.

### Added
- **A second npm channel, `@bugsee/cli`**, whose binary ships in five
  `os`/`cpu`-tagged packages (`@bugsee/cli-darwin-arm64`, `-darwin-x64`,
  `-linux-arm64`, `-linux-x64`, `-win32-x64`) declared as
  `optionalDependencies` and pinned to the exact crate version. npm resolves one
  of them, so an install downloads a single binary and **nothing runs at install
  time** — it works under `--ignore-scripts`, unlike the download-on-postinstall
  approach. A `postinstall` fallback still downloads from the GitHub release if
  no platform package resolved, and never fails the install. There is no Windows
  arm64 package: see [#20].
- `@bugsee/bugsee-cli` is **unchanged** and keeps publishing as a working alias.

### Changed
- `npm-publish.yml` gained a second, independent `publish-optional-deps` job for
  the family. It publishes platform packages **before** the front package (npm
  skips an unresolvable optional dependency silently, so the reverse order would
  ship a front package with no binary), is resumable across a partial failure
  (npm versions are immutable), and routes prereleases to the `next` dist-tag
  rather than moving `latest`.
- The S3 mirror now chains off the Release workflow automatically instead of
  requiring a manual dispatch — v0.7.4 was released and never mirrored, so the
  CDN served 0.7.3 for six weeks and `bugsee-cli update` never offered it.
- Release artifacts and the cargo-dist cache now expire after 1 day.

### Fixed
- Corrected the README, which described `@bugsee/cli` with per-OS optional
  dependencies as the existing npm channel. It was not — both the name and the
  mechanism were wrong.
- Corrected the `Cargo.toml` and `CLAUDE.md` guidance that said to run `dist
  generate` after a dist-config change. `allow-dirty = ["ci"]` disables dist's
  writer as well as its check, so `dist generate` and `dist generate --check`
  are silent no-ops for `release.yml`; verify with `dist plan
  --output-format=json` instead.

### Security
- **`rustls` 0.23.40 -> 0.23.45** (with `rustls-webpki` 0.103.13 -> 0.103.15) —
  [RUSTSEC-2026-0285], TLS 1.3 handshake messages incorrectly accepted across
  encryption level boundaries (medium, 5.3). Reachable: every upload goes through
  `reqwest`/`hyper-rustls`, which is the crate's only TLS stack.
- For the record, `h2` [RUSTSEC-2026-0258] does **not** apply to the shipped
  binary. `h2` is a dev-only dependency pulled in by `wiremock`; `reqwest` is
  configured without `http2`, and `cargo tree -i h2 -e normal` resolves to
  nothing.

### Dependencies
- **`plist` 1.10.0 -> 1.10.1** — no advisory, but it fixes a panic on
  out-of-range dates in binary plists, which is reachable through
  `build-env read-plist`. Pulls `quick-xml` 0.41.0 -> 0.42.0 and `base64`
  0.23.1.
- **`flate2` 1.1.9 -> 1.1.10** (`miniz_oxide` 0.8.9 -> 0.9.1) and **`uuid`
  1.24.1 -> 1.26.0** — routine maintenance, no advisories.
- MSRV 1.88 re-verified against the updated lockfile with
  `cargo +1.88 check --all-targets`.

## [0.7.5] - 2026-08-24

Dependency and security maintenance. **No functional changes** — the CLI
surface, exit codes, stdout JSON shapes, and upload wire format are byte-for-byte
identical to 0.7.4, so no integrator needs to move its version floor. Upgrade for
the dependency fixes below.

### Security
- **`quick-xml` 0.39.4 -> 0.41.0** (via `plist`) — fixes two denial-of-service
  advisories in XML parsing: [RUSTSEC-2026-0194] (quadratic run time when a start
  tag is checked for duplicate attribute names) and [RUSTSEC-2026-0195] (unbounded
  namespace-declaration allocation in `NsReader` enabling memory exhaustion). This
  code is reachable: `build-env read-plist` parses XML `Info.plist` files through
  `plist`.
- **`time` 0.3.48 -> 0.3.55** (via `plist`) — 0.3.48 was yanked upstream and had
  shipped since before 0.7.4.
- **`anyhow` 1.0.102 -> 1.0.104** — fixes unsoundness in `Error::downcast_mut()`.
  Not reachable here (this crate only calls `downcast_ref`), included for hygiene.
- Advisories that do **not** apply to the shipped binary, for the record:
  `quinn-proto` [RUSTSEC-2026-0185] and `h2` [RUSTSEC-2026-0258] are absent from
  the release build — `reqwest` is configured without `http2`, and `h2` is pulled
  in only by the `wiremock` dev-dependency. Verified by inspecting compiled
  artifacts, not the lockfile.

### Changed
- `zip` 2.4.2 -> 8.6.0 (two major bumps). The upload ZIP is unchanged: entry
  names, STORED artefacts, method 93 (Z_STANDARD) mappings, and the fixed
  1980-01-01 timestamps all produce byte-identical archives to 0.7.4.
- `sha1`, `sha2`, and `md-5` 0.10 -> 0.11 (RustCrypto `digest` 0.11). Content
  fingerprints, chunk identities, and the md5-derived Java-compatible
  `BUILD_UUID`s are unchanged.
- Routine bumps: `tokio` 1.52 -> 1.53, plus `clap`, `serde`, `serde_json`,
  `regex`, `uuid`, `globset`, `libc`, `plist`, `thiserror`, `futures-util`.
- **Declared MSRV corrected to 1.88** (`rust-version`). The previous `1.79` was
  inaccurate and had been for several releases — the locked tree already required
  1.88 via `gimli`, `globset`, `plist`, and `time`. This documents reality rather
  than dropping support: no toolchain that could build 0.7.4 loses the ability to
  build 0.7.5. Only affects building from source; released binaries are unaffected.

### Removed
- `indicatif` — declared but referenced nowhere in the source. Also prunes
  `console`, `encode_unicode`, `portable-atomic`, `unicode-width`, and the
  unmaintained `number_prefix` ([RUSTSEC-2025-0119]).

### Fixed
- **Tag releases were broken.** Dependabot's action bumps rewrote pins inside
  `.github/workflows/release.yml`, which cargo-dist generates and its `plan` job
  verifies; since `plan` is the first job of the release workflow, a `vX.Y.Z` tag
  push would have failed before building any artefact. `[workspace.metadata.dist]`
  now sets `allow-dirty = ["ci"]`. CI/release only — no effect on the binary.

[RUSTSEC-2026-0194]: https://rustsec.org/advisories/RUSTSEC-2026-0194
[RUSTSEC-2026-0195]: https://rustsec.org/advisories/RUSTSEC-2026-0195
[RUSTSEC-2026-0185]: https://rustsec.org/advisories/RUSTSEC-2026-0185
[RUSTSEC-2026-0258]: https://rustsec.org/advisories/RUSTSEC-2026-0258
[RUSTSEC-2025-0119]: https://rustsec.org/advisories/RUSTSEC-2025-0119

## [0.7.4] - 2026-08-11

### Added
- **`debug-files upload --type il2cpp-linemap`** — upload Unity IL2CPP
  `LineNumberMappings.json` (+ sibling `MethodMap.tsv` / `il2cppFileRoot.txt`)
  keyed by `libil2cpp` / `UnityFramework` module UUID(s). See
  [`docs/unity-il2cpp-linenumber-mappings.md`](docs/unity-il2cpp-linenumber-mappings.md).
- **`debug-files upload --type rust`** — one command for a Cargo project,
  whatever target it built for. A Rust project's symbols are a `.dSYM` (Apple),
  a `.pdb` (`*-pc-windows-msvc`), or the ELF binary itself keyed by its GNU
  build-id (Linux/Android); this discovers whichever is present and routes each
  to the same upload path its `--type`-specific command would use.
  - Discovery is **content-based** (container magic, not host OS), so a
    cross-compiled `target/<triple>/release` uploads correctly from any host.
  - Cargo intermediates — `deps/`, `build/`, `incremental/`, `.fingerprint/` —
    are skipped; walking them would register a symbol document per dependency
    and build script.
  - Loose ELF binaries are uploaded per-file, keyed by build-id with the
    Breakpad transform (the existing `--type elf` path takes AGP's pre-built
    `native-debug-symbols.zip` and is unchanged).
  - `--uuid` is rejected: every Rust debug format carries its own identity, and
    that identity is what the SDK reports for the module at crash time.
- **Build-configuration preflight for Rust.** Each format has a setting that,
  when missing, yields an upload that is accepted and then resolves nothing —
  no DWARF (`debug = 0`), no `.dSYM` (`split-debuginfo` not `"packed"`), no
  build-id (missing `-Wl,--build-id`). Near-misses found during the walk are
  warned about with the exact stanza that fixes them, and a walk that finds
  nothing uploadable fails with the full recipe instead of a bare "not found".
  Verified against real `cargo build --release` output in both directions.

### Fixed
- Cargo publishes the profile-root `.dSYM` as a **symlink** into `deps/`, which
  `walkdir` does not follow — combined with skipping `deps/`, a correctly
  configured macOS build would have been reported as missing its debug info and
  advised to set `split-debuginfo`, which it already had.

## [0.7.3] - 2026-07-16

### Fixed
- **Security — credential leak in logs.** The app token (embedded in
  registration paths) and S3 SigV2 signatures (in presigned-PUT query strings)
  no longer reach error messages or logs. A transport-error path echoed the full
  `reqwest` URL at the DEFAULT log level — and to the `xcode post-action` daemon
  log file — leaking both; it now scrubs the URL (`without_url()`), and the
  debug-level URL log fields are redacted via a shared `redact_url` helper.

### Changed
- Hardening from an adversarial review:
  - `update` refuses a non-HTTPS download base except loopback, and caps
    artefact (512 MiB) / metadata (1 MiB) download sizes so a hostile or
    misconfigured origin can't OOM the host before the SHA-256 check.
  - `update` archive extraction lists and rejects absolute / `..`-traversal
    entries before unpacking.
  - `sourcemaps inject` rejects `..` / absolute `//# sourceMappingURL=` targets,
    so a crafted bundle can't steer it at a file outside the bundle directory.
  - per-`.so` native-upload staging ZIPs are uniquely named, preventing a path
    collision under concurrent upload if two libraries shared a build-id.
  - chunked-upload buffers are bounded to the actual chunk length instead of the
    raw server-provided `chunk_size` (a large `chunk_size` for a small artefact
    no longer over-allocates).

## [0.7.2] - 2026-07-11

### Changed
- Bumped `symbolic-common` / `symbolic-debuginfo` `13.8.0` → `13.9.0`. The ELF
  `code_id` and Mach-O `debug_id` the CLI reads are stable across major-13
  minors; the arch/format identifier-pinning tests confirm no drift.

## [0.7.1] - 2026-07-06

### Changed
- Bumped `symbolic-common` / `symbolic-debuginfo` `13.6.0` → `13.8.0`. The ELF
  `code_id` and Mach-O `debug_id` the CLI reads are stable across major-13
  minors, so this stays identifier-compatible with the worker's `symbolic`.

### Tests
- Pinned `symbolic`'s identifier extraction with real-bytes fixtures across every
  arch/format the CLI parses, so a future crate bump that drifted an identifier
  is caught: ELF `code_id` **and** `arch` on a real aarch64 `.so`; Mach-O
  `debug_id` + `arch` for **x86_64, arm64, and fat/universal** binaries (a new
  hand-assembled, toolchain-free synthesizer exercises symbolic's multi-arch
  iteration); and the `xcode` IPA main-executable UUID extraction's positive path
  (previously only its `None` cases were covered).

## [0.7.0] - 2026-06-25

### Added
- Self-hosted install scripts: `curl … https://download.bugsee.com/cli/install.sh | sh`
  (macOS/Linux) and `irm …/cli/install.ps1 | iex` (Windows PowerShell). They
  resolve the latest version from the mirror, download + SHA-256-verify the
  host's binary from `download.bugsee.com` (no GitHub dependency), and install
  it — overridable via `BUGSEE_CLI_VERSION` / `BUGSEE_CLI_INSTALL_DIR` /
  `BUGSEE_CLI_BASE_URL`. Published at stable URLs by the release mirror.

### Changed
- `debug-files upload --type elf` now uploads native symbols **per `.so`**,
  keyed by each library's real GNU build-id (`code_id`, extracted via
  `symbolic-debuginfo` — identical to the worker's) instead of the build-level
  `--uuid`. Each `.so` is registered + uploaded as its own symbol document
  (pipelines run in parallel), which (a) stops native symbols from colliding
  with the ProGuard mapping server-side — both previously shared the build
  UUID — and (b) enables per-library dedup: an unchanged `.so` (same build-id)
  is skipped before its bytes transfer. A `.so` built without `-Wl,--build-id`
  has no `code_id`; it is warned about and skipped (it can't be matched at
  crash time anyway, so it is never faked with the build UUID).
- Bumped `symbolic-common` / `symbolic-debuginfo` `13` → `13.6.0`. The ELF
  `code_id` the native upload reads is stable across major-13 minors, so this
  stays identifier-compatible with the worker's `symbolic` 13.1.1.

### Fixed
- `upload build-info` now sends `Content-Type: application/octet-stream` on the
  presigned PUT. The appserver signs the build-info URL **with** that
  Content-Type, so omitting it made S3 reject the upload with a 403
  `SignatureDoesNotMatch`. The artefact and chunk PUTs already set it; this
  aligns the build-info path with them.

## [0.6.0] - 2026-06-17

### Added
- `update` — self-update the binary in place. Resolves the newest published
  version WITHIN THE SAME MAJOR as the running binary (minor/patch are
  non-breaking; a major bump is never auto-adopted), downloads and
  SHA-256-verifies the release for the host triple, and atomically replaces the
  current executable (`self-replace`, so the Windows running-`.exe` case works).
  `--check` reports only; `--version X.Y.Z` installs an exact version.
- Release mirror now publishes tiny version pointers for auto-update discovery:
  `cli/latest/version.txt` (absolute latest) and `cli/v<major>.x/version.txt`
  (latest within a major). Both advance-only. The per-major pointer is the
  shared contract the CLI's `update`, the Android Gradle plugin, and the iOS
  BugseeAgents all read to find the newest non-breaking version.

## [0.5.0] - 2026-06-17

### Added
- `xcode post-action` CLI flags as alternatives to its `BUGSEE_*` environment
  variables. Every toggle now has a matching `--enable-<x>` / `--disable-<x>`
  pair (build-info, all-actions, all-configurations, dependencies, timings,
  size-analysis, chunked-upload, size-check), and every size-check threshold a
  value flag (`--size-check-warning-pct` / `--size-check-fail-pct` /
  `--size-check-warning-bytes` / `--size-check-fail-bytes`). A flag passed on
  the command line overrides the corresponding env var; within a pair the last
  flag wins; an unset flag falls back to the env var / default.

## [0.4.0] - 2026-06-17

The release that moves the whole iOS build-publish flow into the CLI: one
`xcode post-action` command does what the iOS SDK's build script used to do in
process, and dSYM uploads gain recursive discovery + pre-upload dedup.

### Added
- `xcode post-action` — run the entire iOS build-publish flow from an Xcode
  "Run Script" post-action: decode build timings from the `.xcactivitylog`,
  package the `.app` into a synthetic `.ipa`, register the build, upload the
  artefact (when size-analysis is enabled) and the build-info bundle, upload
  dSYMs, and run an optional in-build size-check. Runs in the background by
  default (detaches so the archive returns immediately, logging to
  `$PROJECT_TEMP_DIR/bugsee-cli.log`); `--force-foreground` runs synchronously.
  Configured through `BUGSEE_*` environment variables — see
  `bugsee-cli xcode post-action --help`.
- `debug-files upload --type dsym` recursive discovery — point at an Xcode
  archive's `dSYMs/` folder (or a whole DerivedData tree) and every `*.dSYM`
  bundle is found and uploaded; no need to enumerate bundles yourself.
- dSYM pre-upload dedup — the Mach-O slice UUIDs are declared up front so the
  server can skip bundles it already has BEFORE the (possibly large) DWARF bytes
  are packed or transferred. `--force` re-uploads.
- In-build size-check — fail the build with the new exit code **40**
  (`SizeCheckFailed`) when the artefact grows past a configured threshold
  (in `--force-foreground`).

### Changed
- `--help` now documents every command, argument, option, and value-enum
  variant, including the `BUGSEE_*` environment variables that configure
  `xcode post-action`.

## [0.3.0] - 2026-06-15

The release that completes the build-time upload unification surface: artefact
uploads and JS source maps now both flow through the CLI, so producers (Gradle
plugin, fastlane, BugseeAgent) no longer maintain their own HTTP/compression/
retry/chunking stacks.

### Added
- `upload build` — register a build and upload its artefact in one shot. Packs
  the artefact (STORED) plus an optional R8/ProGuard mapping (zstd, method 93)
  into the normalized upload ZIP, then either single-PUTs it or runs the chunked
  protocol (`--chunked`). Emits the build-info bundle from the same registration
  and prints the resulting `build_id` to stdout.
- `upload build --chunked` — full builds chunked-upload protocol
  (chunk-options → streamed SHA-1 hashing → chunk check → PUT-missing dedup →
  chunked submit), for artefacts above the single-PUT threshold.
- `sourcemaps inject` — embed a deterministic, content-derived UUIDv5 debug-id
  into JS bundles (`//# debugId=` plus a defensive `globalThis._bugseeDebugIds`
  runtime stub) and into the paired `.map` (`debug_id` + `debugId`). Idempotent
  and `--dry-run` aware.
- `debug-files upload --type sourcemaps` — discover `.map` files, key each by
  its embedded debug-id (precedence `debug_id` → `debugId` → legacy `uuid`, or a
  caller-supplied `--uuid`), pack as a single zstd entry, and upload through the
  shared presigned protocol. The worker auto-detects the sourcemap format by
  content and re-derives the same key.

### Changed
- `presigned.rs` now runs entirely on the shared `upload::http` layer (one
  HTTP client, telemetry header, retry/backoff, and log-truncation
  implementation across every upload path), and takes an explicit `RetryPolicy`.

### Removed
- `sourcemaps upload` — folded into `debug-files upload --type sourcemaps` so
  every symbol/debug artefact uploads through one command surface.

## [0.2.0] - 2026-06

### Added
- `upload build-info` — per-build metadata bundle upload, plus the shared
  `upload::http` layer (Phase A of the upload unification).
- `pack` — build the normalized upload ZIP locally (artefact STORED, mapping
  zstd method 93) for producers that upload the result themselves.

### Changed
- Crate made fully `rustfmt` + `clippy` clean to keep CI green on `main`.

## [0.1.1] - 2026

### Added
- Homebrew and npm publish channels (the latter via OIDC / Trusted Publishing).

## [0.1.0] - 2026

### Added
- Initial release: debug-file collection, conversion, and upload — dSYM upload
  (`debug-files upload --type dsym`), dSYM UUID/slice inspection (`dsym`), and
  the canonical CI resolvers (`vcs-metadata`, `ios-deps`, `build-env`).

[0.7.6]: https://github.com/bugsee/bugsee-cli/compare/v0.7.5...v0.7.6
[0.7.5]: https://github.com/bugsee/bugsee-cli/compare/v0.7.4...v0.7.5
[0.7.4]: https://github.com/bugsee/bugsee-cli/compare/v0.7.3...v0.7.4
[0.7.3]: https://github.com/bugsee/bugsee-cli/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/bugsee/bugsee-cli/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/bugsee/bugsee-cli/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/bugsee/bugsee-cli/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/bugsee/bugsee-cli/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/bugsee/bugsee-cli/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/bugsee/bugsee-cli/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/bugsee/bugsee-cli/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/bugsee/bugsee-cli/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/bugsee/bugsee-cli/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/bugsee/bugsee-cli/releases/tag/v0.1.0
[RUSTSEC-2026-0285]: https://rustsec.org/advisories/RUSTSEC-2026-0285
[RUSTSEC-2026-0258]: https://rustsec.org/advisories/RUSTSEC-2026-0258
[#20]: https://github.com/bugsee/bugsee-cli/issues/20
