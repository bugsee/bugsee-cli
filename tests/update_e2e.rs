//! End-to-end tests for `bugsee-cli update` — the ACTUAL self-replace path.
//!
//! These run a COPY of the compiled binary (never the dev/test binary itself)
//! against an in-process mock server via `BUGSEE_CLI_UPDATE_BASE_URL`, and
//! assert the copy's bytes are really replaced (or deliberately NOT replaced).
//! This is the one behaviour unit tests can't cover without clobbering the test
//! binary: download → SHA-256 verify → extract → `self_replace` in place.

use std::path::{Path, PathBuf};

use assert_cmd::cargo::cargo_bin;
use sha2::{Digest, Sha256};
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The host triple this test binary (and therefore the bugsee-cli under test)
/// was built for — must match what the CLI requests.
///
/// A deliberate duplicate of `HOST_TRIPLES` in `src/cli/update.rs`: this is a
/// separate crate and `bugsee-cli` has no `[lib]` target to import from. The
/// bin's `update_e2e_helper_knows_every_published_target` test scans this file
/// so the two cannot drift — if you add a triple to
/// `[workspace.metadata.dist].targets`, add it in both places.
fn host_triple() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        ("windows", "aarch64") => "aarch64-pc-windows-msvc",
        other => panic!("unsupported test host: {other:?}"),
    }
}

fn current_major() -> u64 {
    env!("CARGO_PKG_VERSION")
        .split('.')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The extension the release publishes for this host — the same split `artifact_urls` makes in
/// `src/cli/update.rs`. Windows gets a `.zip`; everything else a `.tar.xz`. Hard-coding `.tar.xz`
/// here meant the Windows run asked the mock for a file it never mounted and read a 404 as a
/// product failure.
fn artifact_ext() -> &'static str {
    if cfg!(windows) {
        "zip"
    } else {
        "tar.xz"
    }
}

/// The binary name inside the archive, which `install()` looks for after extraction.
fn archived_binary_name() -> &'static str {
    if cfg!(windows) {
        "bugsee-cli.exe"
    } else {
        "bugsee-cli"
    }
}

/// Build the archive this host's release would publish, containing
/// `bugsee-cli-<triple>/<binary>` with `payload` as its bytes — the shape `install()` extracts with
/// `--strip-components=1`.
///
/// A plain tar on Unix (system `tar` auto-detects "no compression" by content, so the `.tar.xz` name
/// is fine) and a real ZIP on Windows, which is what the release ships and what bsdtar extracts
/// there.
fn build_release_archive(dir: &Path, triple: &str, payload: &[u8]) -> Vec<u8> {
    let staging = dir.join("staging");
    let wrapper = staging.join(format!("bugsee-cli-{triple}"));
    std::fs::create_dir_all(&wrapper).unwrap();
    std::fs::write(wrapper.join(archived_binary_name()), payload).unwrap();

    if cfg!(windows) {
        let zip_path = dir.join("artefact.zip");
        let file = std::fs::File::create(&zip_path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        writer
            .start_file(
                format!("bugsee-cli-{triple}/{}", archived_binary_name()),
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        std::io::Write::write_all(&mut writer, payload).unwrap();
        writer.finish().unwrap();
        return std::fs::read(&zip_path).unwrap();
    }

    let tar_path = dir.join("artefact.tar.xz");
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
    std::fs::read(&tar_path).unwrap()
}

/// Copy the compiled bugsee-cli to a throwaway path (so a self-replace can't
/// touch the real test/dev binary) and return it.
fn copy_binary(dir: &Path) -> PathBuf {
    let src = cargo_bin("bugsee-cli");
    let dst = dir.join(if cfg!(windows) {
        "bugsee-cli.exe"
    } else {
        "bugsee-cli"
    });
    std::fs::copy(&src, &dst).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    dst
}

/// Mount the per-major `version.txt` pointer returning `latest`.
async fn mount_pointer(server: &MockServer, latest: &str) {
    Mock::given(method("GET"))
        .and(wm_path(format!("/v{}.x/version.txt", current_major())))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("{latest}\n")))
        .mount(server)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_self_replaces_to_a_newer_same_major_release() {
    let triple = host_triple();
    let tmp = tempfile::tempdir().unwrap();
    let exe = copy_binary(tmp.path());
    let before = std::fs::read(&exe).unwrap();

    // A clearly-newer same-major version, and a release tarball whose binary is a
    // sentinel we can detect after the replace.
    let newer = format!("{}.99.0", current_major());
    let sentinel = b"SENTINEL-NEW-BUGSEE-CLI-BINARY-vNEXT".to_vec();
    let artefact = build_release_archive(tmp.path(), triple, &sentinel);
    let sha = sha256_hex(&artefact);

    let server = MockServer::start().await;
    mount_pointer(&server, &newer).await;
    Mock::given(method("GET"))
        .and(wm_path(format!(
            "/v{newer}/bugsee-cli-{triple}.{}",
            artifact_ext()
        )))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(artefact.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(wm_path(format!(
            "/v{newer}/bugsee-cli-{triple}.{}.sha256",
            artifact_ext()
        )))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("{sha}  x")))
        .mount(&server)
        .await;

    let base = server.uri();
    let exe_for_run = exe.clone();
    tokio::task::spawn_blocking(move || {
        assert_cmd::Command::new(&exe_for_run)
            .env("BUGSEE_CLI_UPDATE_BASE_URL", &base)
            .arg("update")
            .assert()
            .success();
    })
    .await
    .unwrap();

    // The running binary really replaced itself in place with the new bytes.
    let after = std::fs::read(&exe).unwrap();
    assert_ne!(after, before, "binary should have been replaced");
    assert_eq!(
        after, sentinel,
        "binary should now be the downloaded release"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_check_reports_available_without_replacing() {
    let tmp = tempfile::tempdir().unwrap();
    let exe = copy_binary(tmp.path());
    let before = std::fs::read(&exe).unwrap();

    let newer = format!("{}.99.0", current_major());
    let server = MockServer::start().await;
    mount_pointer(&server, &newer).await;
    // No artefact mock: --check must NOT download.

    let base = server.uri();
    let exe_for_run = exe.clone();
    let out = tokio::task::spawn_blocking(move || {
        assert_cmd::Command::new(&exe_for_run)
            .env("BUGSEE_CLI_UPDATE_BASE_URL", &base)
            .args(["update", "--check"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone()
    })
    .await
    .unwrap();

    let stdout = String::from_utf8_lossy(&out);
    assert!(
        stdout.contains("\"action\":\"available\""),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains(&format!("\"target\":\"{newer}\"")),
        "stdout: {stdout}"
    );
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        before,
        "--check must not replace the binary"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_refuses_a_cross_major_release() {
    let tmp = tempfile::tempdir().unwrap();
    let exe = copy_binary(tmp.path());
    let before = std::fs::read(&exe).unwrap();

    // A NEWER version in the NEXT major — the same-major cap must refuse it.
    let cross_major = format!("{}.0.0", current_major() + 1);
    let server = MockServer::start().await;
    mount_pointer(&server, &cross_major).await;
    // No artefact mock: a refused update must NOT download.

    let base = server.uri();
    let exe_for_run = exe.clone();
    let out = tokio::task::spawn_blocking(move || {
        assert_cmd::Command::new(&exe_for_run)
            .env("BUGSEE_CLI_UPDATE_BASE_URL", &base)
            .arg("update")
            .assert()
            .success()
            .get_output()
            .stdout
            .clone()
    })
    .await
    .unwrap();

    let stdout = String::from_utf8_lossy(&out);
    assert!(
        stdout.contains("\"action\":\"up-to-date\""),
        "stdout: {stdout}"
    );
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        before,
        "a cross-major release must never replace the binary"
    );
}

// ── Failure modes: the live binary is NEVER corrupted ──────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_download_failure_without_max_age_errors_and_keeps_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let exe = copy_binary(tmp.path());
    let before = std::fs::read(&exe).unwrap();

    // Pointer resolves to a newer version, but the artefact 500s → download fails
    // AFTER the version decision. Without --max-age this is a hard error.
    let newer = format!("{}.99.0", current_major());
    let triple = host_triple();
    let server = MockServer::start().await;
    mount_pointer(&server, &newer).await;
    Mock::given(method("GET"))
        .and(wm_path(format!(
            "/v{newer}/bugsee-cli-{triple}.{}",
            artifact_ext()
        )))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let base = server.uri();
    let exe_for_run = exe.clone();
    tokio::task::spawn_blocking(move || {
        assert_cmd::Command::new(&exe_for_run)
            .env("BUGSEE_CLI_UPDATE_BASE_URL", &base)
            .arg("update")
            .assert()
            .failure(); // non-zero: the caller learns the update didn't happen
    })
    .await
    .unwrap();

    // The existing binary is byte-for-byte intact — a failed download never
    // touches it (verify happens before any self-replace).
    assert_eq!(std::fs::read(&exe).unwrap(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_max_age_swallows_download_failure_and_keeps_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let exe = copy_binary(tmp.path());
    let before = std::fs::read(&exe).unwrap();

    // No mocks at all → even the pointer fetch 404s. Under --max-age (the
    // consumer path) this is best-effort: exit 0, binary untouched.
    let server = MockServer::start().await;
    let base = server.uri();
    let exe_for_run = exe.clone();
    let out = tokio::task::spawn_blocking(move || {
        assert_cmd::Command::new(&exe_for_run)
            .env("BUGSEE_CLI_UPDATE_BASE_URL", &base)
            .args(["update", "--max-age", "12h"])
            .assert()
            .success() // best-effort: never fails the build
            .get_output()
            .stdout
            .clone()
    })
    .await
    .unwrap();

    assert!(
        String::from_utf8_lossy(&out).contains("\"action\":\"skipped\""),
        "stdout: {}",
        String::from_utf8_lossy(&out)
    );
    assert_eq!(std::fs::read(&exe).unwrap(), before);
}

/// A read-only install directory: `self_replace` cannot stage the new binary, so
/// the update must fail WITHOUT corrupting the existing binary.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_readonly_dir_fails_safe_and_keeps_binary() {
    use std::os::unix::fs::PermissionsExt;

    let triple = host_triple();
    let tmp = tempfile::tempdir().unwrap();
    // The binary lives in its own subdir we can flip read-only (leaving the
    // tempdir root writable so cleanup still works).
    let bindir = tmp.path().join("ro");
    std::fs::create_dir(&bindir).unwrap();
    let exe = copy_binary(&bindir);
    let before = std::fs::read(&exe).unwrap();

    // Serve a perfectly valid newer release — the ONLY thing that fails is the
    // in-place replace, because the directory is not writable.
    let newer = format!("{}.99.0", current_major());
    let sentinel = b"SENTINEL-SHOULD-NEVER-LAND".to_vec();
    let artefact = build_release_archive(tmp.path(), triple, &sentinel);
    let sha = sha256_hex(&artefact);
    let server = MockServer::start().await;
    mount_pointer(&server, &newer).await;
    Mock::given(method("GET"))
        .and(wm_path(format!(
            "/v{newer}/bugsee-cli-{triple}.{}",
            artifact_ext()
        )))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(artefact))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(wm_path(format!(
            "/v{newer}/bugsee-cli-{triple}.{}.sha256",
            artifact_ext()
        )))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("{sha}  x")))
        .mount(&server)
        .await;

    // Read+execute, NO write → self_replace's staging file can't be created.
    std::fs::set_permissions(&bindir, std::fs::Permissions::from_mode(0o555)).unwrap();

    let base = server.uri();
    let exe_for_run = exe.clone();
    let bindir_for_run = bindir.clone();
    tokio::task::spawn_blocking(move || {
        let assert = assert_cmd::Command::new(&exe_for_run)
            .env("BUGSEE_CLI_UPDATE_BASE_URL", &base)
            .arg("update")
            .assert()
            .failure();
        // The actionable message names the replace problem.
        let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
        // Restore write perms so the tempdir can be cleaned up regardless.
        let _ = std::fs::set_permissions(&bindir_for_run, std::fs::Permissions::from_mode(0o755));
        assert!(
            stderr.contains("could not replace") || stderr.contains("replace the running binary"),
            "stderr should explain the replace failure: {stderr}"
        );
    })
    .await
    .unwrap();

    // The original binary survived intact — a failed replace never corrupts it.
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        before,
        "a failed self-replace must leave the existing binary untouched"
    );
}

/// Mount the three routes of a release: the per-major pointer, the archive and its SHA-256.
#[cfg(windows)]
async fn serve_release(newer: &str, triple: &str, artefact: &[u8]) -> MockServer {
    let server = MockServer::start().await;
    mount_pointer(&server, newer).await;
    Mock::given(method("GET"))
        .and(wm_path(format!(
            "/v{newer}/bugsee-cli-{triple}.{}",
            artifact_ext()
        )))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(artefact.to_vec()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(wm_path(format!(
            "/v{newer}/bugsee-cli-{triple}.{}.sha256",
            artifact_ext()
        )))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!("{}  x", sha256_hex(artefact))),
        )
        .mount(&server)
        .await;
    server
}

/// What is in a directory, by file name.
#[cfg(windows)]
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The Windows half of `self_replace`, which is not a rename: a running `.exe` cannot be
/// overwritten, so the crate moves the old binary aside, puts the new one in place and starts a
/// copy of itself that deletes the leftovers once this process has exited.
///
/// The test above puts a sentinel in place, which proves the bytes land but not that what lands
/// is a program. This one swaps in a REAL binary (this build plus a few trailing bytes, which a PE
/// loader ignores) and then checks what a user depends on after an update:
/// - the replaced `.exe` launches, and reports the version;
/// - it can update again, over a file that was itself put there by a self-replace;
/// - the helper cleans up after itself. `self-replace` moves the old binary and starts its
///   `.__selfdelete__.exe` helper from `env::temp_dir()` (it only falls back to the binary's
///   directory when that is on another volume), so the updater is given a temp directory the test
///   owns. The helper makes ONE delete attempt and never retries, so something outside the test
///   (a scanner) can occasionally beat it; `update` therefore sweeps what an earlier update left.
///   The test accepts that, but only in the way it is bounded: files left by round N must be gone
///   after round N+1, and a helper that is broken leaves files EVERY round, so at least one round
///   must end with nothing left.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_on_windows_leaves_a_runnable_binary_that_updates_again_and_no_litter() {
    let triple = host_triple();
    let tmp = tempfile::tempdir().unwrap();
    let bindir = tmp.path().join("bin");
    std::fs::create_dir(&bindir).unwrap();
    let exe = copy_binary(&bindir);
    let exe_name = exe.file_name().unwrap().to_string_lossy().into_owned();
    let real = std::fs::read(&exe).unwrap();
    let newer = format!("{}.99.0", current_major());
    let systemp = tmp.path().join("systemp");
    std::fs::create_dir(&systemp).unwrap();
    let mut clean_rounds = 0;
    let mut left_by_previous: Vec<String> = Vec::new();
    // Files the sweep has to remove EVERY round whether or not the helper managed to clean up, so
    // that a sweep that is not called, or looks in the wrong place, cannot pass by luck: one in each
    // place `self-replace` can put them, the first spelled in another case than the binary's name.
    // And one that belongs to nobody it knows, which has to survive.
    let stem = exe_name.trim_end_matches(".exe").to_string();
    let stranger = format!(".someone-else.{}.__relocated__.exe", "z".repeat(32));
    std::fs::write(systemp.join(&stranger), b"not ours").unwrap();
    let only_ours = |dir: &Path| -> Vec<String> {
        names_in(dir)
            .into_iter()
            .filter(|n| *n != stranger)
            .collect()
    };

    for round in 1..=3 {
        let mut payload = real.clone();
        payload.extend_from_slice(format!("\0BUGSEE-TEST-OVERLAY-{round}\0").as_bytes());
        let artefacts = tmp.path().join(format!("release-{round}"));
        std::fs::create_dir(&artefacts).unwrap();
        let archive = build_release_archive(&artefacts, triple, &payload);
        let server = serve_release(&newer, triple, &archive).await;

        // The random part self-replace generates: 32 lowercase letters (a different one per round).
        let id = char::from(b'a' + round as u8).to_string().repeat(32);
        let planted_temp = format!(".{}.{id}.__relocated__.exe", stem.to_uppercase());
        let planted_bin = format!(".{stem}.{id}.__selfdelete__.exe");
        std::fs::write(systemp.join(&planted_temp), b"old").unwrap();
        std::fs::write(bindir.join(&planted_bin), b"old").unwrap();

        let (base, exe_for_run, temp_for_run) = (server.uri(), exe.clone(), systemp.clone());
        tokio::task::spawn_blocking(move || {
            assert_cmd::Command::new(&exe_for_run)
                .env("BUGSEE_CLI_UPDATE_BASE_URL", &base)
                .env("TMP", &temp_for_run)
                .env("TEMP", &temp_for_run)
                .arg("update")
                .assert()
                .success();
        })
        .await
        .unwrap();

        assert_eq!(
            std::fs::read(&exe).unwrap(),
            payload,
            "round {round}: the binary should be the downloaded release"
        );

        // By the time `.assert()` returned, the helper is done: it and its `cmd.exe` inherit the
        // updater's stdout/stderr, and `assert()` reads those pipes until every holder has closed
        // them. The helper makes ONE attempt to delete the old binary and never retries, so a file
        // that is still here after a generous wait means that attempt failed. The wait is for what
        // is not covered by the pipes: the helper's own `.__selfdelete__.exe` goes away only when
        // the last handle to it closes (`FILE_FLAG_DELETE_ON_CLOSE`), and a scanner may hold one.
        let (mut left, mut in_temp) = (names_in(&bindir), only_ours(&systemp));
        for _ in 0..80 {
            if left == [exe_name.clone()] && in_temp.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
            (left, in_temp) = (names_in(&bindir), only_ours(&systemp));
        }
        assert!(
            !left.contains(&planted_bin),
            "round {round}: the sweep did not remove {planted_bin} from next to the binary"
        );
        assert_eq!(
            left,
            [exe_name.clone()],
            "round {round}: the old binary was not deleted from next to the new one"
        );
        // What this update's sweep was meant to remove must be gone, and what is not ours stays.
        assert!(
            !in_temp.contains(&planted_temp),
            "round {round}: the sweep did not remove {planted_temp} from the temp directory"
        );
        assert!(
            systemp.join(&stranger).exists(),
            "round {round}: the sweep removed a file that is not left by self-replace for this binary"
        );
        for name in &left_by_previous {
            assert!(
                !in_temp.contains(name),
                "round {round}: {name} was left by the previous update and not swept"
            );
        }
        // Whatever is left is the helper's own litter and nothing else.
        for name in &in_temp {
            assert!(
                name.starts_with('.')
                    && (name.ends_with(".__relocated__.exe")
                        || name.ends_with(".__selfdelete__.exe")),
                "round {round}: unexpected file in the temp directory: {name}"
            );
        }
        clean_rounds += usize::from(in_temp.is_empty());
        left_by_previous = in_temp;

        // It is a program, not just bytes: it starts and knows its version.
        let exe_for_run = exe.clone();
        tokio::task::spawn_blocking(move || {
            assert_cmd::Command::new(&exe_for_run)
                .arg("--version")
                .assert()
                .success()
                .stdout(predicates::str::contains(env!("CARGO_PKG_VERSION")));
        })
        .await
        .unwrap();
    }

    assert!(
        clean_rounds >= 1,
        "the helper left the old binary behind after every one of 3 updates: it is not deleting"
    );
}

/// A request that never gets an answer exits 1 (structural), the same as a 404 does. Pinned because
/// the transport error text grew a cause chain and must not have drifted into the 31 range.
#[test]
fn an_unreachable_update_host_exits_1() {
    assert_cmd::Command::cargo_bin("bugsee-cli")
        .unwrap()
        .env("BUGSEE_CLI_UPDATE_BASE_URL", "http://127.0.0.1:1")
        .arg("update")
        .assert()
        .code(1)
        .stderr(predicates::str::contains("update download:"));
}
