//! The directory-scan and empty-input policy of `debug-files upload`, one table across every
//! `--type` that walks a directory (issue #71).
//!
//! Each type grew its own walker, so the same questions had per-type answers: what an empty
//! directory means, what a missing or unreadable root means, whether `--allow-empty` is honoured.
//! Exit codes are a public contract, so this pins every cell of the table through the compiled
//! binary — a refactor of the walkers must leave it as it is, and a deliberate change to a cell
//! shows up here as a one-line diff.
//!
//! Exit codes: 10 = input not found, 11 = input invalid, 20 = configuration invalid.

use std::path::{Path, PathBuf};

mod common;

const NOT_FOUND: i32 = 10;
#[cfg(unix)]
const INVALID: i32 = 11;
const CONFIG: i32 = 20;

/// Every type that scans a directory, with the extra arguments its dry run needs.
const TYPES: &[(&str, &[&str])] = &[
    ("proguard", &[]),
    ("sourcemaps", &[]),
    ("pdb", &[]),
    ("dsym", &[]),
    (
        "il2cpp-linemap",
        &["--uuid", "11111111-2222-3333-4444-555555555555"],
    ),
    ("elf", &["--uuid", "11111111-2222-3333-4444-555555555555"]),
    ("portable-pdb", &[]),
];

fn upload(kind: &str, extra: &[&str], flags: &[&str], input: &Path) -> std::process::Output {
    let mut c = common::cli();
    c.args([
        "--app-token",
        "TKN",
        "debug-files",
        "upload",
        "--type",
        kind,
        "--version",
        "1.0",
        "--build",
        "1",
        "--dry-run",
    ]);
    c.args(extra).args(flags).arg(input);
    let out = c.output().unwrap();
    // `debug-files upload` defines no stdout result: a scan diagnostic there would break callers.
    assert!(
        out.stdout.is_empty(),
        "stdout must stay empty: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    out
}

fn code(out: &std::process::Output) -> i32 {
    let code = out.status.code().unwrap_or(-1);
    assert!(
        code != 101 && code >= 0,
        "crashed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    code
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A directory holding one file that no type recognises.
fn unrelated_dir(root: &Path) -> PathBuf {
    let dir = root.join("unrelated");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("readme.txt"), "x").unwrap();
    std::fs::write(dir.join("sub").join("notes.txt"), "x").unwrap();
    dir
}

#[test]
fn a_directory_with_nothing_for_the_type_is_a_configuration_mistake() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = unrelated_dir(tmp.path());
    for (kind, extra) in TYPES {
        let out = upload(kind, extra, &[], &dir);
        assert_eq!(code(&out), NOT_FOUND, "{kind}: {}", stderr(&out));
    }
}

#[test]
fn an_empty_directory_is_a_configuration_mistake() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("empty");
    std::fs::create_dir_all(&dir).unwrap();
    for (kind, extra) in TYPES {
        let out = upload(kind, extra, &[], &dir);
        assert_eq!(code(&out), NOT_FOUND, "{kind}: {}", stderr(&out));
    }
}

#[test]
fn a_missing_root_is_not_found() {
    let tmp = tempfile::tempdir().unwrap();
    let gone = tmp.path().join("gone");
    for (kind, extra) in TYPES {
        let out = upload(kind, extra, &[], &gone);
        assert_eq!(code(&out), NOT_FOUND, "{kind}: {}", stderr(&out));
    }
}

/// `--allow-empty` is a sourcemaps flag; every other type refuses it up front, before it looks at
/// the input, so a caller cannot believe it is honoured.
#[test]
fn allow_empty_is_refused_by_every_type_but_sourcemaps() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = unrelated_dir(tmp.path());
    for (kind, extra) in TYPES {
        let out = upload(kind, extra, &["--allow-empty"], &dir);
        if *kind == "sourcemaps" {
            assert_eq!(code(&out), 0, "{kind}: {}", stderr(&out));
        } else {
            assert_eq!(code(&out), CONFIG, "{kind}: {}", stderr(&out));
            assert!(stderr(&out).contains("--allow-empty"), "{kind}");
        }
    }
}

#[test]
fn allow_empty_does_not_swallow_a_missing_root() {
    let tmp = tempfile::tempdir().unwrap();
    let out = upload(
        "sourcemaps",
        &[],
        &["--allow-empty"],
        &tmp.path().join("gone"),
    );
    assert_eq!(code(&out), NOT_FOUND, "{}", stderr(&out));
}

/// Modes that make a root unusable: no access at all, and listable but not searchable (read
/// without execute: the names list, every `stat` below fails).
#[cfg(unix)]
const LOCKED_MODES: [u32; 2] = [0o000, 0o644];

/// A directory the process may not use, with `inner/` below it. Skipped where permissions do not
/// bite (running as root, or a filesystem without POSIX modes): it is checked by reading
/// `inner`, which any such mode must refuse.
#[cfg(unix)]
fn unreadable_root(root: &Path, mode: u32) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let dir = root.join(format!("locked-{mode:o}"));
    std::fs::create_dir_all(dir.join("inner")).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    if std::fs::metadata(dir.join("inner")).is_ok() {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        return None;
    }
    Some(dir)
}

#[cfg(unix)]
fn unlock(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// An unusable root is a failure the caller can act on, never an "empty" build: for a root with no
/// access at all (0000) and for one that lists but cannot be searched (0644).
#[cfg(unix)]
#[test]
fn an_unreadable_root_fails() {
    for mode in LOCKED_MODES {
        let tmp = tempfile::tempdir().unwrap();
        let Some(dir) = unreadable_root(tmp.path(), mode) else {
            return;
        };
        for (kind, extra) in TYPES {
            let out = upload(kind, extra, &[], &dir);
            // ELF reports an unreadable directory as invalid input (11) rather than not found
            // (10); that is the code its integrators already see.
            let want = if *kind == "elf" { INVALID } else { NOT_FOUND };
            assert_eq!(code(&out), want, "{mode:o} {kind}: {}", stderr(&out));
            // Named as unreadable, not "nothing found": the old walkers read it as empty.
            let msg = stderr(&out);
            assert!(
                msg.contains("cannot read") || msg.contains("cannot scan"),
                "{mode:o} {kind}: {msg}"
            );
        }
        unlock(&dir);
    }
}

/// `--allow-empty` must not turn an unreadable root into a green build: nothing was scanned, so
/// nothing can be called empty. The 0644 root is the sharp case: it lists, but every directory
/// below it fails, so a scan that only checked the listing would read as empty and exit 0.
#[cfg(unix)]
#[test]
fn allow_empty_does_not_swallow_an_unreadable_root() {
    for mode in LOCKED_MODES {
        let tmp = tempfile::tempdir().unwrap();
        let Some(dir) = unreadable_root(tmp.path(), mode) else {
            return;
        };
        let out = upload("sourcemaps", &[], &["--allow-empty"], &dir);
        assert_eq!(code(&out), NOT_FOUND, "{mode:o}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("cannot read"),
            "{mode:o}: {}",
            stderr(&out)
        );
        unlock(&dir);
    }
}

/// A root the process may not even stat (its parent denies search) is an error, not a missing
/// path to skip with a warning: skipping would carry on with whatever other roots were given.
#[cfg(unix)]
#[test]
fn a_root_that_cannot_be_statted_fails_rather_than_being_skipped() {
    for mode in LOCKED_MODES {
        let tmp = tempfile::tempdir().unwrap();
        let Some(dir) = unreadable_root(tmp.path(), mode) else {
            return;
        };
        let inner = dir.join("inner");
        for (kind, extra) in TYPES {
            if matches!(*kind, "sourcemaps" | "elf" | "portable-pdb") {
                continue; // these already pre-check the path and fail
            }
            let out = upload(kind, extra, &[], &inner);
            assert_eq!(code(&out), NOT_FOUND, "{mode:o} {kind}: {}", stderr(&out));
            assert!(
                stderr(&out).contains("cannot read"),
                "{mode:o} {kind}: {}",
                stderr(&out)
            );
        }
        unlock(&dir);
    }
}
