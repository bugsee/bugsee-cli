//! The one directory scanner and the one empty-input policy behind every
//! `debug-files upload --type …` that takes a directory.
//!
//! Each type used to carry its own `WalkDir` loop, and the loops disagreed on
//! the details that matter in a build pipeline: whether a symlinked file is
//! read, whether an unreadable directory fails or silently reads as "empty",
//! whether the order is stable (it decides every "first one wins" tie-break and
//! the order of a log). The policy, once, for every walker that uses this:
//!
//! - **Root.** A root that cannot be listed is an error, never an empty scan:
//!   nothing was looked at, so nothing can be called empty (and `--allow-empty`
//!   must not turn it into a green build).
//! - **Symlinks.** Never followed while walking, so a walk cannot loop or
//!   wander: a symlink to a directory is not descended. A symlink to a FILE is
//!   skipped by [`files`] with [`Links::Skip`] (what `proguard`, `sourcemaps`,
//!   `pdb` and `portable-pdb` always did: a build directory is not trusted to say
//!   what the CLI reads, and a `mapping.txt -> /etc/secret` in a checkout must not
//!   be uploaded), and read through with [`Links::Read`] (`il2cpp-linemap`) or by
//!   walking with [`walk`] (`elf`), as those types always did.
//! - **Order.** Sorted by file name at every level, so a batch is processed in
//!   the same order on every run and platform.
//! - **Errors below the root** follow the caller's [`OnError`]: `Fail` when a
//!   partial set would be worse than none (a whole ABI of native libraries
//!   missing), `Warn` when skipping the unreadable part is the lesser evil.
//! - **Empty.** A directory with nothing for the type is a configuration
//!   mistake (exit 10) — see [`empty_input`].
//!
//! What stays per type: which names count (`--extension` included), and any
//! content check that follows the name.

use std::path::{Path, PathBuf};

use walkdir::{DirEntry, WalkDir};

use crate::error::input_not_found;

/// What a scan does about an entry below the root it cannot read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnError {
    /// Abort the scan with the error.
    Fail,
    /// Log a warning naming the path and carry on.
    Warn,
}

/// Every entry under `root` (the root itself included), sorted, with symlinks
/// left unfollowed so a link shows up as a link. See the module docs for the
/// policy.
///
/// Lazy, so a walk over a whole `DerivedData` or `node_modules` tree holds the
/// listings along the current path (depth x width), not the tree. The root is listed eagerly, so
/// an unreadable root is the `Err` of this call; an entry error below it is an
/// `Err` item under [`OnError::Fail`] and a logged skip under [`OnError::Warn`]
/// (which therefore never yields an `Err`).
pub fn walk(
    root: &Path,
    on_error: OnError,
) -> std::io::Result<impl Iterator<Item = std::io::Result<DirEntry>>> {
    // Listing the root up front is what separates "unreadable" from "empty":
    // `WalkDir` reports a root it cannot list as one more skippable entry error.
    std::fs::read_dir(root)?;
    // Listable is not searchable: a root with read but no execute permission (mode 0644) lists its
    // names yet fails every `stat` below it, so each subdirectory would be warn-skipped and the
    // scan would read as empty. Statting `root/.` needs search permission on the root. Unix only:
    // Windows has no read-without-search mode, and a verbatim `\\?\` root is passed to the
    // filesystem without path normalization, so a literal `.` there names nothing.
    #[cfg(unix)]
    std::fs::metadata(root.join("."))?;

    Ok(WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_map(move |entry| match entry {
            Ok(entry) => Some(Ok(entry)),
            Err(e) => match on_error {
                OnError::Fail => Some(Err(e.into())),
                OnError::Warn => {
                    tracing::warn!(error = %e, "skipping an unreadable path while scanning");
                    None
                }
            },
        }))
}

/// What [`files`] does with a symlink to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Links {
    /// Ignore it: only regular files are candidates.
    Skip,
    /// Read it through, wherever it points (a dangling link, or one to a
    /// directory, is still not a file).
    Read,
}

/// The files under `root`: regular files, plus symlinks that resolve to a file
/// when `links` is [`Links::Read`]. See [`walk`].
pub fn files(
    root: &Path,
    on_error: OnError,
    links: Links,
) -> std::io::Result<impl Iterator<Item = std::io::Result<DirEntry>>> {
    Ok(walk(root, on_error)?.filter(move |entry| {
        entry.as_ref().map_or(true, |entry| match links {
            Links::Skip => entry.file_type().is_file(),
            Links::Read => is_file_like(entry),
        })
    }))
}

/// Whether `entry` is a regular file or a symlink that resolves to one.
pub fn is_file_like(entry: &DirEntry) -> bool {
    let ft = entry.file_type();
    ft.is_file() || (ft.is_symlink() && entry.path().is_file())
}

/// The error for a root [`walk`] / [`files`] could not list: input not found
/// (exit 10), naming the root and the OS reason (the `io::Error` itself does not
/// carry the path).
pub fn unreadable_root(root: &Path, e: &std::io::Error) -> anyhow::Error {
    input_not_found(format!("cannot read {}: {e}", root.display()))
}

/// Reject a root the process is DENIED access to. `is_file()` / `is_dir()` are `false` both for a
/// path that is not there and for one the process may not stat (a parent without search
/// permission), so a caller that skips "not a file or directory" would skip a denied root and
/// carry on with a partial set. Every other failure (not there, a path through a file, a symlink
/// loop) keeps the callers' skip-with-a-warning.
pub fn check_root_statable(root: &Path) -> anyhow::Result<()> {
    match std::fs::metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(unreadable_root(root, &e))
        }
        _ => Ok(()),
    }
}

/// The empty-input policy: a scan that found nothing for `what` is a
/// configuration mistake — a miswired path, or a task that ran before the files
/// existed — and exiting 0 would let the build go green with nothing uploaded.
/// So it is `input not found` (exit 10) unless the caller opted in with
/// `allow_empty`, in which case it is logged and `Ok`.
///
/// Only `--type sourcemaps` accepts `--allow-empty`; the CLI refuses it for
/// every other type before any scan runs. `hint` is appended to the message
/// verbatim (start it with a space).
pub fn empty_input(
    what: &str,
    paths: &[PathBuf],
    hint: &str,
    allow_empty: bool,
) -> anyhow::Result<()> {
    if allow_empty {
        tracing::info!("no {what} found — nothing to upload (--allow-empty)");
        return Ok(());
    }
    Err(nothing_found(what, paths, hint))
}

/// The error [`empty_input`] raises, for a caller whose success type is not `()`.
pub fn nothing_found(what: &str, paths: &[PathBuf], hint: &str) -> anyhow::Error {
    input_not_found(format!(
        "no {what} found under: {}{hint}",
        paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(dir: &Path, rel: &str) {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"x").unwrap();
    }

    fn rel(root: &Path, entries: Vec<DirEntry>) -> Vec<String> {
        entries
            .into_iter()
            .map(|e| {
                e.path()
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect()
    }

    #[test]
    fn files_are_sorted_by_name_within_each_directory() {
        let tmp = tempfile::tempdir().unwrap();
        for f in ["b/z.txt", "b/a.txt", "a/y.txt", "c.txt", "a.txt"] {
            touch(tmp.path(), f);
        }
        assert_eq!(
            rel(
                tmp.path(),
                files(tmp.path(), OnError::Fail, Links::Skip)
                    .unwrap()
                    .map(Result::unwrap)
                    .collect()
            ),
            ["a/y.txt", "a.txt", "b/a.txt", "b/z.txt", "c.txt"]
        );
    }

    #[test]
    fn a_missing_root_is_an_error_naming_it() {
        let tmp = tempfile::tempdir().unwrap();
        let gone = tmp.path().join("gone");
        for on_error in [OnError::Fail, OnError::Warn] {
            let e = walk(&gone, on_error).err().unwrap();
            assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_symlinks_are_skipped_or_read_by_policy_and_directory_symlinks_are_not_descended() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        touch(&root, "real/a.txt");
        touch(tmp.path(), "outside/escaped.txt");
        symlink(root.join("real/a.txt"), root.join("link.txt")).unwrap();
        symlink(tmp.path().join("outside"), root.join("linkdir")).unwrap();
        symlink(tmp.path().join("nowhere"), root.join("dangling.txt")).unwrap();
        // A link to a file OUTSIDE the root.
        symlink(
            tmp.path().join("outside/escaped.txt"),
            root.join("escape.txt"),
        )
        .unwrap();
        // A loop back to the root must not hang the walk.
        symlink(&root, root.join("real/loop")).unwrap();

        assert_eq!(
            rel(
                &root,
                files(&root, OnError::Fail, Links::Skip)
                    .unwrap()
                    .map(Result::unwrap)
                    .collect()
            ),
            ["real/a.txt"]
        );
        let read: Vec<_> = files(&root, OnError::Fail, Links::Read)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rel(&root, read), ["escape.txt", "link.txt", "real/a.txt"]);
        // `walk` keeps links as links, so a caller can decide for itself.
        let all = rel(
            &root,
            walk(&root, OnError::Fail)
                .unwrap()
                .map(Result::unwrap)
                .collect(),
        );
        assert!(all.contains(&"dangling.txt".to_string()), "{all:?}");
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_root_fails_and_an_unreadable_subtree_follows_the_policy() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        touch(&root, "ok/a.txt");
        touch(&root, "locked/b.txt");
        let lock = |dir: &Path, mode: u32| {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        lock(&root.join("locked"), 0o000);
        if std::fs::read_dir(root.join("locked")).is_ok() {
            return; // permissions do not bite (running as root)
        }

        let warned = files(&root, OnError::Warn, Links::Skip).unwrap();
        assert_eq!(
            rel(&root, warned.map(Result::unwrap).collect()),
            ["ok/a.txt"]
        );
        assert!(files(&root, OnError::Fail, Links::Skip)
            .unwrap()
            .any(|e| e.is_err()));

        // No access at all (0000), and listable-but-not-searchable (0644, 0444): a root where
        // `read_dir` succeeds yet everything below fails must not read as an empty scan either.
        for mode in [0o000, 0o644, 0o444] {
            lock(&root, mode);
            for on_error in [OnError::Fail, OnError::Warn] {
                assert!(walk(&root, on_error).is_err(), "{mode:o} {on_error:?}");
            }
        }
        lock(&root, 0o755);
        lock(&root.join("locked"), 0o755);
    }

    #[test]
    fn empty_input_is_not_found_unless_allowed() {
        let paths = [PathBuf::from("a"), PathBuf::from("b")];
        let e = empty_input("widgets", &paths, " (hint)", false).unwrap_err();
        assert_eq!(
            e.to_string(),
            "input not found: no widgets found under: a, b (hint)"
        );
        assert!(empty_input("widgets", &paths, "", true).is_ok());
    }
}
