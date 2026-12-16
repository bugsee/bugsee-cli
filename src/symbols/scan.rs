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
//!   a candidate and is read through, but [`files`] by default only when the
//!   file is inside the root ([`Links::WithinRoot`]; a link out of it is skipped,
//!   logged at debug level): a build directory is not trusted to say what the CLI
//!   reads, and a `mapping.txt -> /etc/secret` in a checkout must not be
//!   uploaded. Types that always read links wherever they point (`elf`, via
//!   [`walk`], and `il2cpp-linemap`) say so explicitly ([`Links::Anywhere`]).
//!   The same file reached by two names counts once ([`dedup_same_file`]).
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

/// Which symlinks to files [`files`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Links {
    /// Only a link whose target is inside the (canonical) root; any other is
    /// skipped (logged at debug level).
    WithinRoot,
    /// Any link that resolves to a file, wherever it points.
    Anywhere,
}

/// The regular files under `root`, plus symlinks that resolve to a file (a
/// dangling link or a link to a directory is not a file), per `links`. See
/// [`walk`].
pub fn files(
    root: &Path,
    on_error: OnError,
    links: Links,
) -> std::io::Result<impl Iterator<Item = std::io::Result<DirEntry>>> {
    files_with(root, on_error, links, |p| std::fs::canonicalize(p))
}

/// [`files`] with the canonicalizer injected, so a volume where it fails can be tested.
///
/// The root is canonicalized lazily, on the first file symlink: a tree with no links never needs
/// it, and on some Windows volumes (RAM disks, shared-folder file systems) `canonicalize` fails
/// on a perfectly readable tree. Only [`walk`]'s `read_dir` decides that a root is unreadable. A
/// link whose root or target cannot be canonicalized cannot be shown to be inside the root, so it
/// is treated as outside it.
fn files_with(
    root: &Path,
    on_error: OnError,
    links: Links,
    canonicalize: impl Fn(&Path) -> std::io::Result<PathBuf>,
) -> std::io::Result<impl Iterator<Item = std::io::Result<DirEntry>>> {
    let root = root.to_path_buf();
    let canonical_root: std::cell::OnceCell<Option<PathBuf>> = std::cell::OnceCell::new();
    Ok(walk(&root, on_error)?.filter(move |entry| {
        let Ok(entry) = entry else { return true };
        if !is_file_like(entry) {
            return false;
        }
        if !entry.file_type().is_symlink() || links == Links::Anywhere {
            return true;
        }
        let target = canonicalize(entry.path());
        let inside = canonical_root
            .get_or_init(|| canonicalize(&root).ok())
            .as_ref()
            .zip(target.as_ref().ok())
            .is_some_and(|(root, target)| target.starts_with(root));
        if inside {
            return true;
        }
        // `debug`, not `warn`: this runs before the caller's name match, so a tree full of
        // unrelated external links (`node_modules/.bin`, a Nix store) would bury real warnings.
        tracing::debug!(
            link = %entry.path().display(),
            target = ?target.ok(),
            "skipping a symlink that points outside the scanned directory"
        );
        false
    }))
}

/// Drop candidates that are the same file reached twice, e.g. `app.js.map` and
/// an `app.latest.js.map` symlink to it, possibly under two different roots.
/// Uploading both would register one identity twice (concurrently, for source
/// maps). Of the paths to one file the winner is an `explicit` one (named by
/// the caller, so never swapped for a walked path), then a real file over a
/// link, then the first; the order of the survivors is kept. Run on the (small)
/// set of candidates a caller kept across ALL its roots, not on every file seen.
pub fn dedup_same_file<T>(
    items: Vec<T>,
    path: impl Fn(&T) -> &Path,
    explicit: impl Fn(&T) -> bool,
) -> Vec<T> {
    let is_link = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
    // Lower wins; ties go to the earlier item.
    let rank = |t: &T| (!explicit(t), is_link(path(t)));
    let mut best: std::collections::HashMap<PathBuf, usize> = std::collections::HashMap::new();
    for (i, t) in items.iter().enumerate() {
        let p = path(t);
        let key = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        match best.get(&key) {
            Some(&j) if rank(&items[j]) <= rank(t) => {}
            _ => {
                best.insert(key, i);
            }
        }
    }
    let keep: std::collections::HashSet<usize> = best.into_values().collect();
    items
        .into_iter()
        .enumerate()
        .filter_map(|(i, t)| keep.contains(&i).then_some(t))
        .collect()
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
                files(tmp.path(), OnError::Fail, Links::WithinRoot)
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
    fn file_symlinks_are_read_only_within_the_root_and_directory_symlinks_are_not_descended() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        touch(&root, "real/a.txt");
        touch(tmp.path(), "outside/escaped.txt");
        symlink(root.join("real/a.txt"), root.join("link.txt")).unwrap();
        symlink(tmp.path().join("outside"), root.join("linkdir")).unwrap();
        symlink(tmp.path().join("nowhere"), root.join("dangling.txt")).unwrap();
        // A link to a file OUTSIDE the root: read only when the caller says so.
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
                files(&root, OnError::Fail, Links::WithinRoot)
                    .unwrap()
                    .map(Result::unwrap)
                    .collect()
            ),
            ["link.txt", "real/a.txt"]
        );
        let anywhere: Vec<_> = files(&root, OnError::Fail, Links::Anywhere)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            rel(&root, anywhere),
            ["escape.txt", "link.txt", "real/a.txt"]
        );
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

        let warned = files(&root, OnError::Warn, Links::WithinRoot).unwrap();
        assert_eq!(
            rel(&root, warned.map(Result::unwrap).collect()),
            ["ok/a.txt"]
        );
        assert!(files(&root, OnError::Fail, Links::WithinRoot)
            .unwrap()
            .any(|e| e.is_err()));

        lock(&root, 0o000);
        for on_error in [OnError::Fail, OnError::Warn] {
            assert!(walk(&root, on_error).is_err(), "{on_error:?}");
        }
        lock(&root, 0o755);
        lock(&root.join("locked"), 0o755);
    }

    /// A volume where `canonicalize` fails must not turn a readable tree into an error: files are
    /// still found, and only a symlink (which cannot be shown to be inside the root) is skipped.
    #[cfg(unix)]
    #[test]
    fn a_failing_canonicalize_does_not_fail_a_readable_tree() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        touch(&root, "real/a.txt");
        symlink(root.join("real/a.txt"), root.join("link.txt")).unwrap();
        let broken = |_: &Path| -> std::io::Result<PathBuf> {
            Err(std::io::Error::other("canonicalize unsupported here"))
        };
        let got: Vec<_> = files_with(&root, OnError::Fail, Links::WithinRoot, broken)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rel(&root, got), ["real/a.txt"]);
        // `Anywhere` never needs it.
        let got: Vec<_> = files_with(&root, OnError::Fail, Links::Anywhere, broken)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rel(&root, got), ["link.txt", "real/a.txt"]);
        // A tree without links never canonicalizes anything, not even the root.
        let plain = tmp.path().join("plain");
        touch(&plain, "a/b.txt");
        let calls = std::cell::Cell::new(0);
        let counting = |p: &Path| {
            calls.set(calls.get() + 1);
            std::fs::canonicalize(p)
        };
        let got: Vec<_> = files_with(&plain, OnError::Fail, Links::WithinRoot, counting)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rel(&plain, got), ["a/b.txt"]);
        assert_eq!(calls.get(), 0);
        // An unreadable root is still `walk`'s `read_dir` failing, not canonicalize's.
        assert!(files_with(
            &tmp.path().join("gone"),
            OnError::Fail,
            Links::WithinRoot,
            broken
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn dedup_keeps_the_real_file_over_its_link() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "real/a.map");
        touch(tmp.path(), "other/b.map");
        std::fs::create_dir_all(tmp.path().join("linked")).unwrap();
        symlink(
            tmp.path().join("real/a.map"),
            tmp.path().join("linked/a.map"),
        )
        .unwrap();
        let p = |r: &str| tmp.path().join(r);
        let out = dedup_same_file(
            vec![p("linked/a.map"), p("other/b.map"), p("real/a.map")],
            |p| p.as_path(),
            |_| false,
        );
        assert_eq!(out, vec![p("other/b.map"), p("real/a.map")]);
        // A path the caller named is never swapped for another name of the same file.
        let named = dedup_same_file(
            vec![(p("linked/a.map"), true), (p("real/a.map"), false)],
            |(p, _)| p.as_path(),
            |(_, e)| *e,
        );
        assert_eq!(named, vec![(p("linked/a.map"), true)]);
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
