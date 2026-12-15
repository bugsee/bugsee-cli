//! Symbol / debug-file discovery, identification, and normalization.
//!
//! Submodules handle format-specific concerns:
//!   - `proguard`    — R8 / ProGuard mapping files (v0.1)
//!   - `elf`         — NDK native libraries (a native-debug-symbols zip or a
//!     directory), per-`.so` build-id keyed
//!   - `dsym`        — Apple Mach-O dSYM bundles (v0.1: single bundle;
//!     multi-bundle directory walk + BCSymbolMap support TBD)
//!   - `pdb`         — Windows PDB (MSF container); identity is the debug id
//!     (GUID + age), matching the worker's `symbolfiles/pdb.py`. PE binaries
//!     themselves are still [TODO]
//!   - `rust`        — Cargo-project discovery ACROSS the three above: a Rust
//!     target's symbols are a `.dSYM`, a `.pdb`, or the ELF itself depending on
//!     the triple, so this classifies by container magic (not host OS) and
//!     diagnoses the build settings that silently produce unusable symbols
//!   - `scan`        — the shared directory scanner (symlink / order / unreadable-root
//!     policy) and the empty-input policy for every type that takes a directory
//!   - `suffix`      — caller-supplied file-name suffixes (`--extension`)
//!     that every type above accepts IN ADDITION to its built-in names
//!   - `bmf`         — Bugsee Mapping File: the managed (.NET / Mono) signature + IL
//!     offset -> file:line map, keyed by assembly MVID
//!   - `dotnet`, `dotnet_bmf` — .NET assembly + portable PDB -> BMF mapping (`bmf`)
//!   - `breakpad`    — Breakpad ASCII symbols                              [TODO]
//!   - `jvm`         — JVM source-context bundles                          [TODO]
//!
//! All formats normalize to a `(debug_id, content_hash)` pair. The
//! wire format for upload is ZIP-with-Zstd entries (see `crate::compress`)
//! keyed by debug-id on the server.

pub mod bmf;
pub mod dotnet;
pub mod dotnet_bmf;
pub mod dsym;
pub mod elf;
pub mod il2cpp_linemap;
pub mod mapped;
pub mod pdb;
pub mod proguard;
pub mod rust;
pub mod scan;
pub mod sourcemap;
pub mod suffix;

// Hand-assembled Mach-O fixtures shared by the dSYM + IPA unit tests.
#[cfg(test)]
pub(crate) mod test_macho;
