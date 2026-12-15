#!/usr/bin/env python3
"""End-to-end exercise of every bugsee-cli upload flow against a local mock that
speaks the symbols presigned protocol AND the builds (single / chunked /
build-info) protocols, capturing every uploaded body. Cross-platform, stdlib
only — drives the REAL binary through real HTTP requests (not dry-run), so it
proves the wire path on whatever OS/arch it runs on.

Usage:
    python scripts/e2e_flows.py --bin /path/to/bugsee-cli[.exe] [--keep]

Exit code 0 = all flows passed; non-zero = at least one failed.
"""
import argparse
import hashlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

TOKEN = "TKN"
STATE = {"flow": "none", "port": 0, "cap": "", "duplicate_uuids": set(), "puts": {},
         # flow -> how /builds answers (see the handler): default = bundle endpoint only.
         "builds_mode": {},
         # PUT target names (the part after /put/) that answer 403, and the Content-Type seen per name.
         "fail_puts": set(), "put_ctype": {},
         # stdout of the most recent run(), for flows that pin a `--json` outcome.
         "last_stdout": ""}

# The server is threaded and the CLI now uploads several source maps at once, so two handler
# threads can reach the same capture file — and the same `puts` counter — at the same moment.
# Concurrent appends lost a record on windows-11-arm (7 of 8 POSTs in the .jsonl while all 8 PUTs
# arrived), which reads exactly like a dropped upload. One lock over every capture write.
CAPTURE_LOCK = threading.Lock()


def cappath(name):
    # Resolve and verify containment: `name` can come off a request line, and this is
    # the check that guarantees a capture file never lands outside the capture dir.
    root = os.path.realpath(STATE["cap"])
    path = os.path.realpath(os.path.join(root, name))
    if not path.startswith(root + os.sep):
        raise ValueError(f"capture path escapes {root}: {name!r}")
    return path


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        n = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(n) if n else b""

    def _base(self):
        return f"http://127.0.0.1:{STATE['port']}"

    def do_GET(self):
        if self.path.endswith("/builds/chunk-options"):
            self._json({"ok": True, "result": {"chunk_size": 65536, "max_chunks": 100000}})
            return
        self._json({"ok": False, "error": "unexpected GET " + self.path}, 404)

    def do_POST(self):
        flow = STATE["flow"]
        body = self._read_body()
        p = self.path
        if p.endswith("/symbols"):
            with CAPTURE_LOCK:
                with open(cappath(f"{flow}__symbols_post.json"), "wb") as f:
                    f.write(body)
                with open(cappath(f"{flow}__symbols_posts.jsonl"), "ab") as f:
                    f.write(body + b"\n")
            if json.loads(body).get("uuid") in STATE["duplicate_uuids"]:
                # The appserver's REAL duplicate answer (code/app.utils.js error()):
                # HTTP 200, the code nested inside `error`.
                self._json({"ok": False, "error": {
                    "type": "DuplicateSymbolsFoundError",
                    "message": "A symbol file with the same identifier already exists",
                    "code": 16004,
                }})
                return
            self._json({"code": 0, "endpoint": f"{self._base()}/put/{flow}__upload"})
        elif p.endswith("/builds/chunks/check"):
            req = json.loads(body)
            hashes = req["sha1_list"]
            with open(cappath(f"{flow}__chunk_order.json"), "w") as f:
                json.dump(hashes, f)
            uniq = list(dict.fromkeys(hashes))
            urls = {h: f"{self._base()}/put/{flow}__chunk_{h}" for h in uniq}
            self._json({"ok": True, "result": {"missing": uniq, "upload_urls": urls}})
        elif p.endswith("/builds/chunked"):
            with open(cappath(f"{flow}__chunked_post.json"), "wb") as f:
                f.write(body)
            self._json({"ok": True, "result": {"build_id": "b-chunked-e2e", "build_info_upload_endpoint": ""}})
        elif p.endswith("/builds"):
            with open(cappath(f"{flow}__builds_post.json"), "wb") as f:
                f.write(body)
            result = {
                "build_id": "b-e2e",
                "endpoint": f"{self._base()}/put/{flow}__artifact",
                "build_info_upload_endpoint": f"{self._base()}/put/{flow}__buildinfo",
            }
            # The sidecar endpoints are only signed when the producer asked for them
            # (`request_*_upload`), exactly like the appserver. `bundle_off` models the server's
            # build-info bundle kill switch: no bundle endpoint, per-sidecar ones instead.
            mode = STATE["builds_mode"].get(flow, "bundle")
            asked = json.loads(body)
            if mode in ("bundle_and_sidecars", "bundle_off"):
                if asked.get("request_dependencies_upload"):
                    result["dependencies_upload_endpoint"] = f"{self._base()}/put/{flow}__deps"
                if asked.get("request_timings_upload"):
                    result["timings_upload_endpoint"] = f"{self._base()}/put/{flow}__timings"
            if mode == "bundle_off":
                result["build_info_upload_endpoint"] = ""
            self._json({"ok": True, "result": result})
        else:
            self._json({"ok": False, "error": "unexpected POST " + p}, 404)

    def do_PUT(self):
        body = self._read_body()
        # basename: the name comes off the request line, so keep it inside the capture dir.
        name = os.path.basename(self.path.rsplit("/put/", 1)[-1])
        with CAPTURE_LOCK:
            STATE["puts"][STATE["flow"]] = STATE["puts"].get(STATE["flow"], 0) + 1
            STATE["put_ctype"][name] = self.headers.get("Content-Type")
            with open(cappath(name + ".bin"), "wb") as f:
                f.write(body)
        # 403, not 5xx: a retriable status would make the CLI back off for real seconds.
        self.send_response(403 if name in STATE["fail_puts"] else 200)
        self.end_headers()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


PDB_GUID = "dfb8e43a-f242-3d73-a453-aeb6a777ef75"
PDB_DEBUG_ID = PDB_GUID + "-1"


def synth_pdb(guid_hex, pdbi_age=7, dbi_age=1, machine=0x8664):
    """A minimal but genuinely parseable MSF 7.0 container.

    Carries only the two streams a reader needs to derive an identity: the PDB
    info stream (GUID + age) and the DBI header (age + machine type). Lets the
    pdb flow run on every OS — no MSVC toolchain required — which matters
    because Windows is the one platform that actually produces these.
    """
    import struct

    page, pages = 4096, 6
    f = bytearray(page * pages)

    def u32(off, v):
        f[off:off + 4] = struct.pack("<I", v)

    def u16(off, v):
        f[off:off + 2] = struct.pack("<H", v)

    # stream table: count, per-stream sizes, then per-stream page numbers.
    # Only streams 1 (PDB info) and 3 (DBI) hold data; stream 4 exists solely
    # to be the global symbol table, which the reader insists on.
    st = bytearray(32)
    for i, v in enumerate([5, 0, 32, 0, 64, 0, 4, 5]):
        st[i * 4:i * 4 + 4] = struct.pack("<I", v)

    # page 0: superblock. The block-map page numbers follow the 52-byte header.
    f[:32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
    u32(32, page)          # page_size
    u32(36, 1)             # free_page_map
    u32(40, pages)         # pages_used
    u32(44, len(st))       # directory_size
    u32(48, 0)             # reserved
    u32(52, 2)             # -> page 2
    u32(2 * page, 3)       # page 2 -> page 3
    f[3 * page:3 * page + len(st)] = st

    # page 4: stream 1 — version (VC70), signature, age, GUID, names_size.
    g = guid_hex.replace("-", "")
    pdbi = 4 * page
    u32(pdbi, 20000404)
    u32(pdbi + 4, 0x12345678)
    u32(pdbi + 8, pdbi_age)
    u32(pdbi + 12, int(g[0:8], 16))
    u16(pdbi + 16, int(g[8:12], 16))
    u16(pdbi + 18, int(g[12:16], 16))
    f[pdbi + 20:pdbi + 28] = bytes.fromhex(g[16:32])
    u32(pdbi + 28, 0)

    # page 5: stream 3 — the DBI header. Its age wins over the PDB info age.
    dbi = 5 * page
    u32(dbi, 0xFFFFFFFF)   # signature
    u32(dbi + 4, 19990903)  # version (V70)
    u32(dbi + 8, dbi_age)
    u16(dbi + 12, 0xFFFF)  # gs_symbols_stream (none)
    u16(dbi + 16, 0xFFFF)  # ps_symbols_stream (none)
    u16(dbi + 20, 4)       # symbol_records_stream -> empty stream 4
    u16(dbi + 58, machine)
    return bytes(f)


def make_fixtures(fix):
    os.makedirs(fix, exist_ok=True)
    with open(os.path.join(fix, "mapping.txt"), "w") as f:
        f.write("com.example.Foo -> a.a.a:\n    int field -> a\n    void method() -> a\n"
                "com.example.Bar -> a.a.b:\n    void run() -> b\n")
    with open(os.path.join(fix, "app.aab"), "wb") as f:
        f.write(b"PK\x03\x04" + bytes((i * 37) % 256 for i in range(200_000)))
    dist = os.path.join(fix, "dist")
    os.makedirs(dist, exist_ok=True)
    with open(os.path.join(dist, "app.js"), "w") as f:
        f.write("console.log('hello');\n//# sourceMappingURL=app.js.map\n")
    with open(os.path.join(dist, "app.js.map"), "w") as f:
        json.dump({"version": 3, "sources": ["app.js"], "names": [], "mappings": "AAAA"}, f)

    # A production web build: two JS chunks, each with its hidden map, plus the
    # extracted-CSS map webpack/Vite emit beside them (which inject never stamps).
    web = os.path.join(fix, "web")
    os.makedirs(web, exist_ok=True)
    for chunk in ("main", "vendor"):
        with open(os.path.join(web, f"{chunk}.js"), "w") as f:
            f.write(f"console.log('{chunk}');\n")
        with open(os.path.join(web, f"{chunk}.js.map"), "w") as f:
            json.dump({"version": 3, "sources": [f"{chunk}.ts"], "names": [], "mappings": "AAAA"}, f)
    with open(os.path.join(web, "main.css.map"), "w") as f:
        json.dump({"version": 3, "sources": ["main.css"], "names": [], "mappings": "AAAA"}, f)

    # A build that emitted no maps at all — `--allow-empty` turns it into a no-op.
    nomaps = os.path.join(fix, "web-no-maps")
    os.makedirs(nomaps, exist_ok=True)
    with open(os.path.join(nomaps, "main.js"), "w") as f:
        f.write("console.log('main');\n")

    # Enough chunks that a concurrent upload actually interleaves.
    many = os.path.join(fix, "web-many")
    os.makedirs(many, exist_ok=True)
    for i in range(8):
        with open(os.path.join(many, f"c{i}.js.map"), "w") as f:
            json.dump({"version": 3, "debug_id": f"22222222-2222-2222-2222-00000000000{i}",
                       "sources": [f"c{i}.ts"], "names": [], "mappings": "AAAA"}, f)

    # The same shape where inject never ran: the bundle's own map has no id.
    uninjected = os.path.join(fix, "web-uninjected")
    os.makedirs(uninjected, exist_ok=True)
    with open(os.path.join(uninjected, "main.js"), "w") as f:
        f.write("console.log('main');\n")
    with open(os.path.join(uninjected, "main.js.map"), "w") as f:
        json.dump({"version": 3, "sources": ["main.ts"], "names": [], "mappings": "AAAA"}, f)
    with open(os.path.join(uninjected, "aaa.js.map"), "w") as f:
        json.dump({"version": 3, "debug_id": "11111111-1111-1111-1111-111111111111",
                   "sources": ["aaa.ts"], "names": [], "mappings": "AAAA"}, f)
    import zipfile as zf
    with zf.ZipFile(os.path.join(fix, "native-debug-symbols.zip"), "w") as z:
        z.writestr("arm64-v8a/libfoo.so", b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00" * 256)
    # AGP's merged_native_libs layout: a directory of unstripped libraries (a REAL
    # ELF with a GNU build-id, so the flow registers + uploads one symbol).
    libdir = os.path.join(fix, "native_libs", "lib", "arm64-v8a")
    os.makedirs(libdir, exist_ok=True)
    shutil.copy(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                             "tests", "fixtures", "elf", "libsymbol1.so"), libdir)
    # A Rust MSVC build drops the PDB into target/<profile>/ next to unrelated
    # files, so the flow points at a directory, not the file.
    tgt = os.path.join(fix, "target", "release")
    os.makedirs(tgt, exist_ok=True)
    with open(os.path.join(tgt, "app.pdb"), "wb") as f:
        f.write(synth_pdb(PDB_GUID))
    with open(os.path.join(tgt, "app.exe"), "wb") as f:
        f.write(b"MZ" + b"\x00" * 512)
    # --type rust points at a Cargo profile dir and discovers whatever the
    # target produced. Reuse the PDB (the *-pc-windows-msvc case); `deps/` holds
    # a DIFFERENT symbol that must never be uploaded — walking Cargo's
    # intermediates would register a document per dependency.
    rtgt = os.path.join(fix, "rust_target", "release")
    os.makedirs(os.path.join(rtgt, "deps"), exist_ok=True)
    with open(os.path.join(rtgt, "app.pdb"), "wb") as f:
        f.write(synth_pdb(PDB_GUID))
    with open(os.path.join(rtgt, "deps", "app-9f8a7b6c.pdb"), "wb") as f:
        f.write(synth_pdb("ffffffffffffffffffffffffffffffff"))
    with open(os.path.join(rtgt, "app.d"), "w") as f:
        f.write("app: src/main.rs\n")
    # A profile dir with build output but no debug symbols — the stock
    # `cargo build --release` case, which must fail with the build recipe.
    os.makedirs(os.path.join(fix, "rust_bare", "release"), exist_ok=True)
    with open(os.path.join(fix, "rust_bare", "release", "app.d"), "w") as f:
        f.write("app: src/main.rs\n")
    with open(os.path.join(fix, "payload.json"), "w") as f:
        json.dump({"version": "1.2.3", "build": "42", "platform": "android"}, f)
    with open(os.path.join(fix, "deps.json"), "w") as f:
        json.dump({"dependencies": [{"name": "okhttp", "version": "4.12.0"}]}, f)
    with open(os.path.join(fix, "timings.json"), "w") as f:
        json.dump({"phases": [{"name": "compile", "ms": 1234}]}, f)
    # dSYM fixture only when the Apple toolchain is present (macOS); skipped elsewhere.
    dsym = os.path.join(fix, "App.dSYM")
    if shutil.which("clang") and shutil.which("dsymutil"):
        c = os.path.join(fix, "t.c")
        with open(c, "w") as f:
            f.write("int main(){return 0;}\n")
        exe = os.path.join(fix, "t")
        try:
            subprocess.run(["clang", "-g", c, "-o", exe], check=True, capture_output=True)
            subprocess.run(["dsymutil", exe, "-o", dsym], check=True, capture_output=True)
        except Exception as e:
            print(f"  [warn] dSYM fixture build failed, skipping dsym flow: {e}")

        # Reproduce the REAL macOS Cargo layout: the bundle is built inside
        # deps/ and the profile root gets a SYMLINK to it. walkdir does not
        # follow symlinks and deps/ is skipped, so mishandling this loses the
        # bundle and then tells a correctly-configured build to set
        # split-debuginfo. Kept separate from the PDB fixture so each flow
        # makes exactly one registration POST to assert against.
        if os.path.isdir(dsym) and hasattr(os, "symlink"):
            mtgt = os.path.join(fix, "rust_mac", "release")
            os.makedirs(os.path.join(mtgt, "deps"), exist_ok=True)
            real = os.path.join(mtgt, "deps", "app-e5e456b0c12af5f0.dSYM")
            try:
                shutil.copytree(dsym, real)
                shutil.copy(exe, os.path.join(mtgt, "app"))
                os.symlink(real, os.path.join(mtgt, "app.dSYM"))
            except Exception as e:
                print(f"  [warn] rust/macOS dSYM layout fixture failed: {e}")


def run(binpath, flow, args, expect_code=0, expect_stderr=None):
    STATE["flow"] = flow
    env = dict(os.environ, BUGSEE_APP_TOKEN=TOKEN)
    endpoint = f"http://127.0.0.1:{STATE['port']}"
    cmd = [binpath, "--endpoint", endpoint, "--app-token", TOKEN] + args
    # The CLI writes UTF-8; without an explicit encoding Windows decodes with the ANSI code page and any
    # non-ASCII byte in stderr (the "—" in an error message) no longer matches `expect_stderr`.
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    STATE["last_stdout"] = r.stdout or ""
    ok = (r.returncode == expect_code) and (expect_stderr is None or expect_stderr in (r.stderr or ""))
    print(f"  [{'PASS' if ok else f'FAIL(rc={r.returncode})'}] {flow}: {' '.join(args[:4])} ...")
    if not ok:
        print("    stderr:", (r.stderr or "").strip()[-800:])
    return ok


def sidecar_flows(binpath, fix):
    """`upload build` with --deps/--timings: the bundle transport, the per-sidecar transport the server
    falls back to when its build-info bundle kill switch is off, and the failure paths of both. The
    build is registered once; a sidecar failure never fails the run."""
    import gzip

    res = {}
    pj = os.path.join(fix, "payload.json")
    side = ["--deps", os.path.join(fix, "deps.json"), "--timings", os.path.join(fix, "timings.json"),
            "--json"]
    deps_raw = open(os.path.join(fix, "deps.json"), "rb").read()
    timings_raw = open(os.path.join(fix, "timings.json"), "rb").read()

    def cap(name):
        path = cappath(name + ".bin")
        return open(path, "rb").read() if os.path.exists(path) else None

    def outcome():
        try:
            return json.loads(STATE["last_stdout"])
        except ValueError:
            return None

    def reset(flow, mode, fail=()):
        STATE["builds_mode"][flow] = mode
        STATE["fail_puts"] = {f"{flow}__{n}" for n in fail}

    # Bundle on: the server signs the bundle AND the per-sidecar endpoints, only the bundle is used.
    f = "sidecar_bundle"
    reset(f, "bundle_and_sidecars")
    res[f] = run(binpath, f, ["upload", "build", "--payload-json", pj] + side)
    o = outcome()
    res[f + "_uses_only_the_bundle"] = (
        o is not None and o.get("build_registered") is True and o.get("build_id") == "b-e2e"
        and o.get("sidecar_failures") == []
        and cap(f + "__buildinfo") is not None
        and cap(f + "__deps") is None and cap(f + "__timings") is None
        and STATE["puts"].get(f) == 1)
    try:
        posted = json.load(open(cappath(f + "__builds_post.json")))
        res[f + "_requests_every_sidecar_endpoint"] = (
            posted.get("request_build_info_upload") is True
            and posted.get("request_dependencies_upload") is True
            and posted.get("request_timings_upload") is True)
    except Exception as e:
        print("  [FAIL] could not read the registration body:", e)
        res[f + "_requests_every_sidecar_endpoint"] = False

    # Bundle off: each sidecar is gzipped and PUT to its own endpoint as octet-stream.
    f = "sidecar_per_sidecar"
    reset(f, "bundle_off")
    res[f] = run(binpath, f, ["upload", "build", "--payload-json", pj] + side)
    o = outcome()
    try:
        bodies_ok = (gzip.decompress(cap(f + "__deps")) == deps_raw
                     and gzip.decompress(cap(f + "__timings")) == timings_raw)
    except Exception as e:
        print("  [warn] could not gunzip the per-sidecar bodies:", e)
        bodies_ok = False
    res[f + "_puts_gzipped_octet_stream"] = (
        o is not None and o.get("build_registered") is True and o.get("sidecar_failures") == []
        and bodies_ok and cap(f + "__buildinfo") is None
        and STATE["put_ctype"].get(f + "__deps") == "application/octet-stream"
        and STATE["put_ctype"].get(f + "__timings") == "application/octet-stream"
        and STATE["puts"].get(f) == 2)

    # Bundle PUT fails: the per-sidecar endpoints signed beside it take over.
    f = "sidecar_bundle_fails"
    reset(f, "bundle_and_sidecars", fail=["buildinfo"])
    res[f] = run(binpath, f, ["upload", "build", "--payload-json", pj] + side)
    o = outcome()
    try:
        fell_back = (gzip.decompress(cap(f + "__deps")) == deps_raw
                     and gzip.decompress(cap(f + "__timings")) == timings_raw)
    except Exception as e:
        print("  [warn] could not gunzip the fallback bodies:", e)
        fell_back = False
    # The bundle PUT WAS attempted (and refused) before the two per-sidecar PUTs.
    res[f + "_falls_back_to_per_sidecar"] = (
        o is not None and o.get("build_registered") is True and o.get("sidecar_failures") == []
        and fell_back and cap(f + "__buildinfo") is not None and STATE["puts"].get(f) == 3)

    # A sidecar PUT fails: the build stays registered (exit 0, id printed), the failure is reported
    # and warned about, and the other sidecar is still delivered.
    f = "sidecar_one_fails"
    reset(f, "bundle_off", fail=["deps"])
    res[f] = run(binpath, f, ["upload", "build", "--payload-json", pj] + side,
                 expect_stderr="dependencies sidecar upload failed")
    o = outcome()
    fails = (o or {}).get("sidecar_failures") or []
    try:
        timings_ok = gzip.decompress(cap(f + "__timings") or b"") == timings_raw
    except Exception as e:
        print("  [warn] could not gunzip the surviving sidecar:", e)
        timings_ok = False
    res[f + "_reports_the_failure"] = (
        o is not None and o.get("build_registered") is True and o.get("build_id") == "b-e2e"
        and [x.get("sidecar") for x in fails] == ["dependencies"]
        and bool(fails[0].get("reason"))
        and cap(f + "__deps") is not None and timings_ok)
    # Without --json the build id is the whole of stdout.
    f = "sidecar_one_fails_plain"
    reset(f, "bundle_off", fail=["deps"])
    res[f] = run(binpath, f, ["upload", "build", "--payload-json", pj, "--deps",
                              os.path.join(fix, "deps.json")])
    res[f + "_prints_the_build_id"] = STATE["last_stdout"].strip() == "b-e2e"
    for k in list(STATE["builds_mode"]):
        del STATE["builds_mode"][k]
    STATE["fail_puts"] = set()
    return res


# --- Memory regression -------------------------------------------------------------------
#
# The CLI handles artefacts and symbol files of hundreds of MB and must do it in
# bounded memory: stream, or map and look at headers, never hold a whole file (or
# two) on the heap. A regression to `fs::read` is invisible to every functional
# check, so run each large-input flow in a fresh process and bound its PEAK RSS.
#
# Inputs are ~96 MB; every flow must stay under MEM_LIMIT_MB. The budget is far above
# the streaming cost (~30-40 MB: runtime + zstd encoders) and far below any whole-file
# read (>= the input, doubled by a per-retry clone), so it is not flaky either way.
MEM_INPUT_MB = 96
MEM_LIMIT_MB = 64

_RSS_WRAPPER = (
    "import resource, subprocess, sys\n"
    "r = subprocess.run(sys.argv[1:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
    "print(r.returncode, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)\n"
)


def peak_rss_mb(argv, env):
    """(exit code, peak RSS in MB) of `argv`, measured in a throwaway wrapper process so
    RUSAGE_CHILDREN's maximum belongs to this command alone. None where RSS is unavailable."""
    if sys.platform == "win32":
        return None
    r = subprocess.run([sys.executable, "-c", _RSS_WRAPPER] + argv, capture_output=True,
                       text=True, env=env)
    try:
        rc, raw = r.stdout.split()
        raw = int(raw)
    except ValueError:
        return None
    # ru_maxrss is bytes on macOS, kilobytes on Linux.
    return int(rc), raw / (1024 * 1024 if sys.platform == "darwin" else 1024)


def _write_big(path, total_mb, block):
    with open(path, "wb") as f:
        for _ in range(total_mb):
            f.write(block())


def memory_checks(binpath, fix, results):
    if sys.platform == "win32":
        print("  [SKIP] memory checks (no RSS accounting on Windows)")
        return
    mem = os.path.join(fix, "memory")
    os.makedirs(mem, exist_ok=True)
    env = dict(os.environ, BUGSEE_APP_TOKEN=TOKEN)
    endpoint = f"http://127.0.0.1:{STATE['port']}"
    base = [binpath, "--endpoint", endpoint, "--app-token", TOKEN]
    mb = 1024 * 1024

    # Incompressible artefact (stored in the upload zip, so the PUT is ~its size).
    artefact = os.path.join(mem, "app.aab")
    _write_big(artefact, MEM_INPUT_MB, lambda: os.urandom(mb))
    payload = os.path.join(mem, "p.json")
    with open(payload, "w") as f:
        json.dump({"uuid": "mem-build", "version": "1.0"}, f)
    # A text mapping (compressible, like the real thing).
    pg = os.path.join(mem, "pg")
    os.makedirs(pg, exist_ok=True)
    line = b"com.example.pkg.ClassNameNumber -> a.b:\n    int fieldName -> a\n"
    _write_big(os.path.join(pg, "mapping.txt"), MEM_INPUT_MB, lambda: line * (mb // len(line)))
    # Native libraries: the real ELF fixture (it has a GNU build-id) padded to ~32 MB each,
    # three ABIs with distinct build-ids, in AGP's merged_native_libs layout.
    fixture = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests",
                           "fixtures", "elf", "libsymbol1.so")
    elf = open(fixture, "rb").read()
    bid = bytes.fromhex("bca64abfec40dbb631bb8f1c37414472")
    pos = elf.index(bid)
    for i, abi in enumerate(["arm64-v8a", "armeabi-v7a", "x86_64"]):
        d = os.path.join(mem, "libs", "lib", abi)
        os.makedirs(d, exist_ok=True)
        lib = bytearray(elf)
        lib[pos] ^= i + 1
        with open(os.path.join(d, "libbig.so"), "wb") as f:
            f.write(bytes(lib))
            for _ in range(MEM_INPUT_MB // 3):
                f.write(os.urandom(mb))
    # A ~64 MB source map: a small `mappings` and a large `sourcesContent`.
    maps = os.path.join(mem, "maps")
    os.makedirs(maps, exist_ok=True)
    with open(os.path.join(maps, "app.js.map"), "w") as f:
        f.write('{"version":3,"debug_id":"44444444-4444-4444-4444-444444444444",'
                '"sources":["a.ts"],"names":[],"mappings":"AAAA;","sourcesContent":["')
        chunk = "x" * mb
        for _ in range(MEM_INPUT_MB * 2 // 3):
            f.write(chunk)
        f.write('"]}')
    # `sourcemaps inject` over the same map (the bundle stays small).
    inj = os.path.join(mem, "inject")
    os.makedirs(inj, exist_ok=True)
    shutil.copy(os.path.join(maps, "app.js.map"), os.path.join(inj, "app.js.map"))
    with open(os.path.join(inj, "app.js"), "w") as f:
        f.write("console.log(1);\n")

    flows = [
        ("mem_artefact_put", base + ["upload", "build", "--payload-json", payload,
                                     "--artifact", artefact]),
        ("mem_proguard", base + ["debug-files", "upload", "--type", "proguard",
                                 "--version", "1", "--build", "1", pg]),
        ("mem_elf_directory", base + ["debug-files", "upload", "--type", "elf",
                                      "--version", "1", "--build", "1",
                                      "--uuid", "11111111-2222-3333-4444-555555555555",
                                      os.path.join(mem, "libs")]),
        ("mem_sourcemap", base + ["debug-files", "upload", "--type", "sourcemaps",
                                  "--version", "1", "--build", "1", maps]),
        ("mem_sourcemap_strip", base + ["debug-files", "upload", "--type", "sourcemaps",
                                        "--strip-sources-content", "--version", "1",
                                        "--build", "1", maps]),
        ("mem_inject", [binpath, "sourcemaps", "inject", inj]),
    ]
    for flow, argv in flows:
        STATE["flow"] = flow
        got = peak_rss_mb(argv, env)
        if got is None:
            print(f"  [SKIP] {flow} (no RSS available)")
            continue
        rc, rss = got
        ok = rc == 0 and rss < MEM_LIMIT_MB
        print(f"  [{'PASS' if ok else 'FAIL'}] {flow}: exit {rc}, peak RSS {rss:.0f} MB "
              f"(budget {MEM_LIMIT_MB} MB, input ~{MEM_INPUT_MB} MB)")
        results[flow + "_bounded_memory"] = ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, help="path to bugsee-cli[.exe]")
    ap.add_argument("--keep", action="store_true", help="keep the work directory")
    a = ap.parse_args()
    binpath = a.bin

    work = tempfile.mkdtemp(prefix="bugsee_e2e_")
    fix = os.path.join(work, "fixtures")
    STATE["cap"] = os.path.join(work, "captured")
    os.makedirs(STATE["cap"], exist_ok=True)
    make_fixtures(fix)

    port = free_port()
    STATE["port"] = port
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"bugsee-cli e2e — bin={binpath}")
    print(f"mock on 127.0.0.1:{port}, work={work}\n")

    results = {}
    v = ["--version", "1.2.3", "--build", "42"]

    STATE["flow"] = "inject"
    r = subprocess.run([binpath, "sourcemaps", "inject", os.path.join(fix, "dist")],
                       capture_output=True, text=True)
    results["sourcemaps_inject"] = (r.returncode == 0)
    print(f"  [{'PASS' if r.returncode == 0 else 'FAIL'}] sourcemaps_inject (local)")

    # A SECOND production build: `vendor` is unchanged, so the server already has
    # its map. The CSS map belongs to no bundle. Both used to abort the batch.
    r = subprocess.run([binpath, "sourcemaps", "inject", os.path.join(fix, "web")],
                       capture_output=True, text=True)
    results["sourcemaps_inject_web"] = (r.returncode == 0)
    if r.returncode != 0:
        print("    stderr:", (r.stderr or "").strip()[-800:])
    vendor_id = json.load(open(os.path.join(fix, "web", "vendor.js.map"))).get("debug_id")
    main_id = json.load(open(os.path.join(fix, "web", "main.js.map"))).get("debug_id")
    # webpack 5 `[contenthash]` rebuild after a source edit that only moved lines:
    # the stamped JS is kept byte-identical on disk, only the map is re-emitted (no
    # id). inject must re-key the bundle, or the upload dedups against the stale map.
    main_js = os.path.join(fix, "web", "main.js")
    main_map = os.path.join(fix, "web", "main.js.map")
    js_before = open(main_js).read()
    with open(main_map, "w") as f:
        json.dump({"version": 3, "sources": ["main.ts"], "names": [], "mappings": "AAKA"}, f)
    r = subprocess.run([binpath, "sourcemaps", "inject", os.path.join(fix, "web")],
                       capture_output=True, text=True)
    main_id_after = json.load(open(main_map)).get("debug_id")
    results["sourcemaps_regenerated_map_rekeys_its_stamped_bundle"] = (
        r.returncode == 0 and main_id_after not in (None, main_id)
        and f"//# debugId={main_id_after}" in open(main_js).read()
        and f"//# debugId={main_id}" not in open(main_js).read()
        and js_before != open(main_js).read())
    main_id = main_id_after
    STATE["duplicate_uuids"] = {vendor_id}
    results["sourcemaps_rebuild_with_css_and_unchanged_chunk"] = run(
        binpath, "sourcemaps_rebuild",
        ["debug-files", "upload", "--type", "sourcemaps", os.path.join(fix, "web")] + v)
    STATE["duplicate_uuids"] = set()
    try:
        posted = [json.loads(line).get("uuid")
                  for line in open(cappath("sourcemaps_rebuild__symbols_posts.jsonl"), "rb")]
        results["sourcemaps_rebuild_registers_both_chunks_and_puts_only_the_changed_one"] = (
            sorted(posted) == sorted([main_id, vendor_id])
            and STATE["puts"].get("sourcemaps_rebuild") == 1)
        if not results["sourcemaps_rebuild_registers_both_chunks_and_puts_only_the_changed_one"]:
            print(f"  [warn] posted={posted!r} puts={STATE['puts'].get('sourcemaps_rebuild')!r}")
    except Exception as e:
        print("  [warn] could not verify the rebuild flow:", e)
        results["sourcemaps_rebuild_registers_both_chunks_and_puts_only_the_changed_one"] = False
    results["sourcemaps_uninjected_bundle_map_exits_11"] = run(
        binpath, "sourcemaps_uninjected",
        ["debug-files", "upload", "--type", "sourcemaps", os.path.join(fix, "web-uninjected")] + v,
        # The ERROR must name the map: the INFO "processing source map path=…" line
        # already contains the path, so matching the bare file name proves nothing.
        expect_code=11, expect_stderr="main.js.map — nothing was uploaded")
    results["sourcemaps_uninjected_uploads_nothing"] = not os.path.exists(
        cappath("sourcemaps_uninjected__symbols_posts.jsonl"))

    # The same directory under --dry-run is the documented SAFE diagnostic, and it used to die on
    # the first un-keyed map (exit 11) — which is why the bundler plugin skips the upload step
    # entirely on a dry run. It now succeeds and names what `sourcemaps inject` would key.
    results["sourcemaps_uninjected_dry_run_succeeds"] = run(
        binpath, "sourcemaps_uninjected_dry",
        ["debug-files", "upload", "--type", "sourcemaps", "--dry-run",
         os.path.join(fix, "web-uninjected")] + v,
        expect_stderr="no debug_id")
    results["sourcemaps_dry_run_uploads_nothing"] = not os.path.exists(
        cappath("sourcemaps_uninjected_dry__symbols_posts.jsonl"))

    # --concurrency uploads several maps at once: every one of them must still be registered
    # exactly once. (The unit tests prove the overlap itself; this proves nothing is dropped.)
    results["sourcemaps_concurrent_upload"] = run(
        binpath, "sourcemaps_many",
        ["debug-files", "upload", "--type", "sourcemaps", "--concurrency", "4",
         os.path.join(fix, "web-many")] + v)
    try:
        posted = sorted(json.loads(line).get("uuid")
                        for line in open(cappath("sourcemaps_many__symbols_posts.jsonl"), "rb"))
        results["sourcemaps_concurrent_upload_registers_every_map"] = (
            posted == sorted(f"22222222-2222-2222-2222-00000000000{i}" for i in range(8))
            and STATE["puts"].get("sourcemaps_many") == 8)
        if not results["sourcemaps_concurrent_upload_registers_every_map"]:
            print(f"  [warn] posted={posted!r} puts={STATE['puts'].get('sourcemaps_many')!r}")
    except Exception as e:
        print("  [warn] could not verify the concurrent flow:", e)
        results["sourcemaps_concurrent_upload_registers_every_map"] = False

    # "The build emitted no maps" is an error by default and a no-op with --allow-empty;
    # a path that does not exist stays an error either way, so a typo is not swallowed.
    results["sourcemaps_no_maps_exits_10"] = run(
        binpath, "sourcemaps_empty",
        ["debug-files", "upload", "--type", "sourcemaps", os.path.join(fix, "web-no-maps")] + v,
        expect_code=10, expect_stderr="no .map source-map files found under")
    results["sourcemaps_allow_empty_is_success"] = run(
        binpath, "sourcemaps_empty_ok",
        ["debug-files", "upload", "--type", "sourcemaps", "--allow-empty",
         os.path.join(fix, "web-no-maps")] + v)
    results["sourcemaps_allow_empty_uploads_nothing"] = not os.path.exists(
        cappath("sourcemaps_empty_ok__symbols_posts.jsonl"))
    results["sourcemaps_allow_empty_still_fails_a_missing_path"] = run(
        binpath, "sourcemaps_missing_path",
        ["debug-files", "upload", "--type", "sourcemaps", "--allow-empty",
         os.path.join(fix, "web-does-not-exist")] + v,
        expect_code=10, expect_stderr="path does not exist")

    results["proguard"] = run(binpath, "proguard", ["debug-files", "upload", "--type", "proguard",
                                                    os.path.join(fix, "mapping.txt")] + v)
    results["sourcemaps_upload"] = run(binpath, "sourcemaps", ["debug-files", "upload", "--type", "sourcemaps",
                                       os.path.join(fix, "dist", "app.js.map")] + v)

    # --strip-sources-content: the uploaded copy must not carry the source, and the file on disk
    # must be untouched — it is the user's build output.
    sc_map = os.path.join(fix, "with-sources", "app.js.map")
    os.makedirs(os.path.dirname(sc_map), exist_ok=True)
    with open(sc_map, "w") as f:
        json.dump({"version": 3, "debug_id": "77777777-7777-7777-7777-777777777777",
                   "sources": ["app.ts"], "sourcesContent": ["const secret = 1;"],
                   "names": [], "mappings": "AAAA"}, f)
    before = open(sc_map, "rb").read()
    # `--no-zstd` for THIS flow only: the assertion below reads the uploaded zip with Python's
    # `zipfile`, which cannot decompress zstd (method 93) before Python 3.14 — the macOS runner has
    # it, ubuntu and windows do not. The flow is about `sourcesContent`, not about compression, and
    # `sourcemaps_upload` already covers the zstd path.
    results["sourcemaps_strip_sources_content"] = run(
        binpath, "sourcemaps_strip",
        ["debug-files", "upload", "--type", "sourcemaps", "--strip-sources-content", "--no-zstd",
         sc_map] + v)
    try:
        import zipfile as _zf
        uploaded = None
        for name in os.listdir(STATE["cap"]):
            if name.startswith("sourcemaps_strip__") and name.endswith(".bin"):
                with _zf.ZipFile(os.path.join(STATE["cap"], name)) as z:
                    uploaded = json.loads(z.read(z.namelist()[0]))
        results["sourcemaps_strip_uploads_no_source"] = (
            uploaded is not None
            and "sourcesContent" not in uploaded
            and uploaded.get("mappings") == "AAAA"
            and open(sc_map, "rb").read() == before)
        if not results["sourcemaps_strip_uploads_no_source"]:
            print(f"  [warn] uploaded={uploaded!r}")
    except Exception as e:
        # Not swallowed: a check that cannot run is a check that failed.
        print("  [FAIL] could not verify the strip flow:", e)
        results["sourcemaps_strip_uploads_no_source"] = False
    results["elf"] = run(binpath, "elf", ["debug-files", "upload", "--type", "elf",
                                          os.path.join(fix, "native-debug-symbols.zip"),
                                          "--uuid", "11111111-2222-3333-4444-555555555555"] + v)
    results["elf_dir"] = run(binpath, "elf_dir", ["debug-files", "upload", "--type", "elf",
                                                  os.path.join(fix, "native_libs"),
                                                  "--uuid", "11111111-2222-3333-4444-555555555555"] + v)
    try:
        posted = json.load(open(cappath("elf_dir__symbols_post.json")))
        ok = (posted.get("uuid") == "bca64abfec40dbb631bb8f1c37414472"
              and STATE["puts"].get("elf_dir") == 1)
    except Exception as e:
        print("  [FAIL] could not verify the elf_dir flow:", e)
        ok = False
    results["elf_dir_keyed_by_build_id"] = ok
    results["pdb"] = run(binpath, "pdb", ["debug-files", "upload", "--type", "pdb",
                                          os.path.join(fix, "target", "release")] + v)
    if os.path.isdir(os.path.join(fix, "App.dSYM")):
        results["dsym"] = run(binpath, "dsym", ["debug-files", "upload", "--type", "dsym",
                                                os.path.join(fix, "App.dSYM")] + v)
    else:
        print("  [SKIP] dsym (no Apple toolchain on this host)")

    # --type rust: point at a Cargo profile dir, upload whatever it produced.
    results["rust"] = run(binpath, "rust", ["debug-files", "upload", "--type", "rust",
                                            os.path.join(fix, "rust_target", "release")] + v)
    # A stock release build has nothing uploadable — exit 10 (InputNotFound),
    # substantive, so an integrator does not silently fall back.
    results["rust_no_symbols_exits_10"] = run(
        binpath, "rust_bare", ["debug-files", "upload", "--type", "rust",
                               os.path.join(fix, "rust_bare", "release")] + v,
        expect_code=10)
    macdir = os.path.join(fix, "rust_mac", "release")
    if os.path.isdir(macdir):
        results["rust_symlinked_dsym"] = run(
            binpath, "rust_mac", ["debug-files", "upload", "--type", "rust", macdir] + v)
    else:
        print("  [SKIP] rust_symlinked_dsym (no Apple toolchain on this host)")

    pj = os.path.join(fix, "payload.json")
    results["build_single"] = run(binpath, "build_single", ["upload", "build", "--payload-json", pj,
                                  "--artifact", os.path.join(fix, "app.aab"),
                                  "--mapping", os.path.join(fix, "mapping.txt")])
    results["build_chunked"] = run(binpath, "build_chunked", ["upload", "build", "--payload-json", pj,
                                   "--artifact", os.path.join(fix, "app.aab"), "--chunked"])
    # No --artifact: the build is REGISTERED and no bytes move. This is the normal case on every
    # platform that has not opted into size analysis, and the only one a web build can express.
    results["build_register_only"] = run(
        binpath, "build_register_only", ["upload", "build", "--payload-json", pj])
    results["build_info"] = run(binpath, "build_info", ["upload", "build-info", "--payload-json", pj,
                                "--deps", os.path.join(fix, "deps.json"),
                                "--timings", os.path.join(fix, "timings.json")])

    # reassemble chunked artefact from captured chunks → sanity it is a zip
    co = cappath("build_chunked__chunk_order.json")
    if os.path.exists(co):
        order = json.load(open(co))
        blob = b"".join(open(cappath(f"build_chunked__chunk_{h}.bin"), "rb").read() for h in order)
        results["chunked_reassembly_is_zip"] = blob[:2] == b"PK"

    # spot-check a couple of captured wire bodies
    try:
        post = json.load(open(cappath("sourcemaps__symbols_post.json")))
        embedded = json.load(open(os.path.join(fix, "dist", "app.js.map"))).get("debug_id")
        results["sourcemap_keyed_by_debug_id"] = (post.get("uuid") == embedded and embedded is not None)
    except Exception as e:
        print("  [warn] could not verify sourcemap key:", e)
        results["sourcemap_keyed_by_debug_id"] = False
    try:
        # The upload key must be the PDB's own debug id (GUID + age) — the
        # identity a crashing Windows module reports — not the PE code id.
        post = json.load(open(cappath("pdb__symbols_post.json")))
        results["pdb_keyed_by_debug_id"] = (post.get("uuid") == PDB_DEBUG_ID)
        if not results["pdb_keyed_by_debug_id"]:
            print(f"  [warn] pdb uuid was {post.get('uuid')!r}, expected {PDB_DEBUG_ID!r}")
    except Exception as e:
        print("  [warn] could not verify pdb key:", e)
        results["pdb_keyed_by_debug_id"] = False
    try:
        # --type rust must key the upload by the artifact's own identity, and
        # must have registered the PROFILE-ROOT symbol — not the different one
        # planted in deps/, which proves Cargo intermediates are skipped.
        post = json.load(open(cappath("rust__symbols_post.json")))
        results["rust_keyed_by_root_artifact"] = (post.get("uuid") == PDB_DEBUG_ID)
        if not results["rust_keyed_by_root_artifact"]:
            print(f"  [warn] rust uuid was {post.get('uuid')!r}, expected {PDB_DEBUG_ID!r}")
    except Exception as e:
        print("  [warn] could not verify rust key:", e)
        results["rust_keyed_by_root_artifact"] = False
    try:
        bp = json.load(open(cappath("build_single__builds_post.json")))
        results["build_requests_artifact_upload"] = (bp.get("request_artifact_upload") is True)
    except Exception:
        results["build_requests_artifact_upload"] = False
    try:
        rp = json.load(open(cappath("build_register_only__builds_post.json")))
        # Registered, with the producer's payload intact, and asking for no artefact upload…
        registered = (rp.get("request_artifact_upload") is False and rp.get("uuid") == bp.get("uuid"))
        # …and no artefact PUT happened at all. `puts` counts artefact/symbol PUTs per flow.
        results["build_register_only_ships_no_bytes"] = (
            registered and STATE["puts"].get("build_register_only", 0) == 0)
        if not results["build_register_only_ships_no_bytes"]:
            print(f"  [FAIL] register-only payload={rp!r} puts={STATE['puts'].get('build_register_only')!r}")
    except Exception as e:
        print("  [FAIL] could not verify the register-only build:", e)
        results["build_register_only_ships_no_bytes"] = False

    results.update(sidecar_flows(binpath, fix))

    print("\n=== MEMORY ===")
    memory_checks(binpath, fix, results)

    srv.shutdown()
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)

    print("\n=== RESULTS ===")
    allok = True
    for k, ok in results.items():
        print(f"  {'PASS' if ok else 'FAIL'}  {k}")
        allok = allok and ok
    print("\nOVERALL:", "ALL PASS" if allok else "FAILURES PRESENT")
    return 0 if allok else 1


if __name__ == "__main__":
    sys.exit(main())
