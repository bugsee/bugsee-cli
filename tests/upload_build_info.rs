//! Integration tests for `bugsee-cli upload build-info`.
//!
//! These run the COMPILED binary (via assert_cmd) and pin the exit-code
//! contract integrators depend on, plus one end-to-end happy path against an
//! in-process wiremock server. Fine-grained wire-shape assertions (ZIP entry
//! names, zstd method, registration body) live in the `build_info` module's
//! unit tests; here we prove the binary surface behaves.

use std::io::Read;
use std::path::Path;

use assert_cmd::Command;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zip::ZipArchive;

fn cli() -> Command {
    let mut c = Command::cargo_bin("bugsee-cli").expect("compiled bugsee-cli binary");
    // Don't let a developer's shell env leak the endpoint / token into tests.
    c.env_remove("BUGSEE_ENDPOINT")
        .env_remove("BUGSEE_APP_TOKEN");
    c
}

fn write(dir: &Path, name: &str, content: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn dry_run_writes_bundle_and_exits_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let deps = write(tmp.path(), "dependencies.json", r#"{"deps":["a"]}"#);
    let timings = write(tmp.path(), "timings.json", r#"{"total_ms":7}"#);
    let out = tmp.path().join("bundle.zip");
    let out_s = out.to_string_lossy().into_owned();

    cli()
        .args([
            "upload",
            "build-info",
            "--deps",
            &deps,
            "--timings",
            &timings,
            "--dry-run",
            "--out",
            &out_s,
        ])
        .assert()
        .success();

    // The written bundle contains exactly the two sidecars.
    let mut archive = ZipArchive::new(std::fs::File::open(&out).unwrap()).unwrap();
    let names: Vec<String> = (0..archive.len())
        .map(|i| archive.by_index(i).unwrap().name().unwrap().to_string())
        .collect();
    assert_eq!(names, vec!["dependencies.json", "timings.json"]);
    let mut got = String::new();
    archive
        .by_name("timings.json")
        .unwrap()
        .read_to_string(&mut got)
        .unwrap();
    assert_eq!(got, r#"{"total_ms":7}"#);
}

#[test]
fn nothing_to_upload_is_config_error_exit_20() {
    cli()
        .args(["upload", "build-info"])
        .assert()
        .failure()
        .code(20);
}

#[test]
fn missing_source_file_is_input_not_found_exit_10() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("does-not-exist.json");
    cli()
        .args([
            "upload",
            "build-info",
            "--deps",
            &missing.to_string_lossy(),
            "--dry-run",
            "--out",
            &tmp.path().join("o.zip").to_string_lossy(),
        ])
        .assert()
        .failure()
        .code(10);
}

#[test]
fn out_without_dry_run_is_config_error_exit_20() {
    let tmp = tempfile::tempdir().unwrap();
    let deps = write(tmp.path(), "dependencies.json", "{}");
    cli()
        .args([
            "upload",
            "build-info",
            "--deps",
            &deps,
            "--out",
            &tmp.path().join("o.zip").to_string_lossy(),
        ])
        .assert()
        .failure()
        .code(20);
}

#[test]
fn below_floor_zstd_level_is_config_error_exit_20() {
    let tmp = tempfile::tempdir().unwrap();
    let deps = write(tmp.path(), "dependencies.json", "{}");
    cli()
        .args([
            "upload",
            "build-info",
            "--deps",
            &deps,
            "--zstd-level",
            "3",
            "--dry-run",
            "--out",
            &tmp.path().join("o.zip").to_string_lossy(),
        ])
        .assert()
        .failure()
        .code(20);
}

#[test]
fn malformed_sidecar_spec_is_config_error_exit_20() {
    let tmp = tempfile::tempdir().unwrap();
    cli()
        .args([
            "upload",
            "build-info",
            "--sidecar",
            "no-equals-sign",
            "--dry-run",
        ])
        .assert()
        .failure()
        .code(20);
    let _ = tmp; // keep tempdir alive for symmetry; nothing written
}

#[test]
fn duplicate_bundle_entry_name_is_config_error_exit_20() {
    // --deps packs an implicit `dependencies.json` entry; a --sidecar that
    // reuses that name collides. The worker keys per-asset processing on the
    // entry name, so the CLI must reject the collision (exit 20) rather than
    // silently drop one sidecar. --dry-run proves the guard fires before any
    // network I/O.
    let tmp = tempfile::tempdir().unwrap();
    let deps = write(tmp.path(), "dependencies.json", r#"{"deps":["a"]}"#);
    let dup = write(tmp.path(), "other.json", r#"{"deps":["b"]}"#);
    let sidecar = format!("dependencies.json={dup}");
    cli()
        .args([
            "upload",
            "build-info",
            "--deps",
            &deps,
            "--sidecar",
            &sidecar,
            "--dry-run",
            "--out",
            &tmp.path().join("o.zip").to_string_lossy(),
        ])
        .assert()
        .failure()
        .code(20);
}

#[test]
fn help_lists_build_info_subcommand() {
    cli()
        .args(["upload", "--help"])
        .assert()
        .success()
        .stdout(predicates::str::contains("build-info"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_happy_path_against_mock_server() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let deps = write(tmp.path(), "dependencies.json", r#"{"deps":[]}"#);
    let payload = write(
        tmp.path(),
        "payload.json",
        r#"{"version":"1.0","build":"1"}"#,
    );

    let put_url = format!("{}/bundle-put", server.uri());
    Mock::given(method("POST"))
        .and(wm_path("/v2/apps/TKN/builds"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ok": true,
            "result": { "build_info_upload_endpoint": put_url }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(wm_path("/bundle-put"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    let endpoint = server.uri();
    // assert_cmd is blocking; run it off the async runtime so the mock server
    // keeps serving while the subprocess talks to it.
    let result = tokio::task::spawn_blocking(move || {
        cli()
            .args([
                "--endpoint",
                &endpoint,
                "--app-token",
                "TKN",
                "upload",
                "build-info",
                "--payload-json",
                &payload,
                "--deps",
                &deps,
            ])
            .assert()
            .success();
    })
    .await;
    result.unwrap();
    // server drops here → wiremock verifies the .expect(1) counts were met.
}

/// `upload build --json`: a registered build whose sidecar PUT failed is distinguishable from a
/// failed registration -- exit 0, `build_registered: true`, the failure listed -- so a caller never
/// has to parse stderr or retry (a second registration POST can double-register).
#[tokio::test(flavor = "multi_thread")]
async fn upload_build_json_reports_registered_build_with_a_failed_sidecar() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ok": true,
            "result": {
                "build_id": "b-json",
                "timings_upload_endpoint": format!("{}/t", server.uri())
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(wm_path("/t"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let payload = write(tmp.path(), "p.json", r#"{"uuid":"abc"}"#);
    let timings = write(tmp.path(), "t.json", "{}");
    let uri = server.uri();
    let out = tokio::task::spawn_blocking(move || {
        cli()
            .env("RUST_LOG", "bugsee_cli=info")
            .args([
                "--app-token",
                "TKN",
                "--endpoint",
                &uri,
                "upload",
                "build",
                "--payload-json",
                &payload,
                "--timings",
                &timings,
                "--json",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(out.status.success(), "exit 0: {:?}", out);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("build registered build_id="),
        "the stderr line older callers grep for stays"
    );
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is one JSON object");
    assert_eq!(v["build_registered"], true);
    assert_eq!(v["build_id"], "b-json");
    assert_eq!(v["sidecar_failures"].as_array().unwrap().len(), 1);
    assert_eq!(v["sidecar_failures"][0]["sidecar"], "timings");
    assert!(!v["sidecar_failures"][0]["reason"]
        .as_str()
        .unwrap()
        .is_empty());
    assert_eq!(v["dry_run"], false);
}

fn upload_build_json(uri: String, payload: String, artifact: String) -> std::process::Output {
    cli()
        .args([
            "--app-token",
            "TKN",
            "--endpoint",
            &uri,
            "upload",
            "build",
            "--payload-json",
            &payload,
            "--artifact",
            &artifact,
            "--json",
        ])
        .output()
        .unwrap()
}

/// `upload build --json`: the artefact PUT fails AFTER the registration succeeded. stdout still
/// carries the JSON object (`build_registered: true`, the id, an `error`) and the exit stays non-zero,
/// so the caller can tell this from a build that never registered.
#[tokio::test(flavor = "multi_thread")]
async fn upload_build_json_prints_the_object_when_the_artefact_put_fails_after_registration() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ok": true,
            "result": { "build_id": "b-put", "endpoint": format!("{}/art", server.uri()) }
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(wm_path("/art"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let payload = write(tmp.path(), "p.json", r#"{"uuid":"abc"}"#);
    let artifact = write(tmp.path(), "app.apk", "bytes");
    let uri = server.uri();
    let out = tokio::task::spawn_blocking(move || upload_build_json(uri, payload, artifact))
        .await
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(30),
        "the artefact is the primary payload: {out:?}"
    );
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is one JSON object");
    assert_eq!(v["build_registered"], true);
    assert_eq!(v["build_id"], "b-put");
    assert_eq!(v["dry_run"], false);
    assert_eq!(v["sidecar_failures"], serde_json::json!([]));
    let err = v["error"].as_str().expect("an error field");
    assert!(err.contains("403"), "{err}");
}

/// A registration that never succeeded prints nothing on stdout, even with `--json`.
#[tokio::test(flavor = "multi_thread")]
async fn upload_build_json_prints_nothing_when_registration_fails() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let payload = write(tmp.path(), "p.json", r#"{"uuid":"abc"}"#);
    let artifact = write(tmp.path(), "app.apk", "bytes");
    let uri = server.uri();
    let out = tokio::task::spawn_blocking(move || upload_build_json(uri, payload, artifact))
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(30), "{out:?}");
    assert!(
        out.stdout.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// A realistic S3 `SignatureDoesNotMatch` body echoes the presigned query and signing inputs. None of
/// it may reach stdout (the `--json` error) or stderr.
#[tokio::test(flavor = "multi_thread")]
async fn upload_build_json_never_echoes_credentials_from_a_storage_error_body() {
    let body = "<?xml version=\"1.0\"?><Error><Code>SignatureDoesNotMatch</Code>\
<Message>The request signature we calculated does not match the signature you provided.</Message>\
<AWSAccessKeyId>ASIAEXAMPLEKEYID123</AWSAccessKeyId>\
<StringToSign>AWS4-HMAC-SHA256 abc123stringtosign</StringToSign>\
<SignatureProvided>deadbeefsignature</SignatureProvided>\
<CanonicalRequest>PUT /k X-Amz-Credential=ASIAEXAMPLEKEYID123&amp;X-Amz-Security-Token=SECRETTOKENVALUE\
&amp;X-Amz-Signature=deadbeefsignature</CanonicalRequest></Error>";
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ok": true,
            "result": { "build_id": "b-sig", "endpoint": format!("{}/art", server.uri()) }
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(wm_path("/art"))
        .respond_with(ResponseTemplate::new(403).set_body_string(body))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let payload = write(tmp.path(), "p.json", r#"{"uuid":"abc"}"#);
    let artifact = write(tmp.path(), "app.apk", "bytes");
    let uri = server.uri();
    let out = tokio::task::spawn_blocking(move || {
        cli()
            .env("RUST_LOG", "bugsee_cli=debug")
            .args([
                "--app-token",
                "TKN",
                "--endpoint",
                &uri,
                "upload",
                "build",
                "--payload-json",
                &payload,
                "--artifact",
                &artifact,
                "--json",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(30), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let err = v["error"].as_str().unwrap();
    assert!(
        err.contains("403") && err.contains("SignatureDoesNotMatch"),
        "{err}"
    );
    for leak in [
        "ASIAEXAMPLE",
        "SECRETTOKEN",
        "deadbeef",
        "X-Amz",
        "abc123stringtosign",
    ] {
        assert!(!stdout.contains(leak), "{leak} leaked to stdout: {stdout}");
        assert!(!stderr.contains(leak), "{leak} leaked to stderr: {stderr}");
    }
}

/// Registration succeeds but signs no artefact `endpoint`: still a post-registration failure, so the
/// `--json` object (with the build id) is printed and the exit is non-zero.
#[tokio::test(flavor = "multi_thread")]
async fn upload_build_json_prints_the_object_when_registration_signs_no_artefact_endpoint() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ok": true, "result": { "build_id": "b-noep" }
        })))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let payload = write(tmp.path(), "p.json", r#"{"uuid":"abc"}"#);
    let artifact = write(tmp.path(), "app.apk", "bytes");
    let uri = server.uri();
    let out = tokio::task::spawn_blocking(move || upload_build_json(uri, payload, artifact))
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(30), "{out:?}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one JSON object");
    assert_eq!(v["build_registered"], true);
    assert_eq!(v["build_id"], "b-noep");
    assert!(v["error"].as_str().unwrap().contains("no artefact"), "{v}");
}

/// A failed registration whose answer is a proxy page echoing the request URL: the app token must not
/// reach stdout (`--json`) or stderr, at the most verbose log level included.
#[tokio::test(flavor = "multi_thread")]
async fn an_echoing_registration_error_page_never_leaks_the_app_token() {
    const TOKEN: &str = "7f3a9c1e-55b2-4d0e-9a41-0c8e2b6d1f37";
    struct Echo;
    impl wiremock::Respond for Echo {
        fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
            ResponseTemplate::new(502).set_body_string(format!(
                "<html><body>proxy error for {} (Authorization: Bearer {TOKEN})</body></html>",
                req.url
            ))
        }
    }
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(Echo)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let payload = write(tmp.path(), "p.json", r#"{"uuid":"abc"}"#);
    let artifact = write(tmp.path(), "app.apk", "bytes");
    let uri = server.uri();
    let out = tokio::task::spawn_blocking(move || {
        cli()
            .env("RUST_LOG", "trace")
            .args([
                "--app-token",
                TOKEN,
                "--endpoint",
                &uri,
                "upload",
                "build",
                "--payload-json",
                &payload,
                "--artifact",
                &artifact,
                "--json",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(30), "{out:?}");
    assert!(
        out.stdout.is_empty(),
        "a failure before registration prints no JSON: {out:?}"
    );
    let all = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!all.contains(TOKEN), "app token leaked: {all}");
    assert!(all.contains("502"), "the status is still reported: {all}");
}

/// Mock a chunked run up to (and including) the chunk PUT: options, check (one missing chunk) and
/// the chunk PUT answering `put_status`. The caller mounts the final `/builds/chunked` answer.
async fn mount_chunked_prelude(server: &MockServer, put_status: u16) {
    Mock::given(method("GET"))
        .and(wm_path("/v2/apps/TKN/builds/chunk-options"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "result": { "chunk_size": 1048576, "max_chunks": 100 }
        })))
        .mount(server)
        .await;
    // Every distinct sha1 is "missing" and uploads to /c, whatever the (zip) content hashes to.
    struct Check(String);
    impl wiremock::Respond for Check {
        fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let list = body["sha1_list"].as_array().unwrap().clone();
            let urls: serde_json::Map<String, serde_json::Value> = list
                .iter()
                .map(|h| {
                    (
                        h.as_str().unwrap().to_string(),
                        format!("{}/c", self.0).into(),
                    )
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": { "missing": list, "upload_urls": urls }
            }))
        }
    }
    Mock::given(method("POST"))
        .and(wm_path("/v2/apps/TKN/builds/chunks/check"))
        .respond_with(Check(server.uri()))
        .mount(server)
        .await;
    Mock::given(method("PUT"))
        .and(wm_path("/c"))
        .respond_with(ResponseTemplate::new(put_status))
        .mount(server)
        .await;
}

fn upload_build_chunked_json(
    uri: String,
    payload: String,
    artifact: String,
) -> std::process::Output {
    cli()
        .env("RUST_LOG", "trace")
        .args([
            "--app-token",
            "TKN",
            "--endpoint",
            &uri,
            "upload",
            "build",
            "--payload-json",
            &payload,
            "--artifact",
            &artifact,
            "--chunked",
            "--json",
        ])
        .output()
        .unwrap()
}

/// `--chunked --json`: the final submit answers 2xx but its body is unusable (not JSON, empty, no
/// `build_id`). The server may have created the build, so stdout carries the same object as the
/// single-PUT path -- `build_registered: true`, `build_id: null`, an `error` -- and the exit stays
/// non-zero. A proxy page echoing the app token never reaches stdout or stderr.
#[tokio::test(flavor = "multi_thread")]
async fn chunked_json_prints_the_object_when_the_submit_2xx_body_is_unusable() {
    let bodies: [(u16, &str); 4] = [
        (200, "<html>welcome TKN api_key=zzzzzzzzzz</html>"),
        (200, ""),
        (200, r#"{"ok":true,"result":{}}"#),
        (204, ""),
    ];
    for (status, body) in bodies {
        let server = MockServer::start().await;
        mount_chunked_prelude(&server, 200).await;
        Mock::given(method("POST"))
            .and(wm_path("/v2/apps/TKN/builds/chunked"))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .mount(&server)
            .await;
        let tmp = tempfile::tempdir().unwrap();
        let payload = write(tmp.path(), "p.json", r#"{"uuid":"abc"}"#);
        let artifact = write(tmp.path(), "app.apk", "bytes");
        let uri = server.uri();
        let out =
            tokio::task::spawn_blocking(move || upload_build_chunked_json(uri, payload, artifact))
                .await
                .unwrap();
        assert_eq!(out.status.code(), Some(30), "{status} {body:?}: {out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let v: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("stdout is one JSON object ({e}): {stdout:?}"));
        assert_eq!(v["build_registered"], true, "{v}");
        assert!(v["build_id"].is_null(), "{v}");
        assert_eq!(v["dry_run"], false);
        assert_eq!(v["sidecar_failures"], serde_json::json!([]));
        assert!(!v["error"].as_str().unwrap().is_empty(), "{v}");
        let all = format!("{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
        assert!(!all.contains("zzzzzzzzzz"), "credential leaked: {all}");
    }
}

/// An error reported in-band (HTTP 200, `ok:false`) registered nothing, on BOTH transports: stdout
/// stays empty (no `build_registered:true` that would tell the caller not to retry), an
/// `ApplicationNotFoundError` is a rejected token (exit 21), any other type exits 30 with its
/// type and message on stderr, redacted.
#[tokio::test(flavor = "multi_thread")]
async fn an_in_band_rejection_registers_nothing_on_either_transport() {
    let cases: [(serde_json::Value, i32, &str); 4] = [
        (
            serde_json::json!({"ok": false, "error": {"type": "ApplicationNotFoundError"}}),
            21,
            "rejected",
        ),
        (
            serde_json::json!({"ok": false, "error": {"type": "QuotaError", "message": "over quota api_key=zzzzzzzzzz TKN"}}),
            30,
            "QuotaError",
        ),
        (
            serde_json::json!({"ok": false, "result": {"error": {"type": "QuotaError"}}}),
            30,
            "QuotaError",
        ),
        (serde_json::json!({"ok": false}), 30, "ok=false"),
    ];
    // (chunked, with --artifact, --json): register-only and plain mode answer the same.
    for (chunked, with_artifact, json) in [
        (true, true, true),
        (false, true, true),
        (false, false, true),
        (false, true, false),
    ] {
        for (body, code, needle) in &cases {
            let server = MockServer::start().await;
            let route = if chunked {
                mount_chunked_prelude(&server, 200).await;
                "/v2/apps/TKN/builds/chunked"
            } else {
                "/v2/apps/TKN/builds"
            };
            Mock::given(method("POST"))
                .and(wm_path(route))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
            let tmp = tempfile::tempdir().unwrap();
            let payload = write(tmp.path(), "p.json", r#"{"uuid":"abc"}"#);
            let artifact = write(tmp.path(), "app.apk", "bytes");
            let uri = server.uri();
            let out = tokio::task::spawn_blocking(move || {
                let mut args = vec![
                    "--app-token",
                    "TKN",
                    "--endpoint",
                    &uri,
                    "upload",
                    "build",
                    "--payload-json",
                    &payload,
                ];
                if with_artifact {
                    args.extend(["--artifact", &artifact]);
                }
                if json {
                    args.push("--json");
                }
                if chunked {
                    args.push("--chunked");
                }
                cli().env("RUST_LOG", "trace").args(args).output().unwrap()
            })
            .await
            .unwrap();
            let label = format!("chunked={chunked} artifact={with_artifact} json={json} {body}");
            assert_eq!(out.status.code(), Some(*code), "{label}: {out:?}");
            assert!(out.stdout.is_empty(), "{label}: {:?}", out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains(needle), "{label}: {stderr}");
            assert!(!stderr.contains("zzzzzzzzzz"), "{label}: leaked: {stderr}");
            assert!(!stderr.contains("TKN"), "{label}: token leaked: {stderr}");
        }
    }
}

/// The single-PUT registration follows the same rule as the chunked submit for a 2xx whose body is
/// unusable: the build may exist, so `--json` says `build_registered:true` (do not retry), also for
/// register-only; plain mode keeps stdout empty. A proxy page echoing the token never leaks.
#[tokio::test(flavor = "multi_thread")]
async fn single_put_reports_registered_when_the_2xx_body_is_unusable() {
    for (with_artifact, json) in [(true, true), (false, true), (true, false)] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(wm_path("/v2/apps/TKN/builds"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<html>welcome TKN api_key=zzzzzzzzzz</html>"),
            )
            .mount(&server)
            .await;
        let tmp = tempfile::tempdir().unwrap();
        let payload = write(tmp.path(), "p.json", r#"{"uuid":"abc"}"#);
        let artifact = write(tmp.path(), "app.apk", "bytes");
        let uri = server.uri();
        let out = tokio::task::spawn_blocking(move || {
            let mut args = vec![
                "--app-token",
                "TKN",
                "--endpoint",
                &uri,
                "upload",
                "build",
                "--payload-json",
                &payload,
            ];
            if with_artifact {
                args.extend(["--artifact", &artifact]);
            }
            if json {
                args.push("--json");
            }
            cli().env("RUST_LOG", "trace").args(args).output().unwrap()
        })
        .await
        .unwrap();
        let label = format!("artifact={with_artifact} json={json}: {out:?}");
        assert_eq!(out.status.code(), Some(30), "{label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        if json {
            let v: serde_json::Value = serde_json::from_str(&stdout).expect(&label);
            assert_eq!(v["build_registered"], true, "{label}");
            assert!(v["build_id"].is_null(), "{label}");
        } else {
            assert!(stdout.is_empty(), "{label}");
        }
        let all = format!("{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
        assert!(!all.contains("zzzzzzzzzz"), "credential leaked: {all}");
    }
}

/// A usable submit answer is unchanged: the success object, id present, no `error`.
#[tokio::test(flavor = "multi_thread")]
async fn chunked_json_success_object_is_unchanged() {
    let server = MockServer::start().await;
    mount_chunked_prelude(&server, 200).await;
    Mock::given(method("POST"))
        .and(wm_path("/v2/apps/TKN/builds/chunked"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ok": true, "result": { "build_id": "b-ch" }
        })))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let payload = write(tmp.path(), "p.json", r#"{"uuid":"abc"}"#);
    let artifact = write(tmp.path(), "app.apk", "bytes");
    let uri = server.uri();
    let out =
        tokio::task::spawn_blocking(move || upload_build_chunked_json(uri, payload, artifact))
            .await
            .unwrap();
    assert!(out.status.success(), "{out:?}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["build_registered"], true);
    assert_eq!(v["build_id"], "b-ch");
    assert!(v.get("error").is_none(), "{v}");
}

/// `--chunked --json`: a chunk PUT fails. The submit (which registers) never ran, so nothing was
/// registered and stdout stays empty, exit non-zero -- also when the submit itself is refused (non-2xx).
#[tokio::test(flavor = "multi_thread")]
async fn chunked_json_prints_nothing_when_a_chunk_put_or_the_submit_fails() {
    for (put_status, submit_status) in [(403u16, 200u16), (200, 502)] {
        let server = MockServer::start().await;
        mount_chunked_prelude(&server, put_status).await;
        Mock::given(method("POST"))
            .and(wm_path("/v2/apps/TKN/builds/chunked"))
            .respond_with(
                ResponseTemplate::new(submit_status).set_body_json(serde_json::json!({
                    "result": { "build_id": "never" }
                })),
            )
            .expect(if put_status == 200 { 1 } else { 0 })
            .mount(&server)
            .await;
        let tmp = tempfile::tempdir().unwrap();
        let payload = write(tmp.path(), "p.json", r#"{"uuid":"abc"}"#);
        let artifact = write(tmp.path(), "app.apk", "bytes");
        let uri = server.uri();
        let out =
            tokio::task::spawn_blocking(move || upload_build_chunked_json(uri, payload, artifact))
                .await
                .unwrap();
        assert_eq!(out.status.code(), Some(30), "{out:?}");
        assert!(
            out.stdout.is_empty(),
            "put {put_status} submit {submit_status}: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}
