//! Integration tests for `bugsee-cli build baseline` / `build size-check`
//! (bugsee/bugsee-cli#121).
//!
//! They drive the COMPILED binary against an in-process wiremock server and pin
//! what an integrator (the JS bundler plugin first) depends on: the stdout JSON
//! verdict, the exit-code contract, `exclude_uuid` on the wire, and that the
//! shared HTTP stack honours the proxy environment variables.

mod common;

use serde_json::{json, Value};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BASELINE_PATH: &str = "/v2/apps/TKN/builds/baseline";

fn baseline_response(size: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "ok": true,
        "result": { "build": { "artifact_size": size, "version": "1.2.3", "build": "45" } }
    }))
}

/// Run `bugsee-cli build <args>` off the async runtime (assert_cmd blocks) and
/// return `(exit code, stdout JSON or Null, stderr)`.
async fn run(server_uri: &str, args: &[&str], envs: &[(&str, &str)]) -> (i32, Value, String) {
    let uri = server_uri.to_string();
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let envs: Vec<(String, String)> = envs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let mut cmd = common::cli();
        cmd.args(["--endpoint", &uri, "--app-token", "TKN", "build"])
            .args(&args);
        for (k, v) in &envs {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("run bugsee-cli");
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        (
            out.status.code().expect("exit code"),
            // Empty stdout is `Null`; anything else MUST be valid JSON (a stray
            // diagnostic or a literal `null` must not pass as "empty").
            if stdout.is_empty() {
                Value::Null
            } else if stdout.trim() == "null" {
                panic!("stdout is a literal null, not empty: {stdout:?}")
            } else {
                serde_json::from_str(&stdout)
                    .unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {stdout:?}"))
            },
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    })
    .await
    .unwrap()
}

const CHECK: &[&str] = &[
    "size-check",
    "--package-id",
    "com.example.web",
    "--format",
    "js",
    "--build-configuration",
    "production",
    "--json",
];

fn check_with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut v: Vec<&str> = CHECK.to_vec();
    v.extend_from_slice(extra);
    v
}

async fn baseline_server(size: u64) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(BASELINE_PATH))
        .and(query_param("package_id", "com.example.web"))
        .and(query_param("format", "js"))
        .and(query_param("build_configuration", "production"))
        .respond_with(baseline_response(json!(size)))
        .mount(&server)
        .await;
    server
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pass_reports_numbers_and_exits_zero() {
    let server = baseline_server(1000).await;
    let (code, json, stderr) = run(
        &server.uri(),
        &check_with(&["--artifact-size", "1050", "--fail-pct", "10"]),
        &[],
    )
    .await;
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(json["verdict"], "pass");
    assert_eq!(json["reason"], Value::Null);
    assert_eq!(json["artifact_size"], 1050);
    assert_eq!(json["delta_bytes"], 50);
    assert_eq!(json["delta_pct"], 5.0);
    assert_eq!(json["triggered_by"], Value::Null);
    assert_eq!(
        json["baseline"],
        json!({ "artifact_size": 1000, "version": "1.2.3", "build": "45" })
    );
    assert_eq!(json["thresholds"]["fail_pct"], 10.0);
    assert_eq!(json["thresholds"]["warning_pct"], Value::Null);
    assert!(
        stderr.contains("Bugsee size check: 1000 B → 1.0 KB"),
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_resolution_pct_is_rejected_as_a_flag_and_ignored_as_an_env_var() {
    let server = baseline_server(1000).await;
    for flag in ["--fail-pct", "--warning-pct"] {
        // 1e-999 underflows f64 to 0.0 but is not a zero.
        for v in ["1e-13", "1e-999"] {
            let (code, _, stderr) = run(
                &server.uri(),
                &check_with(&["--artifact-size", "1001", flag, v]),
                &[],
            )
            .await;
            assert_eq!(code, 20, "{flag} {v}: {stderr}");
            assert!(stderr.contains(flag), "{stderr}");
        }
    }
    // An underflowing env value warns; a genuine zero disables silently.
    let (code, _, stderr) = run(
        &server.uri(),
        &check_with(&["--artifact-size", "1001"]),
        &[("BUGSEE_SIZE_CHECK_FAIL_PCT", "1e-999")],
    )
    .await;
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.contains("below the minimum"), "{stderr}");
    let (code, _, stderr) = run(
        &server.uri(),
        &check_with(&["--artifact-size", "1001"]),
        &[("BUGSEE_SIZE_CHECK_FAIL_PCT", "0e-999")],
    )
    .await;
    assert_eq!(code, 0, "{stderr}");
    assert!(!stderr.contains("below the minimum"), "{stderr}");
    // The same value in the environment turns the gate off, loudly: growth does not fail.
    let (code, _, stderr) = run(
        &server.uri(),
        &check_with(&["--artifact-size", "1001"]),
        &[("BUGSEE_SIZE_CHECK_FAIL_PCT", "1e-13")],
    )
    .await;
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.contains("below the minimum"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warn_exits_zero_with_a_warning_line() {
    let server = baseline_server(1000).await;
    let (code, json, stderr) = run(
        &server.uri(),
        &check_with(&[
            "--artifact-size",
            "1100",
            "--warning-pct",
            "5",
            "--fail-pct",
            "50",
        ]),
        &[],
    )
    .await;
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(json["verdict"], "warn");
    assert_eq!(json["triggered_by"], "warning threshold 5%");
    assert!(stderr.starts_with("warning: "), "{stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_exits_forty_and_still_prints_the_json() {
    let server = baseline_server(1000).await;
    // Thresholds from the documented env vars; +10% reaches the inclusive gate.
    let (code, json, stderr) = run(
        &server.uri(),
        &check_with(&["--artifact-size", "1100"]),
        &[("BUGSEE_SIZE_CHECK_FAIL_PCT", "10")],
    )
    .await;
    assert_eq!(code, 40, "{stderr}");
    assert_eq!(json["verdict"], "fail");
    assert_eq!(json["triggered_by"], "fail threshold 10%");
    assert_eq!(json["delta_bytes"], 100);
    assert!(stderr.starts_with("error: "), "{stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skipped_cases_exit_zero_with_a_reason() {
    // No thresholds: the server is never asked.
    let server = baseline_server(1000).await;
    let (code, json, _) = run(&server.uri(), &check_with(&["--artifact-size", "5"]), &[]).await;
    assert_eq!(
        (code, &json["verdict"], &json["reason"]),
        (0, &json!("skipped"), &json!("no_thresholds"))
    );
    assert!(server.received_requests().await.unwrap().is_empty());

    // First build: `{ build: null }`.
    let empty = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(BASELINE_PATH))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "ok": true, "result": { "build": null } })),
        )
        .mount(&empty)
        .await;
    let (code, json, _) = run(
        &empty.uri(),
        &check_with(&["--artifact-size", "5", "--fail-pct", "1"]),
        &[],
    )
    .await;
    assert_eq!((code, &json["reason"]), (0, &json!("no_baseline")));

    // Legacy baseline without a recorded size.
    let legacy = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(BASELINE_PATH))
        .respond_with(baseline_response(Value::Null))
        .mount(&legacy)
        .await;
    let (code, json, _) = run(
        &legacy.uri(),
        &check_with(&["--artifact-size", "5", "--fail-pct", "1"]),
        &[],
    )
    .await;
    assert_eq!((code, &json["reason"]), (0, &json!("baseline_has_no_size")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outage_is_skipped_by_default_and_fails_only_with_the_flag() {
    // Nothing listens on port 1: a transport failure after the retries.
    let dead = "http://127.0.0.1:1";
    let args = check_with(&["--artifact-size", "5", "--fail-pct", "1"]);
    let (code, json, stderr) = run(dead, &args, &[]).await;
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(json["verdict"], "skipped");
    assert_eq!(json["reason"], "baseline_unavailable");

    let mut strict = args.clone();
    strict.push("--fail-on-error");
    let (code, json, _) = run(dead, &strict, &[]).await;
    assert_eq!(code, 31);
    assert_eq!(json, Value::Null, "a failing run prints no verdict");

    // A server outage (5xx, retried) maps to 30 in strict mode.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(BASELINE_PATH))
        .respond_with(ResponseTemplate::new(503))
        .expect(2)
        .mount(&server)
        .await;
    let (code, json, _) = run(&server.uri(), &strict, &[]).await;
    assert_eq!(code, 30);
    assert_eq!(json, Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_input_exits_twenty_and_sends_nothing() {
    let server = baseline_server(1000).await;
    let cases: &[&[&str]] = &[
        // Missing artefact size.
        &[
            "size-check",
            "--package-id",
            "p",
            "--format",
            "js",
            "--fail-pct",
            "1",
        ],
        // Zero artefact size.
        &[
            "size-check",
            "--package-id",
            "p",
            "--format",
            "js",
            "--artifact-size",
            "0",
            "--fail-pct",
            "1",
        ],
        // Missing package id / format.
        &[
            "size-check",
            "--format",
            "js",
            "--artifact-size",
            "5",
            "--fail-pct",
            "1",
        ],
        &[
            "size-check",
            "--package-id",
            "p",
            "--artifact-size",
            "5",
            "--fail-pct",
            "1",
        ],
        // A threshold flag that is not a number.
        &[
            "size-check",
            "--package-id",
            "p",
            "--format",
            "js",
            "--artifact-size",
            "5",
            "--fail-pct",
            "lots",
        ],
        &["baseline", "--format", "js"],
    ];
    for args in cases {
        let (code, _, stderr) = run(&server.uri(), args, &[]).await;
        assert_eq!(code, 20, "{args:?}: {stderr}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn baseline_prints_the_build_and_sends_exclude_uuid_only_when_given() {
    let server = baseline_server(1000).await;
    let args = [
        "baseline",
        "--package-id",
        "com.example.web",
        "--format",
        "js",
        "--build-configuration",
        "production",
    ];
    let (code, json, stderr) = run(&server.uri(), &args, &[]).await;
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        json,
        json!({ "build": { "artifact_size": 1000, "version": "1.2.3", "build": "45" } })
    );

    let mut with = args.to_vec();
    with.extend(["--exclude-uuid", "u-1"]);
    run(&server.uri(), &with, &[]).await;

    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 2);
    assert!(reqs[0].url.query_pairs().all(|(k, _)| k != "exclude_uuid"));
    assert!(reqs[1]
        .url
        .query_pairs()
        .any(|(k, v)| k == "exclude_uuid" && v == "u-1"));
    // Sent by the shared client (its user agent), not a bare fetch.
    assert!(reqs[0]
        .headers
        .get("user-agent")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("bugsee-cli/"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn baseline_outage_reports_unavailable_and_exits_zero() {
    let (code, json, _) = run(
        "http://127.0.0.1:1",
        &["baseline", "--package-id", "p", "--format", "js"],
        &[],
    )
    .await;
    assert_eq!(code, 0);
    assert_eq!(json["build"], Value::Null);
    assert!(json["unavailable"].as_str().unwrap().len() > 3);
}

/// The reason this command exists: a plain `fetch` ignores the proxy variables.
/// The endpoint here does not resolve, so the lookup can only succeed by going
/// through the proxy (the wiremock server plays one for plain-HTTP requests).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_lookup_goes_through_http_proxy() {
    let proxy = baseline_server(1000).await;
    let (code, json, stderr) = run(
        "http://bugsee-upstream.invalid",
        &check_with(&["--artifact-size", "1200", "--fail-pct", "10"]),
        &[("HTTP_PROXY", &proxy.uri()), ("http_proxy", &proxy.uri())],
    )
    .await;
    assert_eq!(code, 40, "{stderr}");
    assert_eq!(json["verdict"], "fail");
    let reqs = proxy.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].url.path(), BASELINE_PATH);
}

#[test]
fn help_documents_the_exit_codes_and_env_vars() {
    let out = common::cli()
        .args(["build", "size-check", "--help"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    for needle in [
        "BUGSEE_SIZE_CHECK_FAIL_PCT",
        "--exclude-uuid",
        "--fail-on-error",
        "baseline_unavailable",
        "HTTP_PROXY",
        "40  fail",
    ] {
        assert!(text.contains(needle), "--help lacks {needle:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_build_baseline_is_a_bare_null_and_size_check_stdout_needs_json() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(BASELINE_PATH))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "ok": true, "result": { "build": null } })),
        )
        .mount(&server)
        .await;
    let (code, json, _) = run(
        &server.uri(),
        &["baseline", "--package-id", "p", "--format", "js"],
        &[],
    )
    .await;
    // No `unavailable` key: that is how "no baseline" differs from an outage.
    assert_eq!((code, json), (0, json!({ "build": null })));

    // Without --json nothing at all goes to stdout.
    let uri = server.uri();
    let out = tokio::task::spawn_blocking(move || {
        common::cli()
            .args([
                "--endpoint",
                &uri,
                "--app-token",
                "TKN",
                "build",
                "size-check",
            ])
            .args([
                "--package-id",
                "p",
                "--format",
                "js",
                "--artifact-size",
                "5",
                "--fail-pct",
                "1",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty(), "{:?}", out.stdout);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn baseline_fail_on_error_and_a_rejected_token_exit_with_their_codes() {
    let (code, json, _) = run(
        "http://127.0.0.1:1",
        &[
            "baseline",
            "--package-id",
            "p",
            "--format",
            "js",
            "--fail-on-error",
        ],
        &[],
    )
    .await;
    assert_eq!((code, json), (31, Value::Null));

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(BASELINE_PATH))
        .respond_with(
            ResponseTemplate::new(404).set_body_json(
                json!({ "ok": false, "error": { "type": "ApplicationNotFoundError" } }),
            ),
        )
        .mount(&server)
        .await;
    let (code, json, _) = run(
        &server.uri(),
        &[
            "baseline",
            "--package-id",
            "p",
            "--format",
            "js",
            "--fail-on-error",
        ],
        &[],
    )
    .await;
    assert_eq!((code, json), (21, Value::Null));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_artifact_size_beyond_i64_is_rejected_not_wrapped() {
    let server = baseline_server(1000).await;
    for size in ["9223372036854775808", "18446744073709551615"] {
        let (code, _, _) = run(
            &server.uri(),
            &check_with(&["--artifact-size", size, "--fail-pct", "10"]),
            &[],
        )
        .await;
        assert_eq!(code, 20, "{size}");
    }
}

/// The REAL appserver answers every error with HTTP 200 and the error at the
/// top level (`{ ok: false, error: { type } }`), not a 4xx.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_token_reported_as_http_200_exits_21_in_strict_mode() {
    let real = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(BASELINE_PATH))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({ "ok": false, "error": { "type": "ApplicationNotFoundError" } }),
            ),
        )
        .mount(&real)
        .await;
    for args in [
        vec![
            "baseline",
            "--package-id",
            "p",
            "--format",
            "js",
            "--fail-on-error",
        ],
        check_with(&["--artifact-size", "5", "--fail-pct", "1", "--fail-on-error"]),
    ] {
        let (code, json, _) = run(&real.uri(), &args, &[]).await;
        assert_eq!((code, json), (21, Value::Null), "{args:?}");
    }
    // Without --fail-on-error it is still just an outage.
    let (code, json, _) = run(
        &real.uri(),
        &check_with(&["--artifact-size", "5", "--fail-pct", "1"]),
        &[],
    )
    .await;
    assert_eq!((code, &json["reason"]), (0, &json!("baseline_unavailable")));
}
