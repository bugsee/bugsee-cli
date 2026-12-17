//! Shared HTTP plumbing for the build-time upload subcommands.
//!
//! Centralises the reqwest client config, the retry/backoff policy, the
//! telemetry header, and small response helpers so every upload class shares
//! ONE implementation (the design's "bugsee-cli as the common origin"
//! guarantee). New classes (`build_info`, and the future `artefact`) build on
//! this; `presigned` (the symbols path) predates the module and keeps its own
//! single-shot client + telemetry constants until the symbols-consolidation
//! pass folds it in — so the deployed `debug-files upload` flow is unchanged
//! here.

use std::time::Duration;

use crate::error::{Error, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Telemetry header attached to registration POSTs so the backend can count
/// CLI uploads vs. in-language fallback uploads during the rollout. The
/// in-language uploaders emit a different value of the same header, so the two
/// paths are distinguishable server-side without touching customer code.
pub const TELEMETRY_HEADER: &str = "X-Bugsee-Uploader";
pub const TELEMETRY_VALUE: &str = "cli";

/// Retry/backoff policy for a single retriable request.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    /// Total attempts (1 initial + N-1 retries). Must be >= 1.
    pub max_attempts: u32,
    /// First backoff delay; doubles each completed attempt up to `max_delay`.
    pub base_delay: Duration,
    /// Cap on any single backoff delay.
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        // 4 attempts with ~0.5s + 1s + 2s of backoff between them. Bounded so a
        // wedged upload fails fast enough for CI, but rides out transient S3 /
        // network blips and 429/5xx throttles.
        Self {
            max_attempts: 4,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(8),
        }
    }
}

impl RetryPolicy {
    /// Single-shot policy (exactly one attempt, no retries).
    #[cfg(test)]
    pub fn none() -> Self {
        Self {
            max_attempts: 1,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
        }
    }

    /// Multi-attempt policy with zero sleeps — exercises the retry loop in
    /// tests without paying wall-clock backoff.
    #[cfg(test)]
    pub fn fast(max_attempts: u32) -> Self {
        Self {
            max_attempts,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
        }
    }

    /// Backoff to wait after `completed_attempt` (1-based) before the next try:
    /// `base * 2^(completed_attempt - 1)`, capped at `max_delay`.
    fn backoff(&self, completed_attempt: u32) -> Duration {
        let shift = completed_attempt.saturating_sub(1).min(16);
        self.base_delay
            .saturating_mul(1u32 << shift)
            .min(self.max_delay)
    }
}

/// Set the moment the first network request is about to leave the process, and never cleared. `main` reads it when a panic escapes, to tell "the CLI died before it
/// asked the server for anything" (an integrator may safely fall back) from "it died with a request
/// possibly in flight" (the server's state is unknown, so nobody may redo the work blindly). It is
/// deliberately coarse: ANY request counts, including a read-only GET, because over-reporting only
/// costs a fallback that would have been safe, while under-reporting could double-register a build.
static REQUEST_SENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Record that a request is about to leave the process. `send_with_retry` does this itself; the few
/// callers that send directly (the size-check baseline GET, the self-update downloads) call it too.
pub fn mark_request_sent() {
    REQUEST_SENT.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Whether any request has (possibly) been sent by this process. See [`REQUEST_SENT`].
pub fn request_sent() -> bool {
    REQUEST_SENT.load(std::sync::atomic::Ordering::SeqCst)
}

/// Test-only fault injection (debug builds only; compiled out of release): `BUGSEE_CLI_TEST_PANIC`
/// = `before-send` panics ahead of the request, `after-send` right after the response arrives.
/// [`test_panic_in_blocking`] covers the `spawn_blocking` pack step.
#[cfg(debug_assertions)]
fn test_panic(point: &str) {
    if std::env::var("BUGSEE_CLI_TEST_PANIC").as_deref() == Ok(point) {
        panic!("injected test panic ({point})");
    }
}
#[cfg(not(debug_assertions))]
fn test_panic(_point: &str) {}

/// Fault injection inside a `spawn_blocking` closure: `blocking` always panics,
/// `blocking-after-send` only once a request has been sent. Debug builds only.
#[cfg(debug_assertions)]
pub fn test_panic_in_blocking() {
    match std::env::var("BUGSEE_CLI_TEST_PANIC").as_deref() {
        Ok("blocking") => panic!("injected test panic (blocking)"),
        Ok("blocking-after-send") if request_sent() => {
            panic!("injected test panic (blocking-after-send)")
        }
        _ => {}
    }
}
#[cfg(not(debug_assertions))]
pub fn test_panic_in_blocking() {}

/// Build the shared reqwest client for the upload subcommands.
pub fn build_client() -> Result<reqwest::Client> {
    crate::upload::tls::with_extra_roots(reqwest::Client::builder())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent(concat!("bugsee-cli/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(Error::from)
}

/// Whether a server status warrants a retry. Limited to throttling (408/429)
/// and transient server-side failures (5xx) — other 4xx are the caller's fault
/// and won't improve on retry.
pub fn is_retriable_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504)
}

/// Send a request with retry on transport errors and (optionally) retriable
/// statuses.
///
/// `make` is invoked once per attempt and MUST build an equivalent request each
/// time (small JSON POSTs clone their body; a file PUT builds a fresh
/// [`file_body`] stream per attempt — see [`put_file`]). Returns the final response (which the caller
/// inspects for success / parses) once it is a success, is non-retriable, or the
/// attempts are exhausted; returns `UploadTransport` only when every attempt
/// failed at the transport layer.
///
/// `retry_on_status` controls whether retriable HTTP STATUS codes (408/429/5xx)
/// are retried. Set it `false` for non-idempotent requests where a retry on a
/// 5xx could double-apply the side effect — a 5xx means the server received the
/// request, so re-sending risks a duplicate. Transport errors (connection /
/// timeout, where the request likely never reached the server) are ALWAYS
/// retried regardless of this flag.
pub async fn send_with_retry<F>(
    policy: RetryPolicy,
    what: &str,
    retry_on_status: bool,
    make: F,
) -> Result<reqwest::Response>
where
    F: Fn() -> reqwest::RequestBuilder,
{
    let mut attempt = 1u32;
    loop {
        test_panic("before-send");
        // Before, not after: once `send()` is polled the bytes may be on the wire.
        mark_request_sent();
        match make().send().await {
            Ok(resp) => {
                test_panic("after-send");
                let status = resp.status();
                // A 429 is retried even when `retry_on_status` is false. That flag exists to protect
                // NON-IDEMPOTENT requests, where a 5xx may mean the server processed the request and
                // only the response was lost — but a 429 says it was rejected outright, so a retry
                // cannot double-register anything. Those same requests (symbol metadata POST, build
                // registration) are the first to be throttled when several uploads run at once.
                let throttled = status == reqwest::StatusCode::TOO_MANY_REQUESTS;
                if status.is_success()
                    || (!retry_on_status && !throttled)
                    || !is_retriable_status(status)
                    || attempt >= policy.max_attempts
                {
                    return Ok(resp);
                }
                tracing::warn!(
                    attempt,
                    status = status.as_u16(),
                    "{what}: retriable server status; backing off"
                );
            }
            Err(e) => {
                // Scrub the URL from the reqwest error: its `Display` appends
                // the full request URL, and ours embed secrets — the app token
                // in registration paths (`/apps/<token>/…`) and the SigV2
                // signature in presigned-PUT query params. `without_url()` drops
                // it so neither leaks into the error string (surfaced by `main`
                // at the DEFAULT level) or the retry warning (also default-level,
                // and persisted to the daemon log in `xcode post-action`).
                let e = describe_transport_error(e);
                if attempt >= policy.max_attempts {
                    return Err(Error::UploadTransport(format!("{what}: {e}")));
                }
                tracing::warn!(attempt, error = %e, "{what}: transport error; backing off");
            }
        }
        tokio::time::sleep(policy.backoff(attempt)).await;
        attempt = attempt.saturating_add(1);
    }
}

/// Longest rendering of a transport error's source chain (bytes, before the hint).
const TRANSPORT_CHAIN_MAX: usize = 400;

/// What the user can do about an untrusted server certificate; appended only to TLS-looking errors.
const TLS_HINT: &str = "hint: the server's certificate was issued by a CA this machine does not \
trust; add that CA to the PEM bundle named by SSL_CERT_FILE / SSL_CERT_DIR if either is set \
(it replaces the OS store), otherwise to the OS trust store";

/// Render a transport error for an error line or retry warning: reqwest's own text (URL stripped)
/// followed by its `source()` chain, which is where the cause lives (`invalid peer certificate:
/// UnknownIssuer`, `Connection refused`, ...). reqwest's `Display` alone is just "error sending
/// request". The chain is run through `redact::body_preview`, so a source that echoes a URL, token
/// or signature cannot leak what `without_url()` was removing; a certificate failure gets a hint
/// naming `SSL_CERT_FILE` / `SSL_CERT_DIR`.
pub fn describe_transport_error(e: reqwest::Error) -> String {
    use std::error::Error as _;
    let e = e.without_url();
    render_chain(e.to_string(), e.source())
}

/// [`describe_transport_error`] over an arbitrary chain (separate so tests can feed hostile ones).
fn render_chain(top: String, mut src: Option<&(dyn std::error::Error + 'static)>) -> String {
    let mut chain = String::new();
    // Bounded: a pathological cycle or very deep chain cannot grow the message.
    for _ in 0..8 {
        let Some(c) = src else { break };
        chain.push_str(": ");
        chain.push_str(&c.to_string());
        src = c.source();
    }
    let chain = super::redact::body_preview(&chain, TRANSPORT_CHAIN_MAX, &[]);
    let lower = chain.to_ascii_lowercase();
    // Only an unknown issuer: an expired certificate, a name mismatch or a handshake alert are not
    // fixed by trusting another CA, and a hint that sends the user there would mislead.
    let tls_untrusted = lower.contains("unknownissuer") || lower.contains("unknown issuer");
    let mut out = format!("{top}{chain}");
    if tls_untrusted {
        out.push_str(" (");
        out.push_str(TLS_HINT);
        out.push(')');
    }
    out
}

/// Redact secrets from a URL before it goes to a log field.
///
/// Two credentials live in the URLs this crate handles: the app token, embedded
/// in registration paths as the segment right after `apps`
/// (`…/apps/<token>/builds`, `…/apps/<token>/symbols`); and the SigV2 signature,
/// carried in presigned-S3-PUT query params (`?X-Amz-Signature=…`). This drops
/// the entire query (and fragment) and masks the token segment, keeping
/// `scheme://host/path` so the endpoint is still identifiable in logs without
/// leaking the write credential or the signature. An unparseable input yields a
/// placeholder rather than echoing raw (possibly secret) bytes.
pub fn redact_url(raw: &str) -> String {
    let mut u = match reqwest::Url::parse(raw) {
        Ok(u) => u,
        Err(_) => return "<unparseable-url>".to_string(),
    };
    u.set_query(None);
    u.set_fragment(None);
    if let Some(segments) = u
        .path_segments()
        .map(|it| it.map(|s| s.to_string()).collect::<Vec<_>>())
    {
        let mut out = Vec::with_capacity(segments.len());
        let mut after_apps = false;
        for seg in &segments {
            // Alphanumeric mask (no `<>`) so `set_path` doesn't percent-encode it.
            if after_apps && !seg.is_empty() {
                out.push("APP_TOKEN_REDACTED");
            } else {
                out.push(seg.as_str());
            }
            after_apps = seg == "apps";
        }
        u.set_path(&format!("/{}", out.join("/")));
    }
    u.to_string()
}

/// Truncate a string for log / error output, honouring UTF-8 boundaries so a
/// multibyte server message never panics the slice.
pub fn truncate_for_log(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// A run of 20+ letters/digits: the shape of a signature, key id or token fragment, never of prose.
fn has_long_token(s: &str) -> bool {
    let mut run = 0usize;
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() {
            run += 1;
            if run >= 20 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// What a failed PUT to object storage may say about itself. An S3 error body (for example
/// `SignatureDoesNotMatch`) echoes the `CanonicalRequest`, `StringToSign`, `AWSAccessKeyId` and the
/// presigned query (`X-Amz-Credential`, `X-Amz-Security-Token`, `X-Amz-Signature`), so the body is
/// NEVER passed through. Only the parsed `<Code>` (a bare identifier) and, when it carries no request
/// data, the `<Message>` survive; anything else yields a fixed text. The status is the caller's.
pub fn storage_error_message(body: &str) -> String {
    fn tag<'a>(body: &'a str, name: &str) -> Option<&'a str> {
        let open = format!("<{name}>");
        let start = body.find(&open)? + open.len();
        let end = body[start..].find(&format!("</{name}>"))? + start;
        Some(body[start..end].trim())
    }
    let Some(code) = tag(body, "Code")
        .filter(|c| !c.is_empty() && c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric()))
    else {
        return "storage rejected the upload (no error code in the response)".into();
    };
    let message = tag(body, "Message").filter(|m| {
        let l = m.to_ascii_lowercase();
        !m.is_empty()
            && m.len() <= 200
            && !m.chars().any(char::is_control)
            && !m.contains(['<', '&', '=', '/', '%'])
            && !has_long_token(m)
            && !["x-amz", "credential"].iter().any(|bad| l.contains(bad))
            && !["AKIA", "ASIA"].iter().any(|bad| m.contains(bad))
    });
    match message {
        Some(m) => format!("storage error {code}: {m}"),
        None => format!("storage error {code}"),
    }
}

/// A request body that streams `path` from disk in 64 KiB chunks.
///
/// Reading the file whole (and cloning it for each retry attempt) holds one or
/// two full copies of an artefact in memory per upload. The file is opened
/// lazily on first poll so an open error surfaces as a failed (retriable)
/// request rather than a panic, and every attempt re-opens it from the start.
///
/// A streamed body has no known length and would go out chunked, which a
/// presigned S3 PUT rejects: the caller MUST also set `Content-Length`
/// (see [`file_len`]).
pub fn file_body(path: &std::path::Path) -> reqwest::Body {
    use tokio::io::AsyncReadExt;
    enum St {
        Unopened(std::path::PathBuf),
        Open(tokio::fs::File),
        Done,
    }
    reqwest::Body::wrap_stream(futures_util::stream::unfold(
        St::Unopened(path.to_path_buf()),
        |st| async move {
            let mut file = match st {
                St::Unopened(p) => match tokio::fs::File::open(p).await {
                    Ok(f) => f,
                    Err(e) => return Some((Err(e), St::Done)),
                },
                St::Open(f) => f,
                St::Done => return None,
            };
            let mut buf = vec![0u8; 64 * 1024];
            match file.read(&mut buf).await {
                Ok(0) => None,
                Ok(n) => {
                    buf.truncate(n);
                    Some((Ok::<_, std::io::Error>(buf), St::Open(file)))
                }
                Err(e) => Some((Err(e), St::Done)),
            }
        },
    ))
}

/// The byte length to send as `Content-Length` alongside [`file_body`].
pub async fn file_len(path: &std::path::Path) -> std::io::Result<u64> {
    Ok(tokio::fs::metadata(path).await?.len())
}

/// How many 307/308 hops [`put_file`] follows before giving up.
const MAX_PUT_REDIRECTS: usize = 5;

/// PUT `path` to `url`, streaming it, retrying like [`send_with_retry`], and following
/// 307/308 redirects ITSELF.
///
/// reqwest follows a 307/308 only when it can replay the request body, and a streamed
/// body cannot be replayed: it hands the 3xx back instead, which would fail the upload
/// (S3 answers a freshly created bucket's presigned URL with a temporary 307 to the
/// regional endpoint). Re-issuing the PUT to `Location` with a new stream from the
/// file is exactly what following it means. `content_type`, when set, is sent on every hop
/// (a presigned URL's signature may cover it). Returns the final response for the caller
/// to judge (success or not).
pub async fn put_file(
    client: &reqwest::Client,
    policy: RetryPolicy,
    what: &str,
    url: &str,
    path: &std::path::Path,
    content_type: Option<&str>,
) -> Result<reqwest::Response> {
    let len = file_len(path).await?;
    let mut target = reqwest::Url::parse(url)
        .map_err(|e| Error::UploadTransport(format!("{what}: invalid URL: {e}")))?;
    for _ in 0..=MAX_PUT_REDIRECTS {
        let resp = send_with_retry(policy, what, true, || {
            let mut req = client
                .put(target.clone())
                .header(reqwest::header::CONTENT_LENGTH, len)
                .body(file_body(path));
            if let Some(ct) = content_type {
                req = req.header(reqwest::header::CONTENT_TYPE, ct);
            }
            req
        })
        .await?;
        if !matches!(resp.status().as_u16(), 307 | 308) {
            return Ok(resp);
        }
        let Some(next) = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|loc| target.join(loc).ok())
        else {
            return Ok(resp); // a redirect with no usable Location: let the caller report it
        };
        tracing::debug!(
            from = %redact_url(target.as_str()),
            to = %redact_url(next.as_str()),
            status = resp.status().as_u16(),
            "{what}: following redirect"
        );
        target = next;
    }
    Err(Error::UploadTransport(format!(
        "{what}: more than {MAX_PUT_REDIRECTS} redirects"
    )))
}

/// A realistic S3 `SignatureDoesNotMatch` body: it echoes the presigned query and the signing
/// inputs.
#[cfg(test)]
pub(crate) const S3_SIG_BODY: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>SignatureDoesNotMatch</Code>\
<Message>The request signature we calculated does not match the signature you provided. Check your key and signing method.</Message>\
<AWSAccessKeyId>ASIAEXAMPLEKEYID123</AWSAccessKeyId><StringToSign>AWS4-HMAC-SHA256\n20261214T000000Z\n20261214/us-east-1/s3/aws4_request\nabc123stringtosign</StringToSign>\
<SignatureProvided>deadbeefsignature</SignatureProvided>\
<CanonicalRequest>PUT\n/key\nX-Amz-Credential=ASIAEXAMPLEKEYID123%2F20261214&amp;X-Amz-Security-Token=SECRETTOKENVALUE&amp;X-Amz-Signature=deadbeefsignature</CanonicalRequest>\
<RequestId>R1</RequestId></Error>";

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[derive(Debug)]
    struct Link(String, Option<Box<Link>>);
    impl std::fmt::Display for Link {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for Link {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref().map(|l| l as _)
        }
    }

    #[test]
    fn chain_is_appended_in_order() {
        let e = Link(
            "client error (Connect)".into(),
            Some(Box::new(Link("Connection refused".into(), None))),
        );
        assert_eq!(
            render_chain("error sending request".into(), Some(&e)),
            "error sending request: client error (Connect): Connection refused"
        );
        assert_eq!(render_chain("x".into(), None), "x");
    }

    #[test]
    fn chain_cannot_leak_urls_tokens_or_signatures_and_stays_bounded() {
        let hostile = Link(
            "GET https://h.example/v2/apps/k3ytoken/builds?X-Amz-Signature=sigsig failed; \
             Authorization: Bearer abcdefgh12345678 api_key=topsecret \
             AKIAIOSFODNN7EXAMPLE1234 \u{1b}[31mred"
                .into(),
            Some(Box::new(Link("x".repeat(5000), None))),
        );
        let out = render_chain("error sending request".into(), Some(&hostile));
        for secret in [
            "k3ytoken",
            "sigsig",
            "X-Amz",
            "abcdefgh",
            "topsecret",
            "AKIAIOSFODNN7",
            "\u{1b}",
        ] {
            assert!(
                !out.contains(secret),
                "a secret survived into the rendered chain"
            );
        }
        assert!(!out.contains('\n'));
        assert!(
            out.len() < TRANSPORT_CHAIN_MAX + 40,
            "unbounded: {}",
            out.len()
        );
    }

    #[test]
    fn a_cycle_free_deep_chain_is_cut_off() {
        let mut l = Link("leaf".into(), None);
        for i in 0..50 {
            l = Link(format!("l{i}"), Some(Box::new(l)));
        }
        let out = render_chain("top".into(), Some(&l));
        assert!(!out.contains("leaf"), "{out}");
    }

    #[test]
    fn only_certificate_failures_get_the_hint() {
        let cert = Link("invalid peer certificate: UnknownIssuer".into(), None);
        let out = render_chain("error sending request".into(), Some(&cert));
        assert!(out.contains("UnknownIssuer"), "{out}");
        assert!(out.contains("SSL_CERT_FILE"), "{out}");
        for other in [
            "Connection refused",
            "invalid peer certificate: Expired",
            "invalid peer certificate: NotValidForName",
            "received fatal alert: BadCertificate",
        ] {
            let l = Link(other.into(), None);
            let out = render_chain("error sending request".into(), Some(&l));
            assert!(!out.contains("SSL_CERT_FILE"), "{out}");
            assert!(out.contains(other), "{out}");
        }
    }

    async fn put_streamed(
        server: &MockServer,
        path: &std::path::Path,
        declared_len: u64,
    ) -> reqwest::Result<reqwest::Response> {
        reqwest::Client::new()
            .put(format!("{}/put", server.uri()))
            .header(reqwest::header::CONTENT_LENGTH, declared_len)
            .body(file_body(path))
            .send()
            .await
    }

    /// Sizes around the 64 KiB chunk: the streamed body is the file, byte for byte,
    /// with the length the caller declared and no chunked encoding.
    #[tokio::test]
    async fn file_body_streams_every_byte_around_the_chunk_size() {
        let dir = tempfile::tempdir().unwrap();
        for len in [0usize, 1, 65_535, 65_536, 65_537, 200_000] {
            let server = MockServer::start().await;
            Mock::given(method("PUT"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let p = dir.path().join("payload");
            std::fs::write(&p, &data).unwrap();
            let declared = file_len(&p).await.unwrap();
            assert_eq!(declared, len as u64);

            put_streamed(&server, &p, declared).await.unwrap();
            let req = &server.received_requests().await.unwrap()[0];
            assert_eq!(req.body, data, "len {len}");
            assert_eq!(
                req.headers.get("content-length").unwrap().to_str().unwrap(),
                len.to_string()
            );
            assert!(req.headers.get("transfer-encoding").is_none(), "len {len}");
        }
    }

    /// A payload that vanished (or cannot be read) fails the request instead of
    /// sending an empty body that the server would store as a valid, empty symbol.
    #[tokio::test]
    async fn file_body_of_a_missing_file_fails_the_request() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let result = put_streamed(&server, &dir.path().join("gone"), 10).await;
        assert!(result.is_err(), "must not succeed with an empty body");
    }

    /// The file shrank after its length was read (a concurrent writer): the body
    /// ends short of the declared Content-Length, which must surface as a failed
    /// request, never as a "successful" upload of a truncated symbol.
    #[tokio::test]
    async fn file_body_shorter_than_its_declared_length_fails_the_request() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("payload");
        std::fs::write(&p, vec![7u8; 1000]).unwrap();
        let result = put_streamed(&server, &p, 5000).await;
        assert!(
            result.is_err(),
            "a truncated body must not look like success"
        );
    }

    // ── put_file: streaming PUT that follows 307/308 itself ──────────────────

    fn payload(len: usize) -> (tempfile::TempDir, std::path::PathBuf, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("payload.zip");
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        (dir, p, data)
    }

    /// reqwest cannot replay a streamed body, so it hands a 307/308 back instead of
    /// following it. `put_file` must follow it itself — with the WHOLE body again, the same
    /// Content-Type, and a relative `Location` resolved against the current URL.
    #[tokio::test]
    async fn put_file_follows_307_and_308_resending_the_whole_body() {
        for status in [307u16, 308] {
            let server = MockServer::start().await;
            Mock::given(method("PUT"))
                .and(wiremock::matchers::path("/first"))
                .respond_with(
                    ResponseTemplate::new(status).insert_header("Location", "/regional/second"),
                )
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(wiremock::matchers::path("/regional/second"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;
            let (_d, p, data) = payload(200_000);
            let client = build_client().unwrap();
            let resp = put_file(
                &client,
                RetryPolicy::none(),
                "test PUT",
                &format!("{}/first", server.uri()),
                &p,
                Some("application/octet-stream"),
            )
            .await
            .unwrap();
            assert!(resp.status().is_success(), "{status}");
            let reqs = server.received_requests().await.unwrap();
            assert_eq!(reqs.len(), 2, "{status}: one redirect hop");
            for r in &reqs {
                assert_eq!(r.body, data, "{status}: every hop carries the full body");
                assert_eq!(
                    r.headers.get("content-type").unwrap(),
                    "application/octet-stream"
                );
                assert_eq!(
                    r.headers.get("content-length").unwrap().to_str().unwrap(),
                    data.len().to_string()
                );
            }
        }
    }

    #[tokio::test]
    async fn put_file_gives_up_on_a_redirect_loop_and_passes_through_an_unusable_redirect() {
        // A loop: every hop redirects back.
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(307).insert_header("Location", "/again"))
            .mount(&server)
            .await;
        let (_d, p, _) = payload(10);
        let client = build_client().unwrap();
        let err = put_file(
            &client,
            RetryPolicy::none(),
            "loop PUT",
            &format!("{}/x", server.uri()),
            &p,
            None,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("redirects"), "{err}");
        assert!(server.received_requests().await.unwrap().len() <= MAX_PUT_REDIRECTS + 1);

        // A 307 with no Location is returned for the caller to report, not looped on.
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(307))
            .mount(&server)
            .await;
        let resp = put_file(
            &client,
            RetryPolicy::none(),
            "bare PUT",
            &format!("{}/x", server.uri()),
            &p,
            None,
        )
        .await
        .unwrap();
        assert_eq!(resp.status().as_u16(), 307);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let p = RetryPolicy {
            max_attempts: 10,
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_millis(350),
        };
        assert_eq!(p.backoff(1), Duration::from_millis(100));
        assert_eq!(p.backoff(2), Duration::from_millis(200));
        assert_eq!(p.backoff(3), Duration::from_millis(350)); // 400 capped to 350
        assert_eq!(p.backoff(9), Duration::from_millis(350)); // still capped, no overflow
    }

    #[test]
    fn retriable_status_classification() {
        for code in [408u16, 429, 500, 502, 503, 504] {
            assert!(
                is_retriable_status(reqwest::StatusCode::from_u16(code).unwrap()),
                "{code} should be retriable"
            );
        }
        for code in [200u16, 201, 204, 400, 401, 403, 404, 409, 422] {
            assert!(
                !is_retriable_status(reqwest::StatusCode::from_u16(code).unwrap()),
                "{code} should not be retriable"
            );
        }
    }

    #[test]
    fn storage_error_keeps_only_code_and_safe_message() {
        let m = storage_error_message(S3_SIG_BODY);
        assert_eq!(
            m,
            "storage error SignatureDoesNotMatch: The request signature we calculated does not match the signature you provided. Check your key and signing method."
        );
        for leak in [
            "ASIA",
            "SECRETTOKEN",
            "deadbeef",
            "X-Amz",
            "StringToSign",
            "abc123",
        ] {
            assert!(!m.contains(leak), "{leak} leaked: {m}");
        }
    }

    #[test]
    fn storage_error_drops_a_message_that_carries_request_data() {
        for msg in [
            "a=b",
            "a/b",
            "a&b",
            "a<b",
            "a%2Db",
            "a\nb",
            "a\x1b[31mb",
            "a\tb",
            "   ",
            "see X-Amz-Foo",
            "see x-amz-foo",
            "the Credential was bad",
            "key AKIA1 is bad",
            "key ASIA1 is bad",
            "sig deadbeefdeadbeefdead", // a 20-char run
            "x ".repeat(101).as_str(),  // 202 bytes
        ] {
            let body = format!("<Error><Code>AccessDenied</Code><Message>{msg}</Message></Error>");
            assert_eq!(
                storage_error_message(&body),
                "storage error AccessDenied",
                "{msg}"
            );
        }
        assert_eq!(
            storage_error_message("<Code>E</Code><Message></Message>"),
            "storage error E"
        );
        assert_eq!(
            storage_error_message("<Error><Code>AccessDenied</Code></Error>"),
            "storage error AccessDenied"
        );
        // Edges that are still allowed: a 19-char run, exactly 200 bytes.
        let ok19 = "x".repeat(19);
        let b = format!("<Code>E</Code><Message>{ok19}</Message>");
        assert_eq!(
            storage_error_message(&b),
            format!("storage error E: {ok19}")
        );
        let m200 = "ab ".repeat(66) + "ab"; // 200 bytes
        assert_eq!(m200.len(), 200);
        let b = format!("<Code>E</Code><Message>{m200}</Message>");
        assert_eq!(
            storage_error_message(&b),
            format!("storage error E: {m200}")
        );
    }

    #[test]
    fn storage_error_without_a_clean_code_is_a_fixed_text() {
        let fixed = "storage rejected the upload (no error code in the response)";
        for body in [
            "",
            "plain text with X-Amz-Signature=abc",
            "<Error><Code></Code></Error>",
            "<Error><Code>Bad Code=1</Code></Error>",
            "<Error><Code>Unclosed",
        ] {
            assert_eq!(storage_error_message(body), fixed, "{body}");
        }
        let long = format!("<Code>{}</Code>", "A".repeat(65));
        assert_eq!(storage_error_message(&long), fixed);
        let ok64 = format!("<Code>{}</Code>", "A".repeat(64));
        assert_eq!(
            storage_error_message(&ok64),
            format!("storage error {}", "A".repeat(64))
        );
    }

    #[test]
    fn truncate_respects_utf8_boundaries() {
        assert_eq!(truncate_for_log("hello", 10), "hello");
        // 'é' is two bytes; truncating at byte 1 must not split it.
        let s = "aéb";
        let out = truncate_for_log(s, 2);
        assert!(out.ends_with('…'));
        assert!(out.starts_with('a'));
    }

    #[tokio::test]
    async fn retries_retriable_status_then_succeeds() {
        let server = MockServer::start().await;
        // Higher-priority 503 mock, exhausted after 2 hits, then the 200 mock.
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(2)
            .with_priority(1)
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = server.uri();
        let resp = send_with_retry(RetryPolicy::fast(5), "test put", true, || {
            client.put(&url).body(Vec::<u8>::new())
        })
        .await
        .unwrap();
        assert!(resp.status().is_success());
    }

    #[tokio::test]
    async fn gives_up_after_max_attempts_on_persistent_503() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .expect(3) // exactly max_attempts requests, then surrender
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = server.uri();
        let resp = send_with_retry(RetryPolicy::fast(3), "test post", true, || {
            client.post(&url).body(Vec::<u8>::new())
        })
        .await
        .unwrap();
        assert_eq!(resp.status().as_u16(), 503);
    }

    /// A 429 says the server REJECTED the request without processing it, so retrying it cannot
    /// double-register anything — which is the whole reason the non-idempotent POSTs (symbol
    /// metadata, build registration) pass `retry_on_status = false`. They are also exactly the
    /// requests that get throttled first when many uploads run at once, and before this a single
    /// 429 failed the whole upload.
    #[tokio::test]
    async fn a_429_is_retried_even_when_statuses_are_not_retriable() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429))
            .up_to_n_times(2)
            .with_priority(1)
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = server.uri();
        let resp = send_with_retry(RetryPolicy::fast(5), "test post", false, || {
            client.post(&url).body(Vec::<u8>::new())
        })
        .await
        .unwrap();
        assert!(resp.status().is_success());
    }

    #[tokio::test]
    async fn non_retriable_status_returns_without_retry() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1) // a 4xx must not be retried
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = server.uri();
        let resp = send_with_retry(RetryPolicy::fast(5), "test post", true, || {
            client.post(&url).body(Vec::<u8>::new())
        })
        .await
        .unwrap();
        assert_eq!(resp.status().as_u16(), 404);
    }

    #[tokio::test]
    async fn none_policy_is_single_shot_even_for_retriable_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = server.uri();
        let resp = send_with_retry(RetryPolicy::none(), "test post", true, || {
            client.post(&url).body(Vec::<u8>::new())
        })
        .await
        .unwrap();
        assert_eq!(resp.status().as_u16(), 503);
    }

    #[tokio::test]
    async fn retry_on_status_false_does_not_retry_retriable_status() {
        let server = MockServer::start().await;
        // Even with attempts to spare and zero backoff, a retriable 503 must be
        // returned immediately when retry_on_status is false — the hit count
        // pins that no retry was issued.
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = server.uri();
        let resp = send_with_retry(RetryPolicy::fast(5), "test post", false, || {
            client.post(&url).body(Vec::<u8>::new())
        })
        .await
        .unwrap();
        assert_eq!(resp.status().as_u16(), 503);
    }

    #[tokio::test]
    async fn retry_on_status_false_still_retries_transport_errors() {
        use std::cell::Cell;
        // No server: every attempt fails at the transport layer (connection
        // refused). retry_on_status only gates STATUS retries — transport
        // retries are unconditional — so a 3-attempt policy must invoke `make`
        // exactly 3 times before surrendering with UploadTransport. Counting
        // the invocations pins that the flag does NOT short-circuit transport
        // retries.
        let client = build_client().unwrap();
        // Reserved unroutable address: connect fails fast without a live server.
        let url = "http://127.0.0.1:1/";
        let calls = Cell::new(0u32);
        let err = send_with_retry(RetryPolicy::fast(3), "test post", false, || {
            calls.set(calls.get() + 1);
            client.post(url).body(Vec::<u8>::new())
        })
        .await
        .unwrap_err();
        assert_eq!(
            calls.get(),
            3,
            "all 3 attempts should be made on transport error"
        );
        assert_eq!(err.exit_code(), crate::exit_code::ExitCode::UploadTransport);
    }

    #[test]
    fn redact_url_masks_app_token_and_drops_signature_query() {
        let out = redact_url(
            "https://api.bugsee.com/v2/apps/SECRET_TOKEN/builds?X-Amz-Signature=DEADBEEF&Expires=1",
        );
        assert!(!out.contains("SECRET_TOKEN"), "token leaked: {out}");
        assert!(!out.contains("DEADBEEF"), "signature leaked: {out}");
        assert!(
            out.contains("APP_TOKEN_REDACTED"),
            "token not masked: {out}"
        );
        assert!(!out.contains('?'), "query not dropped: {out}");
        assert!(
            out.starts_with("https://api.bugsee.com/"),
            "scheme/host lost: {out}"
        );
    }

    #[test]
    fn redact_url_drops_presigned_s3_credentials_keeps_object_path() {
        let out = redact_url(
            "https://bkt.s3.amazonaws.com/final/build-info/abc.json?X-Amz-Credential=AKIA&X-Amz-Signature=SIG123",
        );
        assert!(!out.contains("SIG123"), "signature leaked: {out}");
        assert!(!out.contains("AKIA"), "credential leaked: {out}");
        assert!(!out.contains('?'), "query not dropped: {out}");
        // The object key is not a secret and stays for debuggability.
        assert!(
            out.contains("/final/build-info/abc.json"),
            "path lost: {out}"
        );
    }

    #[test]
    fn redact_url_on_unparseable_returns_placeholder_not_raw() {
        assert_eq!(redact_url("this is not a url"), "<unparseable-url>");
    }

    #[tokio::test]
    async fn transport_error_string_does_not_leak_token_or_signature() {
        // Every attempt fails at the transport layer (closed loopback port), so
        // the returned error is `UploadTransport`. It must carry NEITHER the app
        // token (in the path) NOR the SigV2 signature (in the query) — reqwest's
        // error `Display` would append the whole URL if not scrubbed.
        let client = reqwest::Client::new();
        let policy = RetryPolicy {
            max_attempts: 1,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(1),
        };
        let url = "http://127.0.0.1:1/v2/apps/SECRET_TOKEN/builds?X-Amz-Signature=DEADBEEFSIG";
        let err = send_with_retry(policy, "test POST", false, || client.post(url).body("x"))
            .await
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            !msg.contains("SECRET_TOKEN"),
            "token leaked in error: {msg}"
        );
        assert!(
            !msg.contains("DEADBEEFSIG"),
            "signature leaked in error: {msg}"
        );
        assert!(!msg.contains("127.0.0.1"), "url leaked in error: {msg}");
    }
}
