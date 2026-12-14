//! Redaction of server-supplied text before it reaches stderr, stdout (`--json`) or a log line.
//!
//! A response body is untrusted: a proxy, captive portal or WAF error page routinely echoes the
//! request URL (`/v2/apps/<token>/builds?...`), and an application server may echo a key from the
//! request. Those bytes would land in CI logs, which keep them. [`body_preview`] is the one way a
//! body (or any text derived from one) is shown; storage-PUT bodies are handled separately by
//! `http::storage_error_message`, which never passes the body through at all.

use std::sync::LazyLock;

use regex::Regex;

/// Replacement for a masked app token / secret.
const MASK: &str = "REDACTED";

/// The segment after `apps/` (also percent-encoded or JSON-escaped slashes): the app token.
static APP_SEGMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(apps(?:/|%2f|\\/))[^/?#&"'<>\s\\]+"#).expect("static regex")
});

/// A query string or fragment glued to a URL (a non-space character right before the `?`/`#`): to the
/// end of the URL-ish run, with or without `=`. Covers presigned signatures, `X-Amz-*`, `api_key=...`
/// and anything else a URL carries after the path. A JSON-escaped ampersand (`&`) stays inside.
static QUERY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([^\s"'<>\\])[?#](?:[^\s"'<>\\]|\\u0026)+"#).expect("static regex")
});

/// An explicit credential assignment, of ANY value length: `api_key: abc`, `"token":"abc"`, the
/// JSON-escaped `{\"api_key\":\"abc\"}`, `Authorization: Bearer abc`.
static CREDENTIAL_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:api[_\s-]?key|access[_-]?key|app[_-]?token|token|secret|password|passwd|authorization|signature|credential)[a-z_-]*\\?["']?\s*[:=]\s*\\?["']?(?:(?:bearer|basic|token)\s+)?)[^\s"'&,;<>}\\]+"#,
    )
    .expect("static regex")
});

/// A credential name followed by a bare space and a long value (`apikey abcdef123456`). Only the
/// key-like names: with `token`/`signature`/`password` a space is prose ("token rejected").
static CREDENTIAL_SPACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)((?:api[_\s-]?key|access[_-]?key)\s+)[^\s]{8,}").expect("static regex")
});

/// A bare `Bearer <value>` / `Basic <value>` credential with no name before it.
static BARE_SCHEME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b((?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}").expect("static regex")
});

/// `8-4-4-4-12` hex: a build / debug id the caller needs in the message, not a secret shape (the app
/// token is masked by exact value and by its `/apps/<token>` position before this check runs).
fn is_uuid(s: &str) -> bool {
    // Undashed 32 (Mach-O UUID) / 40 (ELF build-id, SHA-1) hex are ids too.
    if matches!(s.len(), 32 | 40) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A run of 20+ letters/digits/`-`/`_`: the shape of a token, key or signature, never of prose (only
/// those holding a digit, and not an id, are masked).
static LONG_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_-]{20,}").expect("static regex"));

/// Single-line, secret-free, length-bounded rendering of `text` for an error message or log field.
///
/// `secrets` are exact values the caller knows (the app token); they are masked wherever they
/// appear, whatever shape they have. Beyond that the text is scrubbed by shape: the token segment
/// of an `/apps/<token>/` path, every query string, credential assignments, and long token-like runs. Redaction runs BEFORE truncation so a secret cut in half
/// by the limit cannot slip through as an unrecognisable prefix.
pub fn body_preview(text: &str, max: usize, secrets: &[&str]) -> String {
    let mut s = text.to_string();
    // Trimmed: the URL parser drops stray whitespace from a token, so the server echoes it bare.
    for secret in secrets.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        // Case-insensitive: a server may echo the token in another letter case.
        let re = Regex::new(&format!("(?i){}", regex::escape(secret))).expect("escaped literal");
        s = re.replace_all(&s, MASK).into_owned();
    }
    let s = APP_SEGMENT.replace_all(&s, format!("${{1}}{MASK}").as_str());
    let s = QUERY.replace_all(&s, format!("${{1}}?{MASK}").as_str());
    let s = CREDENTIAL_ASSIGN.replace_all(&s, format!("${{1}}{MASK}").as_str());
    let s = CREDENTIAL_SPACE.replace_all(&s, format!("${{1}}{MASK}").as_str());
    let s = BARE_SCHEME.replace_all(&s, format!("${{1}}{MASK}").as_str());
    let s = LONG_TOKEN.replace_all(&s, |c: &regex::Captures| {
        let m = &c[0];
        if !is_uuid(m) && m.bytes().any(|b| b.is_ascii_digit()) {
            MASK.to_string()
        } else {
            m.to_string()
        }
    });
    let one_line: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    crate::upload::http::truncate_for_log(&one_line, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "7f3a9c1e-55b2-4d0e-9a41-0c8e2b6d1f37";

    /// What a corporate proxy's 502 page looks like: it echoes the request line and URL.
    fn proxy_page() -> String {
        format!(
            "<html><head><title>502 Bad Gateway</title></head><body><h1>Bad Gateway</h1>\
             <p>The proxy could not reach https://api.bugsee.com/v2/apps/{TOKEN}/builds/baseline\
             ?package_id=com.acme.app&amp;format=ios&amp;X-Amz-Signature=deadbeefcafe1234 for you.</p>\
             <pre>GET /v2/apps/{TOKEN}/builds/baseline?package_id=x HTTP/1.1\nHost: api.bugsee.com\n\
             Authorization: Bearer zzcredabcdefghijklmnopqrstuvwx9</pre></body></html>"
        )
    }

    #[test]
    fn an_echoed_url_loses_its_token_and_query() {
        let out = body_preview(&proxy_page(), 4096, &[]);
        assert!(!out.contains(TOKEN), "{out}");
        assert!(!out.contains("deadbeef"), "{out}");
        assert!(!out.contains("package_id"), "{out}");
        assert!(!out.contains("zzcred"), "{out}");
        assert!(out.contains("/apps/REDACTED/builds/baseline"), "{out}");
        assert!(out.contains("502 Bad Gateway"), "{out}");
    }

    #[test]
    fn a_short_token_after_apps_is_masked_by_position() {
        let out = body_preview(
            "not found: /v2/apps/k3y/builds and /apps/abc/symbols",
            200,
            &[],
        );
        assert_eq!(
            out,
            "not found: /v2/apps/REDACTED/builds and /apps/REDACTED/symbols"
        );
    }

    #[test]
    fn a_known_secret_is_masked_whatever_its_shape() {
        let out = body_preview("denied for key abc in project abc", 100, &["abc"]);
        assert_eq!(out, "denied for key REDACTED in project REDACTED");
    }

    #[test]
    fn a_known_secret_is_masked_in_any_letter_case() {
        let out = body_preview(
            "Application 7F3A9C1E-55B2-4D0E-9A41-0C8E2B6D1F37 unknown",
            200,
            &[TOKEN],
        );
        assert_eq!(out, "Application REDACTED unknown");
    }

    #[test]
    fn a_secret_with_stray_whitespace_is_still_masked() {
        let out = body_preview(
            &format!("unknown app {TOKEN}"),
            200,
            &[&format!("{TOKEN}\r\n")],
        );
        assert_eq!(out, "unknown app REDACTED");
    }

    #[test]
    fn a_json_escaped_ampersand_does_not_end_the_query() {
        let out = body_preview(
            r#"{"url":"https:\/\/b.example\/k?AWSAccessKeyId=AKIA1\u0026Expires=17\u0026sig=AbCd"}"#,
            300,
            &[],
        );
        assert!(!out.contains("sig=") && !out.contains("Expires"), "{out}");
    }

    #[test]
    fn short_and_json_escaped_credential_assignments_are_masked() {
        for body in [
            r#"{"password":"abc123"}"#,
            r#"{"message":"upstream sent {\"api_key\":\"abc123xyz\"}"}"#,
            "password: abc123",
        ] {
            let out = body_preview(body, 200, &[]);
            assert!(!out.contains("abc123"), "{body} -> {out}");
        }
    }

    #[test]
    fn keyless_queries_and_fragments_on_a_url_are_masked_but_prose_marks_are_not() {
        let out = body_preview(
            "see https://x.test/cb#opaquevalue and https://x.test/cb?opaque",
            200,
            &[],
        );
        assert_eq!(
            out,
            "see https://x.test/cb?REDACTED and https://x.test/cb?REDACTED"
        );
        let prose = "Why? see issue #137 and token rejected";
        assert_eq!(body_preview(prose, 200, &[]), prose);
    }

    #[test]
    fn undashed_hex_build_ids_survive() {
        let ids =
            "mach-o 0123456789abcdef0123456789abcdef elf 0123456789abcdef0123456789abcdef01234567";
        assert_eq!(body_preview(ids, 200, &[]), ids);
    }

    #[test]
    fn an_empty_secret_is_ignored() {
        assert_eq!(body_preview("plain text", 100, &[""]), "plain text");
    }

    #[test]
    fn credential_pairs_are_masked_in_json_and_headers() {
        for body in [
            r#"{"api_key":"hunter2hunter2","error":"x"}"#,
            "token=hunter2hunter2&x=1",
            "Authorization: Basic hunter2hunter2",
            r#"{"appToken": "hunter2hunter2"}"#,
        ] {
            let out = body_preview(body, 200, &[]);
            assert!(!out.contains("hunter2"), "{body} -> {out}");
            assert!(out.contains("REDACTED"), "{body} -> {out}");
        }
    }

    #[test]
    fn json_escaped_and_encoded_slashes_after_apps_are_masked() {
        for body in [
            format!(r#"{{"url":"\/v2\/apps\/{TOKEN}\/builds"}}"#),
            format!("/v2/apps%2F{TOKEN}%2Fbuilds"),
            format!("/V2/APPS/{TOKEN}/builds"),
        ] {
            let out = body_preview(&body, 200, &[]);
            assert!(!out.contains(TOKEN), "{body} -> {out}");
        }
    }

    #[test]
    fn long_token_runs_are_masked_but_plain_words_survive() {
        let out = body_preview(
            "bad key Zm9vYmFyMTIzNDU2Nzg5MDEyMzQ and internationalizationconfiguration failed",
            200,
            &[],
        );
        assert!(!out.contains("Zm9vYmFy"), "{out}");
        assert!(out.contains("internationalizationconfiguration"), "{out}");
    }

    #[test]
    fn a_secret_straddling_the_limit_is_masked_before_truncating() {
        let body = format!("error for /v2/apps/{TOKEN}/builds");
        // A cut inside the token must not leave a recognisable prefix of it.
        let out = body_preview(&body, 30, &[]);
        assert!(!out.contains("7f3a9c1e"), "{out}");
    }

    #[test]
    fn output_is_one_line_and_bounded() {
        let out = body_preview("a\nb\r\n\tc", 100, &[]);
        assert_eq!(out, "a b   c");
        let long = body_preview(&"word ".repeat(100), 20, &[]);
        assert!(long.chars().count() <= 21, "{long}");
        assert!(long.ends_with('…'), "{long}");
    }

    #[test]
    fn ordinary_prose_is_untouched() {
        let s = "Internal Server Error: upstream timed out (code 504)";
        assert_eq!(body_preview(s, 200, &[]), s);
    }

    /// A transport error names the request URL it failed on; neither `Error::Http`'s text nor its
    /// whole `{:#}` source chain (what `main` prints) may carry it.
    #[tokio::test]
    async fn a_reqwest_error_is_converted_without_the_token_or_query() {
        let e = reqwest::Client::new()
            .get("http://127.0.0.1:1/v2/apps/k3ytoken/builds?X-Amz-Signature=sigsig")
            .send()
            .await
            .unwrap_err();
        assert!(
            e.to_string().contains("sigsig"),
            "premise: reqwest echoes the url"
        );
        let shown = format!("{:#}", anyhow::Error::from(crate::error::Error::from(e)));
        assert!(
            !shown.contains("k3ytoken") && !shown.contains("sigsig"),
            "{shown}"
        );
        assert!(shown.starts_with("HTTP error: "), "{shown}");
    }

    #[test]
    fn build_ids_and_prose_after_credential_words_survive() {
        let out = body_preview(
            "Build 3F2504E0-4F89-41D3-9A0C-0305E82C3301 already exists; invalid token provided",
            200,
            &[],
        );
        assert!(
            out.contains("3F2504E0-4F89-41D3-9A0C-0305E82C3301"),
            "{out}"
        );
        assert!(out.contains("invalid token provided"), "{out}");
    }

    #[test]
    fn schemed_credentials_are_masked_whole() {
        for body in [
            "Authorization: Token abcdef123456",
            "Bearer abcdef123456",
            "apikey abcdef123456",
            "api key: abcdef123456",
            "access_key=AKIAabcdef123456",
        ] {
            let out = body_preview(body, 200, &[]);
            assert!(!out.contains("abcdef123456"), "{body} -> {out}");
        }
    }
}
