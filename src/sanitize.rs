//! HTML sanitizing and escaping.
//!
//! [`escape_html`] is always here. `sanitize_html` and `strip_tags` need
//! the `sanitize` feature, which pulls in ammonia and its HTML parser.
//!
//! They run on [`ammonia`](https://docs.rs/ammonia), which parses with
//! html5ever, the same parser Servo uses. That matters more than the
//! allowlist: a sanitizer that scans text with string matching sees a
//! different document than the browser does when it reparses the output, and
//! every mutation XSS lives in that gap.
//!
//! Before 4.0.0 both functions were hand written string passes. They were
//! bypassable and, worse, could assemble a payload out of input that did not
//! contain one. See the changelog.

#[cfg(feature = "sanitize")]
use ammonia::Builder;
#[cfg(feature = "sanitize")]
use std::sync::OnceLock;

/// Escape the five HTML special characters.
///
/// Safe for text between tags and for a value inside a `"` or `'` quoted
/// attribute. Nothing else.
///
/// It is **not** enough for:
///
/// - an unquoted attribute, where a space is all an attacker needs:
///   `<a href=VALUE>` with `x onmouseover=alert(1)` still breaks out
/// - a URL attribute, where `javascript:alert(1)` contains nothing to escape
/// - anything inside `<script>`, `<style>` or an event handler, which are
///   JavaScript and CSS contexts, not HTML ones
///
/// Escaping twice gives you visible `&amp;lt;`, so escape at the point of
/// output and only there.
///
/// ```
/// use toxi_security::escape_html;
///
/// assert_eq!(escape_html("<script>"), "&lt;script&gt;");
/// assert_eq!(escape_html(r#""quoted""#), "&quot;quoted&quot;");
/// assert_eq!(escape_html("a & b"), "a &amp; b");
///
/// // and it is not idempotent
/// assert_eq!(escape_html(&escape_html("<a>")), "&amp;lt;a&amp;gt;");
/// ```
#[must_use]
pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Sanitize untrusted HTML down to a safe fragment, keeping formatting.
///
/// Use this for user submitted HTML you want to render as HTML. If you only
/// want the words, use [`strip_tags`]. If you are putting a value into an
/// attribute or into text, use [`escape_html`].
///
/// What survives, which is ammonia's default allowlist:
///
/// - common formatting, lists, tables, `<img>`, `<a>`, headings, `<div>` and
///   `<span>`
/// - `href` and `src`, when the scheme is one of http, https, mailto, tel and
///   a short list of other non scripting schemes
/// - `lang` and `title` on anything, plus a per tag attribute list
///
/// What does not:
///
/// - `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<form>`,
///   `<svg>`, `<math>` and everything else off the list. For `<script>` and
///   `<style>` the text inside goes too; for the rest the text is kept and
///   the tag dropped
/// - every `on*` handler, because the allowlist names what is permitted
///   rather than guessing at what is dangerous
/// - `javascript:`, `vbscript:` and `data:` URLs, however they are spelled,
///   since the URL is parsed before the scheme is checked
/// - HTML comments
///
/// Links come back with `rel="noopener noreferrer"`. Relative URLs are passed
/// through unchanged, so if you render user HTML on a page where a relative
/// link means something, resolve it yourself first.
///
/// This is deliberately not configurable. If you need a different allowlist,
/// depend on `ammonia` directly and build one; wrapping it here would only
/// add a second thing to keep correct.
///
/// ```
/// use toxi_security::sanitize_html;
///
/// // formatting survives
/// assert_eq!(sanitize_html("<p>hi <b>there</b></p>"), "<p>hi <b>there</b></p>");
///
/// // handlers do not, quoted or not
/// assert_eq!(sanitize_html("<img src=x onerror=alert(1)>"), r#"<img src="x">"#);
///
/// // script and style lose their text with the tag
/// assert_eq!(sanitize_html("a<script>alert(1)</script>b"), "ab");
///
/// // other disallowed tags are unwrapped and their text kept
/// assert_eq!(sanitize_html("<iframe src=x>inner</iframe>"), "inner");
///
/// // a scripting URL is dropped, the link is not
/// assert_eq!(
///     sanitize_html(r#"<a href="javascript:alert(1)">x</a>"#),
///     r#"<a rel="noopener noreferrer">x</a>"#
/// );
///
/// // class, id and style are off the attribute list
/// assert_eq!(
///     sanitize_html(r#"<p class="x" id="y" style="color:red">p</p>"#),
///     "<p>p</p>"
/// );
/// ```
/// Needs the `sanitize` feature.
#[cfg(feature = "sanitize")]
#[must_use]
pub fn sanitize_html(s: &str) -> String {
    ammonia::clean(s)
}

/// Remove every tag and keep the text.
///
/// The text of `<script>` and `<style>` is dropped with the tag; everything
/// else keeps its words. The result is an HTML fragment, not plain text:
/// `&`, `<`, `>` and both quote characters come back escaped, so it is safe
/// to drop into text or into a quoted attribute. If you want the characters
/// themselves, for a search index or a plain text mail part, decode the
/// entities after this.
///
/// ```
/// use toxi_security::strip_tags;
///
/// assert_eq!(strip_tags("<b>Bold</b> text"), "Bold text");
/// assert_eq!(strip_tags("<script>alert(1)</script>hi"), "hi");
///
/// // entities, not characters
/// assert_eq!(strip_tags("a &amp; b < c"), "a &amp; b &lt; c");
///
/// // nothing escapes out of a tag, however the quoting is arranged
/// assert_eq!(strip_tags(r#"<b c=">" onerror="alert(1)" d=">"#), "");
/// ```
/// Needs the `sanitize` feature.
#[cfg(feature = "sanitize")]
#[must_use]
pub fn strip_tags(s: &str) -> String {
    static TEXT_ONLY: OnceLock<Builder<'static>> = OnceLock::new();
    let cleaned = TEXT_ONLY.get_or_init(Builder::empty).clean(s).to_string();

    // ammonia escapes text for a text position, which leaves bare quotes.
    // Escape those too so the result is also safe inside an attribute.
    cleaned.replace('"', "&quot;").replace('\'', "&#x27;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_html() {
        assert_eq!(escape_html("<script>"), "&lt;script&gt;");
        assert_eq!(escape_html("\"hello\""), "&quot;hello&quot;");
        assert_eq!(escape_html("a & b"), "a &amp; b");
    }

    #[cfg(feature = "sanitize")]
    #[test]
    fn test_strip_tags() {
        assert_eq!(strip_tags("<p>Hello</p>"), "Hello");
        assert_eq!(strip_tags("<b>Bold</b> text"), "Bold text");
    }

    #[cfg(feature = "sanitize")]
    #[test]
    fn test_sanitize_html() {
        let input = "<p>Hello</p><script>alert('xss')</script>";
        let sanitized = sanitize_html(input);
        assert!(!sanitized.contains("script"));
        assert!(!sanitized.contains("alert"));
    }

    #[cfg(feature = "sanitize")]
    #[test]
    fn sanitize_handles_unicode_without_corruption() {
        let input = "Привет<script>alert(1)</script>世界";
        let sanitized = sanitize_html(input);
        assert_eq!(sanitized, "Привет世界");
    }

    #[cfg(feature = "sanitize")]
    #[test]
    fn sanitize_removes_case_insensitive_js_scheme() {
        let input = r#"<a href="JaVaScRiPt:alert(1)">x</a>"#;
        let sanitized = sanitize_html(input);
        assert!(!sanitized.to_lowercase().contains("javascript:"));
    }
}
