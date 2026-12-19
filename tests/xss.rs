//! XSS corpus. Every payload here bypassed the hand written sanitizer at 3.1.1.

use toxi_security::{sanitize_html, strip_tags};

fn clean(input: &str) -> String {
    sanitize_html(input).to_ascii_lowercase()
}

#[test]
fn unquoted_event_handler() {
    let out = clean(r#"<img src=x onerror=alert(1)>"#);
    assert!(!out.contains("onerror"), "{out}");
}

#[test]
fn svg_onload_unquoted() {
    let out = clean(r#"<svg onload=alert(1)>"#);
    assert!(!out.contains("onload"), "{out}");
}

#[test]
fn handler_outside_the_known_list() {
    let out = clean(r#"<details open ontoggle="alert(1)">x</details>"#);
    assert!(!out.contains("ontoggle"), "{out}");
}

#[test]
fn pointer_handler_outside_the_known_list() {
    let out = clean(r#"<body onpointerover="alert(1)">x</body>"#);
    assert!(!out.contains("onpointerover"), "{out}");
}

// stripping one handler used to splice a new one together
#[test]
fn removal_must_not_build_a_new_handler() {
    let out = clean(r#"<img src=x onerronclick="x"or=alert(1)>"#);
    assert!(!out.contains("onerror"), "{out}");
}

#[test]
fn scheme_removal_must_not_rebuild_the_scheme() {
    let out = clean(r#"<a href="javascrjavascript:ipt:alert(1)">x</a>"#);
    assert!(!out.contains("javascript:"), "{out}");
}

#[test]
fn entity_encoded_scheme() {
    let out = clean(r#"<a href="&#106;avascript:alert(1)">x</a>"#);
    assert!(!out.contains("avascript"), "{out}");
}

#[test]
fn tab_entity_inside_scheme() {
    let out = clean(r#"<a href="java&#9;script:alert(1)">x</a>"#);
    assert!(!out.contains("script:"), "{out}");
}

#[test]
fn nested_tag_removal_must_not_rebuild_the_tag() {
    let out = clean(r#"<scr<script>ipt>alert(1)</scr</script>ipt>alert(1)//"#);
    assert!(!out.contains("<script"), "{out}");
}

#[test]
fn mxss_through_foreign_content() {
    let payload = r#"<math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>"#;
    let out = clean(payload);
    assert!(!out.contains("onerror"), "{out}");
}

#[test]
fn noscript_reparse() {
    let payload = r#"<noscript><p title="</noscript><img src=x onerror=alert(1)>">"#;
    let out = clean(payload);
    assert!(!out.contains("onerror"), "{out}");
}

#[test]
fn svg_animate_handler() {
    let out = clean(r#"<svg><animate onbegin=alert(1) attributeName=x dur=1s>"#);
    assert!(!out.contains("onbegin"), "{out}");
}

#[test]
fn data_url() {
    let out = clean(r#"<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">x</a>"#);
    assert!(!out.contains("data:text/html"), "{out}");
}

#[test]
fn newline_before_equals() {
    let out = clean("<img src=x onerror\n=alert(1)>");
    assert!(!out.contains("onerror"), "{out}");
}

#[test]
fn vbscript_rebuild() {
    let out = clean(r#"<a href="vbscrvbscript:ipt:msgbox(1)">x</a>"#);
    assert!(!out.contains("vbscript:"), "{out}");
}

#[test]
fn benign_markup_survives() {
    let out = sanitize_html("<p>Hello <b>world</b></p>");
    assert!(out.contains("<b>world</b>"), "{out}");
    assert!(out.contains("Hello"), "{out}");
}

#[test]
fn ordinary_links_survive() {
    let out = sanitize_html(r#"<a href="https://example.com">site</a>"#);
    assert!(out.contains("https://example.com"), "{out}");
}

// strip_tags output used to carry a bare quote straight out of a tag, which
// breaks out of any attribute it lands in
#[test]
fn strip_tags_output_is_attribute_safe() {
    let out = strip_tags(r#"<b c=">" onerror="alert(1)" d=">"#);
    assert!(!out.contains('"'), "{out}");
    assert!(!out.to_ascii_lowercase().contains("onerror="), "{out}");
}

#[test]
fn strip_tags_drops_script_content() {
    let out = strip_tags("<script>alert(1)</script>hello");
    assert_eq!(out.trim(), "hello");
}

#[test]
fn strip_tags_keeps_text() {
    assert_eq!(strip_tags("<p>Hello</p>"), "Hello");
    assert_eq!(strip_tags("<b>Bold</b> text"), "Bold text");
}
