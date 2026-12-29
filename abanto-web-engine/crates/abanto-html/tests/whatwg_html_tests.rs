//! Integration tests exercising WHATWG-inspired HTML5 parsing, error recovery,
//! DOM APIs, fragment parsing, and serialization on `abanto-html`.

use abanto_html::{
    decode_entities, parse_html, parse_html_fragment, Document, QuirksMode, Token, Tokenizer,
};

#[test]
fn whatwg_tree_construction_suite() {
    struct Case<'a> {
        name: &'a str,
        input: &'a str,
        expected_body_html: &'a str,
        quirks: QuirksMode,
    }

    let cases = [
        Case {
            name: "standards_mode_implicit_containers",
            input: "<!DOCTYPE html><p>Hello</p>",
            expected_body_html: "<p>Hello</p>",
            quirks: QuirksMode::NoQuirks,
        },
        Case {
            name: "missing_doctype_triggers_quirks_mode",
            input: "<p>Alpha<p>Beta",
            expected_body_html: "<p>Alpha</p><p>Beta</p>",
            quirks: QuirksMode::Quirks,
        },
        Case {
            name: "limited_quirks_xhtml_transitional",
            input: "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\"><p>X</p>",
            expected_body_html: "<p>X</p>",
            quirks: QuirksMode::LimitedQuirks,
        },
        Case {
            name: "list_item_implicit_closing",
            input: "<!DOCTYPE html><ul><li>One<li>Two<ul><li>Nested</ul><li>Three</ul>",
            expected_body_html: "<ul><li>One</li><li>Two<ul><li>Nested</li></ul></li><li>Three</li></ul>",
            quirks: QuirksMode::NoQuirks,
        },
        Case {
            name: "definition_list_dt_dd_recovery",
            input: "<!DOCTYPE html><dl><dt>Term<dd>Def<dt>Term2</dl>",
            expected_body_html: "<dl><dt>Term</dt><dd>Def</dd><dt>Term2</dt></dl>",
            quirks: QuirksMode::NoQuirks,
        },
        Case {
            name: "nested_heading_recovery",
            input: "<!DOCTYPE html><h1>Title<h2>Sub</h1>",
            expected_body_html: "<h1>Title</h1><h2>Sub</h2>",
            quirks: QuirksMode::NoQuirks,
        },
        Case {
            name: "adoption_agency_simple_misnesting",
            input: "<!DOCTYPE html><b>a<i>b</b>c</i>",
            expected_body_html: "<b>a<i>b</i></b><i>c</i>",
            quirks: QuirksMode::NoQuirks,
        },
        Case {
            name: "adoption_agency_block_boundary",
            input: "<!DOCTYPE html><em>1<div>2</em>3</div>",
            expected_body_html: "<em>1</em><div><em>2</em>3</div>",
            quirks: QuirksMode::NoQuirks,
        },
        Case {
            name: "foster_parenting_div_and_text_in_table",
            input: "<!DOCTYPE html><table><span>stray</span><tr><td>ok</td></tr></table>",
            expected_body_html: "<span>stray</span><table><tbody><tr><td>ok</td></tr></tbody></table>",
            quirks: QuirksMode::NoQuirks,
        },
        Case {
            name: "void_elements_no_closing_tags",
            input: "<!DOCTYPE html><p>Line1<br><hr><input type=\"text\" disabled></p>",
            expected_body_html: "<p>Line1<br></p><hr><input type=\"text\" disabled=\"\"><p></p>",
            quirks: QuirksMode::NoQuirks,
        },
    ];

    for c in &cases {
        let doc = parse_html(c.input);
        assert_eq!(doc.quirks_mode, c.quirks, "quirks mismatch on {}", c.name);
        let body = doc.body().expect("body missing");
        assert_eq!(
            doc.inner_html(body),
            c.expected_body_html,
            "DOM mismatch on {}",
            c.name
        );
    }
}

#[test]
fn whatwg_tokenizer_edge_cases() {
    // Escaped script and bogus comment recovery
    let mut tok = Tokenizer::new("<?xml pi><script>var a = '</div></scr'+'ipt>';</script><!-- a -- b -->");
    let mut kinds = Vec::new();
    loop {
        let t = tok.next_token();
        let eof = matches!(t, Token::Eof);
        kinds.push(t);
        if eof {
            break;
        }
    }
    assert!(matches!(&kinds[0], Token::Comment(s) if s.starts_with("?xml")));
    assert!(matches!(&kinds[1], Token::StartTag { name, .. } if name == "script"));

    // Windows-1252 numeric entity replacements + U+FFFD guards
    assert_eq!(decode_entities("&#128; &#147;&#148; &#0; &#xD800; &copy; &unknown;"), "€ “” \u{FFFD} \u{FFFD} © &unknown;");
}

#[test]
fn dom_full_lifecycle_fragment_and_serialization() {
    let mut doc = Document::new();
    let html = doc.create_element("html");
    let body = doc.create_element("body");
    doc.append_child(0, html);
    doc.append_child(html, body);

    let nav = doc.create_element("nav");
    doc.set_attr(nav, "id", "top-nav");
    doc.add_class(nav, "bar");
    doc.append_child(body, nav);

    assert!(doc.set_inner_html(nav, "<a href=\"/home\">Home</a><a href=\"/docs\">Docs</a>"));
    let links = doc.query_selector_all("#top-nav.bar > a[href]");
    assert_eq!(links.len(), 2);
    assert_eq!(doc.attr(links[0], "href"), Some("/home"));
    assert_eq!(doc.text_content(links[1]), "Docs");

    let cloned = doc.clone_node(links[0], true).unwrap();
    doc.prepend(nav, cloned).unwrap();
    assert_eq!(doc.children(nav).len(), 3);
    doc.remove(cloned);
    assert_eq!(doc.children(nav).len(), 2);

    // Unwrapped fragment check
    let frag = parse_html_fragment("<td>Cell A</td><td>Cell B</td>", "tr");
    let cells = frag.query_by_tag("td");
    assert_eq!(cells.len(), 2);
    assert_eq!(frag.text_content(cells[1]), "Cell B");
}
