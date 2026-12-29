#![no_std]
//! ABANTO HTML5 Engine (`#![no_std]`, `core` + `alloc`)
//!
//! Architecture:
//!   - `entities`: WHATWG numeric character reference mapping (C1 WIN-1252, U+FFFD guards) & common named entities.
//!   - `tokenizer`: Finite-state HTML5 tokenizer (Data, RCDATA, RAWTEXT, ScriptData, Plaintext, attributes, comments, DOCTYPE).
//!   - `tree_builder`: Insertion modes, implicit element recovery, active formatting / Adoption Agency, table foster parenting, fragment parsing.
//!   - `dom`: Arena-indexed DOM (`Document`, `DomNode`, `Element`, `Text`, traversal, selector queries, cycle-safe mutations, HTML5 §13.3 serialization).

extern crate alloc;

pub mod dom;
pub mod entities;
pub mod tokenizer;
pub mod tree_builder;

pub use dom::{
    is_raw_serialization_element, is_void_element, Attribute, DoctypeInfo, Document, DomNode,
    NodeData, NodeId, ParseError, QuirksMode,
};
pub use entities::{consume_char_ref, decode_entities, decode_entities_ctx, lookup_named_entity};
pub use tokenizer::{Token, Tokenizer, TokenizerState};
pub use tree_builder::{
    parse_html, parse_html_fragment, parse_html_with_limits, HtmlParseLimits, InsertionMode,
    TreeBuilder,
};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn tokenize_all(input: &str) -> Vec<Token> {
        let mut tok = Tokenizer::new(input);
        let mut out = Vec::new();
        loop {
            let t = tok.next_token();
            let done = matches!(t, Token::Eof);
            out.push(t);
            if done {
                break;
            }
        }
        out
    }

    #[test]
    fn tokenizer_handles_attrs_entities_comments_and_doctype() {
        let html = "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01//EN\" 'http://example.com'><!-- c1 --!><div id=main data-x=\"a&amp;b\" data-x=\"dup\" disabled empty=''>hi &euro; &#x80; &#0;</div>";
        let tokens = tokenize_all(html);
        assert!(matches!(
            &tokens[0],
            Token::Doctype {
                name: Some(n),
                public_id: Some(_),
                system_id: Some(_),
                force_quirks: false
            } if n == "html"
        ));
        assert!(matches!(&tokens[1], Token::Comment(c) if c == " c1 "));
        match &tokens[2] {
            Token::StartTag { name, attrs, .. } => {
                assert_eq!(name, "div");
                assert_eq!(attrs[0].name, "id");
                assert_eq!(attrs[0].value, "main");
                assert_eq!(attrs[1].name, "data-x");
                assert_eq!(attrs[1].value, "a&b");
                assert_eq!(attrs.iter().filter(|a| a.name == "data-x").count(), 1);
                assert!(attrs.iter().any(|a| a.name == "disabled" && a.value.is_empty()));
                assert!(attrs.iter().any(|a| a.name == "empty" && a.value.is_empty()));
            }
            other => panic!("Expected StartTag, got {:?}", other),
        }
        assert!(matches!(&tokens[3], Token::Text(t) if t == "hi € € \u{FFFD}"));
    }

    #[test]
    fn tree_builder_implicit_structure_and_p_autoclosing() {
        let doc = parse_html("<p>One<p>Two<div>Block</div><hr><img src=a.png>");
        let html_id = doc.document_element().unwrap();
        assert_eq!(doc.tag_name(html_id), Some("html"));
        assert!(doc.head().is_some());
        let body_id = doc.body().unwrap();
        assert_eq!(doc.tag_name(body_id), Some("body"));
        assert_eq!(doc.quirks_mode, QuirksMode::Quirks);

        let ps = doc.query_by_tag("p");
        assert_eq!(ps.len(), 2);
        // Second <p> is implicitly closed by <div>, so <div> is sibling of <p>, not child
        assert_eq!(doc.parent(ps[1]), Some(body_id));
        let div_id = doc.query_by_tag("div")[0];
        assert_eq!(doc.parent(div_id), Some(body_id));
        assert_eq!(doc.children(ps[1]).len(), 1); // just "Two"
        assert_eq!(doc.text_content(ps[0]), "One");
        assert_eq!(doc.text_content(ps[1]), "Two");
    }

    #[test]
    fn tree_builder_adoption_agency_formatting_recovery() {
        let doc = parse_html("<!DOCTYPE html><b>1<i>2</b>3</i>");
        assert_eq!(doc.quirks_mode, QuirksMode::NoQuirks);
        let body = doc.body().unwrap();
        assert_eq!(doc.inner_html(body), "<b>1<i>2</i></b><i>3</i>");

        let doc2 = parse_html("<!DOCTYPE html><b>1<p>2</b>3</p>");
        let body2 = doc2.body().unwrap();
        assert_eq!(doc2.inner_html(body2), "<b>1</b><p><b>2</b>3</p>");
    }

    #[test]
    fn tree_builder_table_implicit_tbody_and_foster_parenting() {
        let doc = parse_html("<!DOCTYPE html><table><div>foster</div><tr><td>cell</td></tr></table>");
        let body = doc.body().unwrap();
        let children = doc.children(body);
        assert_eq!(doc.tag_name(children[0]), Some("div"));
        assert_eq!(doc.text_content(children[0]), "foster");
        assert_eq!(doc.tag_name(children[1]), Some("table"));
        let td = doc.query_by_tag("td")[0];
        let tr = doc.parent(td).unwrap();
        let tbody = doc.parent(tr).unwrap();
        assert_eq!(doc.tag_name(tbody), Some("tbody"));
        assert_eq!(doc.text_content(td), "cell");
        assert!(!doc.errors.is_empty());
    }

    #[test]
    fn parses_dom_and_raw_style_and_script() {
        let doc = parse_html("<!DOCTYPE html><html><head><title>A &amp; B</title><style>p { color: #111; }</style><script>if (a < b) { x = '<span>'; }</script></head><body><h1 id=\"t\">Hello &amp; World</h1><p>One<p>Two</body></html>");
        assert_eq!(doc.title(), "A & B");
        let h1 = doc.get_element_by_id("t").unwrap();
        assert_eq!(doc.text_content(h1), "Hello & World");
        assert_eq!(doc.extract_raw_blocks("style"), "p { color: #111; }");
        assert_eq!(doc.extract_raw_blocks("script"), "if (a < b) { x = '<span>'; }");
        assert_eq!(doc.query_by_tag("p").len(), 2);
    }

    #[test]
    fn dom_traversal_mutation_selector_and_serialization() {
        let mut doc = parse_html("<!DOCTYPE html><div id='app' class='box active'><p class='lead'>A</p><p>B</p></div>");
        let app = doc.query_selector("#app.box.active").unwrap();
        let lead = doc.query_selector("div.box > p.lead").unwrap();
        assert_eq!(doc.text_content(lead), "A");
        assert_eq!(doc.closest(lead, "div.box"), Some(app));
        assert_eq!(doc.next_element_sibling(lead).map(|id| doc.text_content(id)).as_deref(), Some("B"));

        // Cycle prevention
        assert!(doc.try_append_child(lead, app).is_err());

        // Class list & Text node manipulation + normalize
        assert!(doc.add_class(app, "ready"));
        assert!(!doc.toggle_class(app, "active"));
        assert!(doc.has_class(app, "ready"));
        assert!(!doc.has_class(app, "active"));

        let t1 = doc.create_text_node("Hello");
        let t2 = doc.create_text_node(" ");
        let t3 = doc.create_text_node("World");
        let span = doc.create_element("span");
        doc.append_child(span, t1);
        doc.append_child(span, t2);
        doc.append_child(span, t3);
        assert_eq!(doc.children(span).len(), 3);
        doc.normalize(span);
        assert_eq!(doc.children(span).len(), 1);
        let right = doc.split_text(doc.first_child(span).unwrap(), 6).unwrap();
        assert_eq!(doc.text_data(right), Some("World"));

        // Fragment / innerHTML mutation & HTML5 serialization
        assert!(doc.set_inner_html(app, "<span>1 &lt; 2</span><br>"));
        assert_eq!(doc.inner_html(app), "<span>1 &lt; 2</span><br>");
        assert_eq!(
            doc.query_selector_all("body > div > span").len(),
            1
        );
    }
}
