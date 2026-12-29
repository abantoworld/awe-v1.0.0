# ABANTO Web Engine — Phase 5: `#![no_std]` HTML5 Engine & Phase 5.1 CSS Readiness

## 1. Architecture Overview (`abanto-html`)
All modules reside strictly inside `#![no_std]` (`core` + `alloc` only) with zero `std` imports and zero breakage to the 10 sibling crates (`abanto-kernel-hal`, `abanto-css`, `abanto-layout`, `abanto-js`, `abanto-wasm`, `abanto-render`, `abanto-net`, `abanto-runtime`, `abanto-media`, `abanto-sdk`) or the Ring-3 `AEP8` target (`abanto-browser-app`).

```text
abanto-web-engine/crates/abanto-html/
├── Cargo.toml
├── src/
│   ├── lib.rs            # #![no_std] crate root, public re-exports & unit test suite (6 #[test])
│   ├── entities.rs       # WHATWG numeric character reference rules (C1 WIN-1252, U+FFFD guards) & named entities
│   ├── tokenizer.rs      # Finite-state WHATWG-aligned tokenizer (Data/RCDATA/RAWTEXT/ScriptData/Plaintext/Attrs/Comment/DOCTYPE)
│   ├── tree_builder.rs   # Insertion modes, quirks detection, implicit closes, Adoption Agency, table foster parenting, fragment parser
│   └── dom.rs            # Arena-indexed DOM (Node, Document, Element, Text), traversal, selectors, cycle-safe mutation, HTML5 §13.3 serialization
└── tests/
    └── whatwg_html_tests.rs  # WHATWG-inspired tree construction, tokenizer edge-case, fragment & DOM lifecycle integration tests (3 #[test])
```

## 2. Implemented Capabilities & Honest Conformance Status

| Area | Status | Notes & Evidence |
| --- | --- | --- |
| HTML Tokenizer state machine | **PASS** | `Data`, `Rcdata`, `Rawtext`, `ScriptData`, `Plaintext`, `TagOpen`, `EndTagOpen`, `TagName`, all attribute quoting states, duplicate-attribute suppression, `SelfClosingStartTag`, comments (incl. `--!>`), DOCTYPE `PUBLIC`/`SYSTEM`. |
| Numeric & Named Entities | **PARTIAL** | Full WHATWG §13.2.5.80 Windows-1252 C1 table (`0x80..=0x9F`) + null/surrogate/`>0x10FFFF` -> `U+FFFD` + ~78 frequent named entities + legacy semicolon-less rules. Full ~2,231-entry WHATWG trie is **NOT_IMPLEMENTED**. |
| Tree Builder Insertion Modes | **PARTIAL** | `Initial`, `BeforeHtml`, `BeforeHead`, `InHead`, `AfterHead`, `InBody`, `Text`, `InTable`, `InTableBody`, `InRow`, `InCell`, `InCaption`, `AfterBody`, `AfterAfterBody`, plus `QuirksMode::{NoQuirks, Quirks, LimitedQuirks}`. |
| HTML5 Error Recovery | **PARTIAL** | Implicit `html`/`head`/`body`/`tbody`/`tr`, auto-closing `<p>`/`<li>`/`<dd>`/`<dt>`/headings, Adoption Agency Algorithm (`<b>1<i>2</b>3</i>` & block split), table foster parenting (`<table><div>x</div>...`), parse error diagnostics. |
| DOM Node / Document / Element / Text APIs | **PASS** | Arena-indexed slots (`nodes[0] = Document`, stable `NodeId` indices), `create_element/text_node/comment/doctype`, `class_list`/`add`/`remove`/`toggle_class`, `split_text`, `replace_text_data`, `normalize`, `clone_node`, `document_element`/`head`/`body`/`title`. |
| DOM Traversal, Mutation & Serialization | **PASS** | `first/last_child`, `first/last_element_child`, `previous/next_sibling`, `previous/next_element_sibling`, `ancestors`, `descendants`, `contains`, ancestor cycle-guarded `try_append_child`/`prepend`/`insert_before`/`replace_child`/`remove`, CSS queries (`query_selector`, `query_selector_all`, `closest`), `set_inner_html`, `inner_html`, `outer_html`, `serialize_document`. |
| Bare-Metal `x86_64-unknown-none` Build | **PASS** | Compiles cleanly across all 11 workspace crates and `abanto-browser-app` `.aep` target under `nightly-2025-02-01`. |
| Live Kernel / QEMU / Browser Execution | **NOT_TESTED** | `qemu-system-x86_64` and Kernel V8.3 capability extensions (`AppContextV2Tail`) are unavailable in container; `/tmp/abanto-kernel-v8.1` remains unmodified. |

## 3. Incomplete HTML5 Standards (Explicit Backlog)
- **Full WHATWG Named Character Reference Trie**: ~2,231 entities (`&CounterClockwiseContourIntegral;`, etc.) — currently 78 core entities covered.
- **Foreign Content (SVG / MathML)**: Namespace switching (`in foreign content`), camelCase attribute/tag fixups (`viewBox`, `foreignObject`), and integration points — **NOT_IMPLEMENTED**.
- **`<template>` Insertion Mode**: `template_insertion_modes` stack and inert `DocumentFragment` content container — **NOT_IMPLEMENTED**.
- **Byte-Stream Encoding Prescanner & Transcoder**: UTF-16 BOM sniffing, `<meta charset=...>` prescan, ISO-8859-2/Windows-1252 byte decoding — assumes UTF-8 `&str` input.
- **`<select>` / `<colgroup>` / `<frameset>` Specialized Modes**: `<select>` optgroup/option special rules & `<colgroup>`/`<col>` dedicated mode — **NOT_IMPLEMENTED**.
- **Speculative / Re-entrant Parser (`document.write`)**: Pausing tokenizer for synchronous `<script>` execution — **NOT_IMPLEMENTED**.
- **Shadow DOM, Custom Elements & Full HTML Form Controls**: Autonomous custom element upgrade reactions & constraint validation DOM interfaces — **NOT_IMPLEMENTED**.

## 4. Phase 5.1 CSS Implementation Preparation
The `abanto-html` DOM exposes everything required for Phase 5.1 (`abanto-css` expansion):
1. **Rich Selector Tree Navigation**: `parent()`, `previous_element_sibling()`, `next_element_sibling()`, `first_element_child()`, `last_element_child()`, and `attributes()` are zero-allocation or bounded-slice primitives ready for combinators (`>`, `+`, `~`), attribute operators (`~=`, `|=`, `^=`, `$=`, `*=`), and structural pseudo-classes (`:first-child`, `:last-child`, `:nth-child(an+b)`, `:not(...)`, `:root`).
2. **Quirks Mode Flag (`doc.quirks_mode`)**: Ready for CSS unitless length quirk (`width: 100` in Quirks mode) and hashless hex color quirk (`color: ff0000`).
3. **External `<link rel="stylesheet">` Hook**: `doc.query_by_tag("link")` + `doc.attr(id, "rel")` + `doc.attr(id, "href")` directly exposes external stylesheets alongside `doc.extract_raw_blocks("style")`.
4. **Element `class_list` / `id_attr` / Inline `style` Attribute**: Indexed cleanly with lowercase attribute normalization and HTML entity decoding inside attribute values.
5. **Cascade Separation Recommendation for Phase 5.1**: Split CSS into `css_tokenizer`, `selector_matcher` (moving complex matching out of `abanto-html` / sharing engine rules), `cascade` (`!important`, origin `UA < Author`, specificity `(id, class/attr/pseudo-class, type/pseudo-element)`, inheritance, `var()` fallback resolution), and `@media`/`@keyframes`/`@font-face` at-rule ASTs.
