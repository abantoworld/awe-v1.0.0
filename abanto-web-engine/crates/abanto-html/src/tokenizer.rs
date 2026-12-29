//! WHATWG-Inspired HTML5 Tokenizer State Machine (`#![no_std]`, `core` + `alloc`)
//!
//! Covers Data, RCDATA, RAWTEXT, ScriptData (+ Escaped), Plaintext, TagOpen,
//! EndTagOpen, TagName, full attribute value quoting states, SelfClosingStartTag,
//! Comments (with `--!>` handling), and DOCTYPE Public/System identifiers.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::dom::{Attribute, ParseError};
use crate::entities::consume_char_ref;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenizerState {
    Data,
    Rcdata,
    Rawtext,
    ScriptData,
    Plaintext,
    TagOpen,
    EndTagOpen,
    TagName,
    RcdataLessThanSign,
    RcdataEndTagOpen,
    RcdataEndTagName,
    RawtextLessThanSign,
    RawtextEndTagOpen,
    RawtextEndTagName,
    ScriptDataLessThanSign,
    ScriptDataEndTagOpen,
    ScriptDataEndTagName,
    BeforeAttributeName,
    AttributeName,
    AfterAttributeName,
    BeforeAttributeValue,
    AttributeValueDoubleQuoted,
    AttributeValueSingleQuoted,
    AttributeValueUnquoted,
    AfterAttributeValueQuoted,
    SelfClosingStartTag,
    BogusComment,
    MarkupDeclarationOpen,
    CommentStart,
    CommentStartDash,
    Comment,
    CommentEndDash,
    CommentEnd,
    CommentEndBang,
    Doctype,
    BeforeDoctypeName,
    DoctypeName,
    AfterDoctypeName,
    AfterDoctypePublicKeyword,
    BeforeDoctypePublicIdentifier,
    DoctypePublicIdentifierDoubleQuoted,
    DoctypePublicIdentifierSingleQuoted,
    AfterDoctypePublicIdentifier,
    BetweenDoctypePublicAndSystemIdentifiers,
    AfterDoctypeSystemKeyword,
    BeforeDoctypeSystemIdentifier,
    DoctypeSystemIdentifierDoubleQuoted,
    DoctypeSystemIdentifierSingleQuoted,
    AfterDoctypeSystemIdentifier,
    BogusDoctype,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Doctype {
        name: Option<String>,
        public_id: Option<String>,
        system_id: Option<String>,
        force_quirks: bool,
    },
    StartTag {
        name: String,
        attrs: Vec<Attribute>,
        self_closing: bool,
    },
    EndTag {
        name: String,
    },
    Comment(String),
    Text(String),
    Eof,
}

pub struct Tokenizer<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    pub state: TokenizerState,
    return_state: TokenizerState,
    raw_tag_expected: &'static str,
    last_start_tag: String,

    // In-flight tag builder
    is_end_tag: bool,
    tag_name: String,
    self_closing: bool,
    attrs: Vec<Attribute>,
    cur_attr_name: String,
    cur_attr_value: String,
    has_cur_attr: bool,

    // In-flight comment/doctype/text
    buf: String,
    tmp_buf: String,
    doctype_name: Option<String>,
    doctype_public: Option<String>,
    doctype_system: Option<String>,
    doctype_force_quirks: bool,
    text_run: String,

    pub errors: Vec<ParseError>,
}

impl<'a> Tokenizer<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            state: TokenizerState::Data,
            return_state: TokenizerState::Data,
            raw_tag_expected: "",
            last_start_tag: String::new(),
            is_end_tag: false,
            tag_name: String::new(),
            self_closing: false,
            attrs: Vec::new(),
            cur_attr_name: String::new(),
            cur_attr_value: String::new(),
            has_cur_attr: false,
            buf: String::new(),
            tmp_buf: String::new(),
            doctype_name: None,
            doctype_public: None,
            doctype_system: None,
            doctype_force_quirks: false,
            text_run: String::new(),
            errors: Vec::new(),
        }
    }

    pub fn set_state_for_raw_element(&mut self, state: TokenizerState, tag: &'static str) {
        self.state = state;
        self.raw_tag_expected = tag;
    }

    fn err(&mut self, code: &'static str, msg: &str) {
        self.errors.push(ParseError {
            code,
            offset: self.pos,
            message: msg.to_string(),
        });
    }

    fn peek_byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        if self.pos >= self.bytes.len() {
            return None;
        }
        let ch = self.input[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn starts_with_ci(&self, pat: &str) -> bool {
        let rest = &self.input[self.pos..];
        rest.len() >= pat.len() && rest[..pat.len()].eq_ignore_ascii_case(pat)
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.input[self.pos..].starts_with(pat)
    }

    fn flush_text(&mut self) -> Option<Token> {
        if self.text_run.is_empty() {
            None
        } else {
            Some(Token::Text(core::mem::take(&mut self.text_run)))
        }
    }

    fn start_new_tag(&mut self, end: bool) {
        self.is_end_tag = end;
        self.tag_name.clear();
        self.self_closing = false;
        self.attrs.clear();
        self.cur_attr_name.clear();
        self.cur_attr_value.clear();
        self.has_cur_attr = false;
    }

    fn finish_attr(&mut self) {
        if !self.has_cur_attr {
            return;
        }
        let name = core::mem::take(&mut self.cur_attr_name);
        let value = core::mem::take(&mut self.cur_attr_value);
        self.has_cur_attr = false;
        if name.is_empty() {
            return;
        }
        if self.attrs.iter().any(|a| a.name == name) {
            self.err("duplicate-attribute", "Duplicate attribute ignored");
        } else {
            self.attrs.push(Attribute { name, value });
        }
    }

    fn emit_current_tag(&mut self) -> Token {
        self.finish_attr();
        let name = core::mem::take(&mut self.tag_name);
        if self.is_end_tag {
            if self.self_closing {
                self.err("end-tag-with-trailing-solidus", "End tag had />");
            }
            if !self.attrs.is_empty() {
                self.err("end-tag-with-attributes", "End tag had attributes");
                self.attrs.clear();
            }
            Token::EndTag { name }
        } else {
            self.last_start_tag = name.clone();
            Token::StartTag {
                name,
                attrs: core::mem::take(&mut self.attrs),
                self_closing: self.self_closing,
            }
        }
    }

    fn emit_doctype(&mut self) -> Token {
        Token::Doctype {
            name: self.doctype_name.take(),
            public_id: self.doctype_public.take(),
            system_id: self.doctype_system.take(),
            force_quirks: self.doctype_force_quirks,
        }
    }

    fn consume_char_ref_into(&mut self, in_attr: bool) -> String {
        if let Some((decoded, consumed, parse_err)) =
            consume_char_ref(&self.input[self.pos..], in_attr)
        {
            if parse_err {
                self.err("character-reference", "Malformed or replacement character reference");
            }
            self.pos += consumed;
            decoded
        } else {
            String::from("&")
        }
    }

    /// Advances the tokenizer state machine until the next complete `Token` (or `Token::Eof`).
    pub fn next_token(&mut self) -> Token {
        loop {
            match self.state {
                TokenizerState::Data => match self.next_char() {
                    None => {
                        if let Some(t) = self.flush_text() {
                            return t;
                        }
                        return Token::Eof;
                    }
                    Some('<') => {
                        if let Some(t) = self.flush_text() {
                            self.state = TokenizerState::TagOpen;
                            return t;
                        }
                        self.state = TokenizerState::TagOpen;
                    }
                    Some('&') => {
                        let s = self.consume_char_ref_into(false);
                        self.text_run.push_str(&s);
                    }
                    Some('\0') => {
                        self.err("unexpected-null-character", "Null byte in data state");
                        self.text_run.push('\u{FFFD}');
                    }
                    Some(c) => self.text_run.push(c),
                },

                TokenizerState::Rcdata => match self.next_char() {
                    None => {
                        if let Some(t) = self.flush_text() {
                            return t;
                        }
                        return Token::Eof;
                    }
                    Some('&') => {
                        let s = self.consume_char_ref_into(false);
                        self.text_run.push_str(&s);
                    }
                    Some('<') => {
                        self.return_state = TokenizerState::Rcdata;
                        self.state = TokenizerState::RcdataLessThanSign;
                    }
                    Some('\0') => {
                        self.err("unexpected-null-character", "Null byte in RCDATA");
                        self.text_run.push('\u{FFFD}');
                    }
                    Some(c) => self.text_run.push(c),
                },

                TokenizerState::RcdataLessThanSign => {
                    if self.peek_byte() == Some(b'/') {
                        self.pos += 1;
                        self.tmp_buf.clear();
                        self.state = TokenizerState::RcdataEndTagOpen;
                    } else {
                        self.text_run.push('<');
                        self.state = TokenizerState::Rcdata;
                    }
                }

                TokenizerState::RcdataEndTagOpen => {
                    if matches!(self.peek_byte(), Some(b) if b.is_ascii_alphabetic()) {
                        self.start_new_tag(true);
                        self.state = TokenizerState::RcdataEndTagName;
                    } else {
                        self.text_run.push_str("</");
                        self.state = TokenizerState::Rcdata;
                    }
                }

                TokenizerState::RcdataEndTagName => {
                    let appropriate = self.tag_name == self.raw_tag_expected;
                    match self.peek_byte() {
                        Some(b) if b.is_ascii_whitespace() && appropriate => {
                            self.pos += 1;
                            if let Some(t) = self.flush_text() {
                                self.state = TokenizerState::BeforeAttributeName;
                                return t;
                            }
                            self.state = TokenizerState::BeforeAttributeName;
                        }
                        Some(b'/') if appropriate => {
                            self.pos += 1;
                            if let Some(t) = self.flush_text() {
                                self.state = TokenizerState::SelfClosingStartTag;
                                return t;
                            }
                            self.state = TokenizerState::SelfClosingStartTag;
                        }
                        Some(b'>') if appropriate => {
                            if let Some(t) = self.flush_text() {
                                return t;
                            }
                            self.pos += 1;
                            self.state = TokenizerState::Data;
                            return self.emit_current_tag();
                        }
                        Some(b) if b.is_ascii_alphabetic() => {
                            let c = self.next_char().unwrap();
                            self.tag_name.push(c.to_ascii_lowercase());
                            self.tmp_buf.push(c);
                        }
                        _ => {
                            self.text_run.push_str("</");
                            self.text_run.push_str(&self.tmp_buf);
                            self.state = TokenizerState::Rcdata;
                        }
                    }
                }

                TokenizerState::Rawtext | TokenizerState::ScriptData => {
                    let is_script = self.state == TokenizerState::ScriptData;
                    match self.next_char() {
                        None => {
                            if let Some(t) = self.flush_text() {
                                return t;
                            }
                            return Token::Eof;
                        }
                        Some('<') => {
                            self.state = if is_script {
                                TokenizerState::ScriptDataLessThanSign
                            } else {
                                TokenizerState::RawtextLessThanSign
                            };
                        }
                        Some('\0') => {
                            self.err("unexpected-null-character", "Null byte in rawtext/script");
                            self.text_run.push('\u{FFFD}');
                        }
                        Some(c) => self.text_run.push(c),
                    }
                }

                TokenizerState::RawtextLessThanSign | TokenizerState::ScriptDataLessThanSign => {
                    let is_script = self.state == TokenizerState::ScriptDataLessThanSign;
                    if self.peek_byte() == Some(b'/') {
                        self.pos += 1;
                        self.tmp_buf.clear();
                        self.state = if is_script {
                            TokenizerState::ScriptDataEndTagOpen
                        } else {
                            TokenizerState::RawtextEndTagOpen
                        };
                    } else {
                        self.text_run.push('<');
                        self.state = if is_script {
                            TokenizerState::ScriptData
                        } else {
                            TokenizerState::Rawtext
                        };
                    }
                }

                TokenizerState::RawtextEndTagOpen | TokenizerState::ScriptDataEndTagOpen => {
                    let is_script = self.state == TokenizerState::ScriptDataEndTagOpen;
                    if matches!(self.peek_byte(), Some(b) if b.is_ascii_alphabetic()) {
                        self.start_new_tag(true);
                        self.state = if is_script {
                            TokenizerState::ScriptDataEndTagName
                        } else {
                            TokenizerState::RawtextEndTagName
                        };
                    } else {
                        self.text_run.push_str("</");
                        self.state = if is_script {
                            TokenizerState::ScriptData
                        } else {
                            TokenizerState::Rawtext
                        };
                    }
                }

                TokenizerState::RawtextEndTagName | TokenizerState::ScriptDataEndTagName => {
                    let is_script = self.state == TokenizerState::ScriptDataEndTagName;
                    let appropriate = self.tag_name == self.raw_tag_expected;
                    match self.peek_byte() {
                        Some(b) if b.is_ascii_whitespace() && appropriate => {
                            if let Some(t) = self.flush_text() {
                                return t;
                            }
                            self.pos += 1;
                            self.state = TokenizerState::BeforeAttributeName;
                        }
                        Some(b'/') if appropriate => {
                            if let Some(t) = self.flush_text() {
                                return t;
                            }
                            self.pos += 1;
                            self.state = TokenizerState::SelfClosingStartTag;
                        }
                        Some(b'>') if appropriate => {
                            if let Some(t) = self.flush_text() {
                                return t;
                            }
                            self.pos += 1;
                            self.state = TokenizerState::Data;
                            return self.emit_current_tag();
                        }
                        Some(b) if b.is_ascii_alphabetic() => {
                            let c = self.next_char().unwrap();
                            self.tag_name.push(c.to_ascii_lowercase());
                            self.tmp_buf.push(c);
                        }
                        _ => {
                            self.text_run.push_str("</");
                            self.text_run.push_str(&self.tmp_buf);
                            self.state = if is_script {
                                TokenizerState::ScriptData
                            } else {
                                TokenizerState::Rawtext
                            };
                        }
                    }
                }

                TokenizerState::Plaintext => match self.next_char() {
                    None => {
                        if let Some(t) = self.flush_text() {
                            return t;
                        }
                        return Token::Eof;
                    }
                    Some('\0') => {
                        self.err("unexpected-null-character", "Null byte in plaintext");
                        self.text_run.push('\u{FFFD}');
                    }
                    Some(c) => self.text_run.push(c),
                },

                TokenizerState::TagOpen => match self.peek_byte() {
                    None => {
                        self.err("eof-before-tag-name", "EOF after <");
                        self.text_run.push('<');
                        self.state = TokenizerState::Data;
                    }
                    Some(b'!') => {
                        self.pos += 1;
                        self.state = TokenizerState::MarkupDeclarationOpen;
                    }
                    Some(b'/') => {
                        self.pos += 1;
                        self.state = TokenizerState::EndTagOpen;
                    }
                    Some(b) if b.is_ascii_alphabetic() => {
                        self.start_new_tag(false);
                        self.state = TokenizerState::TagName;
                    }
                    Some(b'?') => {
                        self.err("unexpected-question-mark-instead-of-tag-name", "Bogus PI comment");
                        self.buf.clear();
                        self.state = TokenizerState::BogusComment;
                    }
                    Some(_) => {
                        self.err("invalid-first-character-of-tag-name", "Literal < emitted");
                        self.text_run.push('<');
                        self.state = TokenizerState::Data;
                    }
                },

                TokenizerState::EndTagOpen => match self.peek_byte() {
                    None => {
                        self.err("eof-before-tag-name", "EOF after </");
                        self.text_run.push_str("</");
                        self.state = TokenizerState::Data;
                    }
                    Some(b) if b.is_ascii_alphabetic() => {
                        self.start_new_tag(true);
                        self.state = TokenizerState::TagName;
                    }
                    Some(b'>') => {
                        self.err("missing-end-tag-name", "Empty </>");
                        self.pos += 1;
                        self.state = TokenizerState::Data;
                    }
                    Some(_) => {
                        self.err("invalid-first-character-of-tag-name", "Bogus comment from </");
                        self.buf.clear();
                        self.state = TokenizerState::BogusComment;
                    }
                },

                TokenizerState::TagName => match self.next_char() {
                    None => {
                        self.err("eof-in-tag", "EOF inside tag name");
                        return Token::Eof;
                    }
                    Some(c) if c.is_ascii_whitespace() => {
                        self.state = TokenizerState::BeforeAttributeName;
                    }
                    Some('/') => {
                        self.state = TokenizerState::SelfClosingStartTag;
                    }
                    Some('>') => {
                        self.state = TokenizerState::Data;
                        return self.emit_current_tag();
                    }
                    Some('\0') => {
                        self.err("unexpected-null-character", "Null in tag name");
                        self.tag_name.push('\u{FFFD}');
                    }
                    Some(c) => {
                        self.tag_name.push(c.to_ascii_lowercase());
                    }
                },

                TokenizerState::BeforeAttributeName => match self.peek_byte() {
                    None | Some(b'/') | Some(b'>') => {
                        self.state = TokenizerState::AfterAttributeName;
                    }
                    Some(b) if b.is_ascii_whitespace() => {
                        self.pos += 1;
                    }
                    Some(b'=') => {
                        self.err("unexpected-equals-sign-before-attribute-name", "= before attr name");
                        self.has_cur_attr = true;
                        self.cur_attr_name.clear();
                        self.cur_attr_name.push('=');
                        self.cur_attr_value.clear();
                        self.pos += 1;
                        self.state = TokenizerState::AttributeName;
                    }
                    _ => {
                        self.has_cur_attr = true;
                        self.cur_attr_name.clear();
                        self.cur_attr_value.clear();
                        self.state = TokenizerState::AttributeName;
                    }
                },

                TokenizerState::AttributeName => match self.peek_byte() {
                    None | Some(b'/') | Some(b'>') => {
                        self.finish_attr();
                        self.state = TokenizerState::AfterAttributeName;
                    }
                    Some(b) if b.is_ascii_whitespace() => {
                        self.finish_attr();
                        self.state = TokenizerState::AfterAttributeName;
                    }
                    Some(b'=') => {
                        self.pos += 1;
                        self.state = TokenizerState::BeforeAttributeValue;
                    }
                    Some(_) => {
                        let c = self.next_char().unwrap();
                        match c {
                            '\0' => {
                                self.err("unexpected-null-character", "Null in attr name");
                                self.cur_attr_name.push('\u{FFFD}');
                            }
                            '"' | '\'' | '<' => {
                                self.err("unexpected-character-in-attribute-name", "Unexpected quote/< in attr");
                                self.cur_attr_name.push(c);
                            }
                            _ => self.cur_attr_name.push(c.to_ascii_lowercase()),
                        }
                    }
                },

                TokenizerState::AfterAttributeName => match self.next_char() {
                    None => {
                        self.err("eof-in-tag", "EOF after attribute name");
                        return Token::Eof;
                    }
                    Some(c) if c.is_ascii_whitespace() => {}
                    Some('/') => self.state = TokenizerState::SelfClosingStartTag,
                    Some('=') => self.state = TokenizerState::BeforeAttributeValue,
                    Some('>') => {
                        self.state = TokenizerState::Data;
                        return self.emit_current_tag();
                    }
                    Some(c) => {
                        self.has_cur_attr = true;
                        self.cur_attr_name.clear();
                        self.cur_attr_value.clear();
                        self.cur_attr_name.push(c.to_ascii_lowercase());
                        self.state = TokenizerState::AttributeName;
                    }
                },

                TokenizerState::BeforeAttributeValue => match self.peek_byte() {
                    Some(b) if b.is_ascii_whitespace() => {
                        self.pos += 1;
                    }
                    Some(b'"') => {
                        self.pos += 1;
                        self.state = TokenizerState::AttributeValueDoubleQuoted;
                    }
                    Some(b'\'') => {
                        self.pos += 1;
                        self.state = TokenizerState::AttributeValueSingleQuoted;
                    }
                    Some(b'>') => {
                        self.err("missing-attribute-value", "Missing attribute value before >");
                        self.pos += 1;
                        self.state = TokenizerState::Data;
                        return self.emit_current_tag();
                    }
                    _ => {
                        self.state = TokenizerState::AttributeValueUnquoted;
                    }
                },

                TokenizerState::AttributeValueDoubleQuoted => match self.next_char() {
                    None => {
                        self.err("eof-in-tag", "EOF inside quoted attribute");
                        return Token::Eof;
                    }
                    Some('"') => self.state = TokenizerState::AfterAttributeValueQuoted,
                    Some('&') => {
                        let s = self.consume_char_ref_into(true);
                        self.cur_attr_value.push_str(&s);
                    }
                    Some('\0') => {
                        self.err("unexpected-null-character", "Null in attribute value");
                        self.cur_attr_value.push('\u{FFFD}');
                    }
                    Some(c) => self.cur_attr_value.push(c),
                },

                TokenizerState::AttributeValueSingleQuoted => match self.next_char() {
                    None => {
                        self.err("eof-in-tag", "EOF inside single-quoted attribute");
                        return Token::Eof;
                    }
                    Some('\'') => self.state = TokenizerState::AfterAttributeValueQuoted,
                    Some('&') => {
                        let s = self.consume_char_ref_into(true);
                        self.cur_attr_value.push_str(&s);
                    }
                    Some('\0') => {
                        self.err("unexpected-null-character", "Null in single-quoted attribute");
                        self.cur_attr_value.push('\u{FFFD}');
                    }
                    Some(c) => self.cur_attr_value.push(c),
                },

                TokenizerState::AttributeValueUnquoted => match self.peek_byte() {
                    None => {
                        self.err("eof-in-tag", "EOF in unquoted attribute");
                        return Token::Eof;
                    }
                    Some(b) if b.is_ascii_whitespace() => {
                        self.pos += 1;
                        self.finish_attr();
                        self.state = TokenizerState::BeforeAttributeName;
                    }
                    Some(b'&') => {
                        self.pos += 1;
                        let s = self.consume_char_ref_into(true);
                        self.cur_attr_value.push_str(&s);
                    }
                    Some(b'>') => {
                        self.pos += 1;
                        self.state = TokenizerState::Data;
                        return self.emit_current_tag();
                    }
                    Some(_) => {
                        let c = self.next_char().unwrap();
                        if c == '\0' {
                            self.err("unexpected-null-character", "Null in unquoted attribute");
                            self.cur_attr_value.push('\u{FFFD}');
                        } else {
                            if matches!(c, '"' | '\'' | '<' | '=' | '`') {
                                self.err("unexpected-character-in-unquoted-attribute-value", "Unexpected char in unquoted attr");
                            }
                            self.cur_attr_value.push(c);
                        }
                    }
                },

                TokenizerState::AfterAttributeValueQuoted => {
                    self.finish_attr();
                    match self.peek_byte() {
                        None => {
                            self.err("eof-in-tag", "EOF after quoted attribute");
                            return Token::Eof;
                        }
                        Some(b) if b.is_ascii_whitespace() => {
                            self.pos += 1;
                            self.state = TokenizerState::BeforeAttributeName;
                        }
                        Some(b'/') => {
                            self.pos += 1;
                            self.state = TokenizerState::SelfClosingStartTag;
                        }
                        Some(b'>') => {
                            self.pos += 1;
                            self.state = TokenizerState::Data;
                            return self.emit_current_tag();
                        }
                        _ => {
                            self.err("missing-whitespace-between-attributes", "Missing space between attrs");
                            self.state = TokenizerState::BeforeAttributeName;
                        }
                    }
                }

                TokenizerState::SelfClosingStartTag => match self.peek_byte() {
                    None => {
                        self.err("eof-in-tag", "EOF in self-closing tag");
                        return Token::Eof;
                    }
                    Some(b'>') => {
                        self.pos += 1;
                        self.self_closing = true;
                        self.state = TokenizerState::Data;
                        return self.emit_current_tag();
                    }
                    _ => {
                        self.err("unexpected-solidus-in-tag", "Unexpected / in tag");
                        self.state = TokenizerState::BeforeAttributeName;
                    }
                },

                TokenizerState::MarkupDeclarationOpen => {
                    if self.starts_with("--") {
                        self.pos += 2;
                        self.buf.clear();
                        self.state = TokenizerState::CommentStart;
                    } else if self.starts_with_ci("doctype") {
                        self.pos += 7;
                        self.doctype_name = None;
                        self.doctype_public = None;
                        self.doctype_system = None;
                        self.doctype_force_quirks = false;
                        self.state = TokenizerState::Doctype;
                    } else {
                        self.err("incorrectly-opened-comment", "Malformed markup declaration");
                        self.buf.clear();
                        self.state = TokenizerState::BogusComment;
                    }
                }

                TokenizerState::BogusComment => match self.next_char() {
                    None => {
                        self.state = TokenizerState::Data;
                        return Token::Comment(core::mem::take(&mut self.buf));
                    }
                    Some('>') => {
                        self.state = TokenizerState::Data;
                        return Token::Comment(core::mem::take(&mut self.buf));
                    }
                    Some('\0') => self.buf.push('\u{FFFD}'),
                    Some(c) => self.buf.push(c),
                },

                TokenizerState::CommentStart => match self.peek_byte() {
                    Some(b'-') => {
                        self.pos += 1;
                        self.state = TokenizerState::CommentStartDash;
                    }
                    Some(b'>') => {
                        self.err("abrupt-closing-of-empty-comment", "Empty <!-->");
                        self.pos += 1;
                        self.state = TokenizerState::Data;
                        return Token::Comment(core::mem::take(&mut self.buf));
                    }
                    _ => self.state = TokenizerState::Comment,
                },

                TokenizerState::CommentStartDash => match self.peek_byte() {
                    None => {
                        self.err("eof-in-comment", "EOF in comment");
                        self.state = TokenizerState::Data;
                        return Token::Comment(core::mem::take(&mut self.buf));
                    }
                    Some(b'-') => {
                        self.pos += 1;
                        self.state = TokenizerState::CommentEnd;
                    }
                    Some(b'>') => {
                        self.err("abrupt-closing-of-empty-comment", "Abrupt <!--->");
                        self.pos += 1;
                        self.state = TokenizerState::Data;
                        return Token::Comment(core::mem::take(&mut self.buf));
                    }
                    _ => {
                        self.buf.push('-');
                        self.state = TokenizerState::Comment;
                    }
                },

                TokenizerState::Comment => match self.next_char() {
                    None => {
                        self.err("eof-in-comment", "Unterminated HTML comment");
                        self.state = TokenizerState::Data;
                        return Token::Comment(core::mem::take(&mut self.buf));
                    }
                    Some('-') => self.state = TokenizerState::CommentEndDash,
                    Some('\0') => {
                        self.err("unexpected-null-character", "Null in comment");
                        self.buf.push('\u{FFFD}');
                    }
                    Some(c) => self.buf.push(c),
                },

                TokenizerState::CommentEndDash => match self.next_char() {
                    None => {
                        self.err("eof-in-comment", "EOF at comment dash");
                        self.state = TokenizerState::Data;
                        return Token::Comment(core::mem::take(&mut self.buf));
                    }
                    Some('-') => self.state = TokenizerState::CommentEnd,
                    Some('\0') => {
                        self.buf.push('-');
                        self.buf.push('\u{FFFD}');
                        self.state = TokenizerState::Comment;
                    }
                    Some(c) => {
                        self.buf.push('-');
                        self.buf.push(c);
                        self.state = TokenizerState::Comment;
                    }
                },

                TokenizerState::CommentEnd => match self.next_char() {
                    None => {
                        self.err("eof-in-comment", "EOF in comment end");
                        self.state = TokenizerState::Data;
                        return Token::Comment(core::mem::take(&mut self.buf));
                    }
                    Some('>') => {
                        self.state = TokenizerState::Data;
                        return Token::Comment(core::mem::take(&mut self.buf));
                    }
                    Some('!') => self.state = TokenizerState::CommentEndBang,
                    Some('-') => self.buf.push('-'),
                    Some(c) => {
                        self.buf.push_str("--");
                        self.buf.push(if c == '\0' { '\u{FFFD}' } else { c });
                        self.state = TokenizerState::Comment;
                    }
                },

                TokenizerState::CommentEndBang => match self.next_char() {
                    None => {
                        self.err("eof-in-comment", "EOF in --!");
                        self.state = TokenizerState::Data;
                        return Token::Comment(core::mem::take(&mut self.buf));
                    }
                    Some('>') => {
                        self.err("incorrectly-closed-comment", "Comment closed with --!>");
                        self.state = TokenizerState::Data;
                        return Token::Comment(core::mem::take(&mut self.buf));
                    }
                    Some('-') => {
                        self.buf.push_str("--!");
                        self.state = TokenizerState::CommentEndDash;
                    }
                    Some(c) => {
                        self.buf.push_str("--!");
                        self.buf.push(if c == '\0' { '\u{FFFD}' } else { c });
                        self.state = TokenizerState::Comment;
                    }
                },

                TokenizerState::Doctype => match self.peek_byte() {
                    None => {
                        self.err("eof-in-doctype", "EOF in DOCTYPE");
                        self.doctype_force_quirks = true;
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    Some(b) if b.is_ascii_whitespace() => {
                        self.pos += 1;
                        self.state = TokenizerState::BeforeDoctypeName;
                    }
                    Some(b'>') => self.state = TokenizerState::BeforeDoctypeName,
                    _ => {
                        self.err("missing-whitespace-before-doctype-name", "Missing space after DOCTYPE");
                        self.state = TokenizerState::BeforeDoctypeName;
                    }
                },

                TokenizerState::BeforeDoctypeName => match self.peek_byte() {
                    None => {
                        self.err("eof-in-doctype", "EOF before DOCTYPE name");
                        self.doctype_force_quirks = true;
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    Some(b) if b.is_ascii_whitespace() => {
                        self.pos += 1;
                    }
                    Some(b'>') => {
                        self.err("missing-doctype-name", "Missing DOCTYPE name");
                        self.pos += 1;
                        self.doctype_force_quirks = true;
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    _ => {
                        self.doctype_name = Some(String::new());
                        self.state = TokenizerState::DoctypeName;
                    }
                },

                TokenizerState::DoctypeName => match self.next_char() {
                    None => {
                        self.err("eof-in-doctype", "EOF in DOCTYPE name");
                        self.doctype_force_quirks = true;
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    Some(c) if c.is_ascii_whitespace() => {
                        self.state = TokenizerState::AfterDoctypeName;
                    }
                    Some('>') => {
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    Some('\0') => {
                        self.err("unexpected-null-character", "Null in DOCTYPE name");
                        if let Some(ref mut n) = self.doctype_name {
                            n.push('\u{FFFD}');
                        }
                    }
                    Some(c) => {
                        if let Some(ref mut n) = self.doctype_name {
                            n.push(c.to_ascii_lowercase());
                        }
                    }
                },

                TokenizerState::AfterDoctypeName => {
                    while matches!(self.peek_byte(), Some(b) if b.is_ascii_whitespace()) {
                        self.pos += 1;
                    }
                    if self.peek_byte().is_none() {
                        self.err("eof-in-doctype", "EOF after DOCTYPE name");
                        self.doctype_force_quirks = true;
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    if self.peek_byte() == Some(b'>') {
                        self.pos += 1;
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    if self.starts_with_ci("public") {
                        self.pos += 6;
                        self.state = TokenizerState::AfterDoctypePublicKeyword;
                    } else if self.starts_with_ci("system") {
                        self.pos += 6;
                        self.state = TokenizerState::AfterDoctypeSystemKeyword;
                    } else {
                        self.err("invalid-character-sequence-after-doctype-name", "Bogus DOCTYPE suffix");
                        self.doctype_force_quirks = true;
                        self.state = TokenizerState::BogusDoctype;
                    }
                }

                TokenizerState::AfterDoctypePublicKeyword => match self.peek_byte() {
                    Some(b) if b.is_ascii_whitespace() => {
                        self.pos += 1;
                        self.state = TokenizerState::BeforeDoctypePublicIdentifier;
                    }
                    Some(b'"') | Some(b'\'') => {
                        self.state = TokenizerState::BeforeDoctypePublicIdentifier;
                    }
                    _ => {
                        self.doctype_force_quirks = true;
                        self.state = TokenizerState::BogusDoctype;
                    }
                },

                TokenizerState::BeforeDoctypePublicIdentifier => match self.peek_byte() {
                    Some(b) if b.is_ascii_whitespace() => {
                        self.pos += 1;
                    }
                    Some(b'"') => {
                        self.pos += 1;
                        self.doctype_public = Some(String::new());
                        self.state = TokenizerState::DoctypePublicIdentifierDoubleQuoted;
                    }
                    Some(b'\'') => {
                        self.pos += 1;
                        self.doctype_public = Some(String::new());
                        self.state = TokenizerState::DoctypePublicIdentifierSingleQuoted;
                    }
                    _ => {
                        self.doctype_force_quirks = true;
                        self.state = TokenizerState::BogusDoctype;
                    }
                },

                TokenizerState::DoctypePublicIdentifierDoubleQuoted
                | TokenizerState::DoctypePublicIdentifierSingleQuoted => {
                    let q = if self.state == TokenizerState::DoctypePublicIdentifierDoubleQuoted {
                        '"'
                    } else {
                        '\''
                    };
                    match self.next_char() {
                        None => {
                            self.doctype_force_quirks = true;
                            self.state = TokenizerState::Data;
                            return self.emit_doctype();
                        }
                        Some(c) if c == q => {
                            self.state = TokenizerState::AfterDoctypePublicIdentifier;
                        }
                        Some('>') => {
                            self.doctype_force_quirks = true;
                            self.state = TokenizerState::Data;
                            return self.emit_doctype();
                        }
                        Some(c) => {
                            if let Some(ref mut p) = self.doctype_public {
                                p.push(if c == '\0' { '\u{FFFD}' } else { c });
                            }
                        }
                    }
                }

                TokenizerState::AfterDoctypePublicIdentifier => match self.peek_byte() {
                    Some(b) if b.is_ascii_whitespace() => {
                        self.pos += 1;
                        self.state = TokenizerState::BetweenDoctypePublicAndSystemIdentifiers;
                    }
                    Some(b'>') => {
                        self.pos += 1;
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    Some(b'"') | Some(b'\'') => {
                        self.state = TokenizerState::BetweenDoctypePublicAndSystemIdentifiers;
                    }
                    _ => {
                        self.doctype_force_quirks = true;
                        self.state = TokenizerState::BogusDoctype;
                    }
                },

                TokenizerState::BetweenDoctypePublicAndSystemIdentifiers
                | TokenizerState::AfterDoctypeSystemKeyword
                | TokenizerState::BeforeDoctypeSystemIdentifier => match self.peek_byte() {
                    Some(b) if b.is_ascii_whitespace() => {
                        self.pos += 1;
                    }
                    Some(b'>') => {
                        self.pos += 1;
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    Some(b'"') => {
                        self.pos += 1;
                        self.doctype_system = Some(String::new());
                        self.state = TokenizerState::DoctypeSystemIdentifierDoubleQuoted;
                    }
                    Some(b'\'') => {
                        self.pos += 1;
                        self.doctype_system = Some(String::new());
                        self.state = TokenizerState::DoctypeSystemIdentifierSingleQuoted;
                    }
                    _ => {
                        self.doctype_force_quirks = true;
                        self.state = TokenizerState::BogusDoctype;
                    }
                },

                TokenizerState::DoctypeSystemIdentifierDoubleQuoted
                | TokenizerState::DoctypeSystemIdentifierSingleQuoted => {
                    let q = if self.state == TokenizerState::DoctypeSystemIdentifierDoubleQuoted {
                        '"'
                    } else {
                        '\''
                    };
                    match self.next_char() {
                        None => {
                            self.doctype_force_quirks = true;
                            self.state = TokenizerState::Data;
                            return self.emit_doctype();
                        }
                        Some(c) if c == q => {
                            self.state = TokenizerState::AfterDoctypeSystemIdentifier;
                        }
                        Some('>') => {
                            self.doctype_force_quirks = true;
                            self.state = TokenizerState::Data;
                            return self.emit_doctype();
                        }
                        Some(c) => {
                            if let Some(ref mut s) = self.doctype_system {
                                s.push(if c == '\0' { '\u{FFFD}' } else { c });
                            }
                        }
                    }
                }

                TokenizerState::AfterDoctypeSystemIdentifier => match self.peek_byte() {
                    Some(b) if b.is_ascii_whitespace() => {
                        self.pos += 1;
                    }
                    Some(b'>') => {
                        self.pos += 1;
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    None => {
                        self.doctype_force_quirks = true;
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    _ => {
                        self.state = TokenizerState::BogusDoctype;
                    }
                },

                TokenizerState::BogusDoctype => match self.next_char() {
                    None => {
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    Some('>') => {
                        self.state = TokenizerState::Data;
                        return self.emit_doctype();
                    }
                    Some(_) => {}
                },
            }
        }
    }

    pub fn tokenize_all(mut self) -> (Vec<Token>, Vec<ParseError>) {
        let mut tokens = Vec::new();
        loop {
            let tok = self.next_token();
            let is_eof = matches!(tok, Token::Eof);
            tokens.push(tok);
            if is_eof {
                break;
            }
        }
        (tokens, self.errors)
    }
}
