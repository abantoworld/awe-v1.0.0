//! Phase 3 Unicode Script Segmentation, Bidi Tagging & OpenType SFNT Table Directory Parser.

use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnicodeScript {
    Latin,
    Bengali,
    Arabic,
    Cjk,
    Common,
}

pub fn classify_script(ch: char) -> UnicodeScript {
    let cp = ch as u32;
    match cp {
        0x0980..=0x09FF => UnicodeScript::Bengali,
        0x0600..=0x06FF | 0x0750..=0x077F => UnicodeScript::Arabic,
        0x4E00..=0x9FFF | 0x3040..=0x30FF => UnicodeScript::Cjk,
        0x0041..=0x024F => UnicodeScript::Latin,
        _ => UnicodeScript::Common,
    }
}

pub fn is_rtl_script(script: UnicodeScript) -> bool {
    matches!(script, UnicodeScript::Arabic)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptRun {
    pub script: UnicodeScript,
    pub start: usize,
    pub end: usize,
    pub rtl: bool,
}

/// Splits UTF-8 text into contiguous script & directionality runs for shaping.
pub fn segment_script_runs(text: &str) -> Vec<ScriptRun> {
    let mut runs: Vec<ScriptRun> = Vec::new();
    for (idx, ch) in text.char_indices() {
        let sc = classify_script(ch);
        let end = idx + ch.len_utf8();
        if let Some(last) = runs.last_mut() {
            if last.script == sc || sc == UnicodeScript::Common {
                last.end = end;
                continue;
            }
        }
        runs.push(ScriptRun { script: sc, start: idx, end, rtl: is_rtl_script(sc) });
    }
    runs
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SfntTableRecord {
    pub tag: [u8; 4],
    pub offset: u32,
    pub length: u32,
}

/// Parses OpenType / TrueType SFNT table directory (`cmap`, `GSUB`, `GPOS`, `head`, `glyf`).
pub fn parse_sfnt_directory(bytes: &[u8]) -> Result<Vec<SfntTableRecord>, &'static str> {
    if bytes.len() < 12 {
        return Err("SFNT header too short");
    }
    let sfnt = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if sfnt != 0x0001_0000 && &bytes[0..4] != b"OTTO" {
        return Err("unrecognized SFNT/OTF signature");
    }
    let num_tables = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let mut records = Vec::with_capacity(num_tables);
    let mut pos = 12usize;
    for _ in 0..num_tables {
        if pos + 16 > bytes.len() {
            return Err("truncated SFNT table directory");
        }
        let tag = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
        let offset = u32::from_be_bytes([bytes[pos + 8], bytes[pos + 9], bytes[pos + 10], bytes[pos + 11]]);
        let length = u32::from_be_bytes([bytes[pos + 12], bytes[pos + 13], bytes[pos + 14], bytes[pos + 15]]);
        records.push(SfntTableRecord { tag, offset, length });
        pos += 16;
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_bengali_and_latin_runs() {
        let runs = segment_script_runs("ABANTO বাংলা");
        assert_eq!(runs[0].script, UnicodeScript::Latin);
        assert_eq!(runs[1].script, UnicodeScript::Bengali);
        assert!(is_rtl_script(classify_script('ع')));
    }
}
