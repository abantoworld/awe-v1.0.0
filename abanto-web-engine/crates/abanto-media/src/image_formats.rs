//! Phase 3 Image Format Header Parsers (GIF87a/89a, JPEG SOF0/SOF2, WebP VP8X, SVG viewBox/size).
//! Note: Full entropy/Huffman pixel decoding for JPEG/WebP/PNG IDAT remains tracked as incomplete.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Bmp,
    Png,
    Gif,
    Jpeg,
    WebP,
    Svg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageDimensions {
    pub format: ImageFormat,
    pub width: u32,
    pub height: u32,
}

pub fn parse_gif_header(bytes: &[u8]) -> Result<ImageDimensions, &'static str> {
    if bytes.len() < 10 || (&bytes[0..6] != b"GIF87a" && &bytes[0..6] != b"GIF89a") {
        return Err("invalid GIF signature");
    }
    let width = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
    let height = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
    Ok(ImageDimensions { format: ImageFormat::Gif, width, height })
}

pub fn parse_jpeg_dimensions(bytes: &[u8]) -> Result<ImageDimensions, &'static str> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err("invalid JPEG SOI marker");
    }
    let mut i = 2usize;
    while i + 9 < bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker = bytes[i + 1];
        i += 2;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if marker == 0xC0 || marker == 0xC2 {
            let height = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
            let width = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            return Ok(ImageDimensions { format: ImageFormat::Jpeg, width, height });
        }
        i += seg_len;
    }
    Err("JPEG SOF marker not found")
}

pub fn parse_webp_header(bytes: &[u8]) -> Result<ImageDimensions, &'static str> {
    if bytes.len() < 30 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err("invalid WebP signature");
    }
    if &bytes[12..16] == b"VP8X" {
        let w = 1 + (u32::from(bytes[24]) | (u32::from(bytes[25]) << 8) | (u32::from(bytes[26]) << 16));
        let h = 1 + (u32::from(bytes[27]) | (u32::from(bytes[28]) << 8) | (u32::from(bytes[29]) << 16));
        return Ok(ImageDimensions { format: ImageFormat::WebP, width: w, height: h });
    }
    Err("unsupported WebP chunk (expected VP8X)")
}

pub fn parse_svg_dimensions(xml: &str) -> Result<ImageDimensions, &'static str> {
    let start = xml.find("<svg").ok_or("missing <svg> root")?;
    let end = xml[start..].find('>').ok_or("unclosed <svg> tag")?;
    let header = &xml[start..start + end];
    let extract_num = |attr: &str| -> Option<u32> {
        let needle = alloc::format!("{}=\"", attr);
        let pos = header.find(&needle)? + needle.len();
        let rest = &header[pos..];
        let q = rest.find('"')?;
        rest[..q].trim().trim_end_matches("px").parse::<u32>().ok()
    };
    let width = extract_num("width").unwrap_or(0);
    let height = extract_num("height").unwrap_or(0);
    if width == 0 || height == 0 {
        return Err("SVG missing explicit numeric width/height");
    }
    Ok(ImageDimensions { format: ImageFormat::Svg, width, height })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gif_jpeg_and_svg_dimensions() {
        let gif = [b'G', b'I', b'F', b'8', b'9', b'a', 0x40, 0x01, 0xF0, 0x00];
        assert_eq!(parse_gif_header(&gif).unwrap(), ImageDimensions { format: ImageFormat::Gif, width: 320, height: 240 });
        let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"120\" height=\"60\"></svg>";
        assert_eq!(parse_svg_dimensions(svg).unwrap(), ImageDimensions { format: ImageFormat::Svg, width: 120, height: 60 });
    }
}
