//! Minimal XML property-list reader.
//!
//! Apple's `mesu` IPSW catalog and `BuildManifest.plist` are XML plists. We only
//! need a generic value tree, so this module implements a small, strict parser
//! for the plist subset instead of pulling in a full XML stack.

use std::collections::BTreeMap;

use crate::error::{AcquireError, Result};

const MAX_DEPTH: usize = 96;

/// A parsed property-list value.
#[derive(Clone, Debug, PartialEq)]
pub enum PlistValue {
    Dict(BTreeMap<String, PlistValue>),
    Array(Vec<PlistValue>),
    String(String),
    Integer(i64),
    Real(f64),
    Bool(bool),
    Data(Vec<u8>),
    Date(String),
}

impl PlistValue {
    pub fn as_dict(&self) -> Option<&BTreeMap<String, PlistValue>> {
        match self {
            PlistValue::Dict(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[PlistValue]> {
        match self {
            PlistValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            PlistValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            PlistValue::Integer(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            PlistValue::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            PlistValue::Data(d) => Some(d),
            _ => None,
        }
    }

    /// Look up a key if this value is a dictionary.
    pub fn get(&self, key: &str) -> Option<&PlistValue> {
        self.as_dict().and_then(|map| map.get(key))
    }

    /// Walk a sequence of dictionary keys.
    pub fn get_path(&self, path: &[&str]) -> Option<&PlistValue> {
        let mut current = self;
        for key in path {
            current = current.get(key)?;
        }
        Some(current)
    }
}

fn plist_err(message: impl Into<String>) -> AcquireError {
    AcquireError::Catalog(format!("invalid plist: {}", message.into()))
}

enum Tag {
    Open { name: String, self_closing: bool },
    Close(String),
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        let bytes = text.as_bytes();
        // Skip a UTF-8 BOM if present.
        let pos = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            3
        } else {
            0
        };
        Self { bytes, pos }
    }

    fn eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn starts_with(&self, prefix: &[u8]) -> bool {
        self.bytes[self.pos..].starts_with(prefix)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    /// Skip whitespace, processing instructions, comments, and declarations.
    fn skip_misc(&mut self) -> Result<()> {
        loop {
            self.skip_ws();
            if self.starts_with(b"<?") {
                self.skip_past(b"?>", "processing instruction")?;
            } else if self.starts_with(b"<!--") {
                self.skip_past(b"-->", "comment")?;
            } else if self.starts_with(b"<!") {
                self.skip_declaration()?;
            } else {
                return Ok(());
            }
        }
    }

    fn skip_past(&mut self, terminator: &[u8], what: &str) -> Result<()> {
        let start = self.pos + 2;
        let found = self.bytes[start..]
            .windows(terminator.len())
            .position(|w| w == terminator);
        match found {
            Some(offset) => {
                self.pos = start + offset + terminator.len();
                Ok(())
            }
            None => Err(plist_err(format!("unterminated {what}"))),
        }
    }

    fn skip_declaration(&mut self) -> Result<()> {
        // Positioned at "<!". Track bracketed internal subsets and quoted strings.
        let mut bracket_depth = 0usize;
        let mut quote: Option<u8> = None;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
                continue;
            }
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'>' if bracket_depth == 0 => return Ok(()),
                _ => {}
            }
        }
        Err(plist_err("unterminated declaration"))
    }

    fn read_name(&mut self) -> Result<String> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(plist_err(format!(
                "expected an element name at byte {}",
                self.pos
            )));
        }
        let name = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| plist_err("element name is not UTF-8"))?;
        Ok(name.to_string())
    }

    fn read_tag(&mut self) -> Result<Tag> {
        self.skip_misc()?;
        if self.eof() {
            return Err(plist_err("unexpected end of document"));
        }
        if self.bytes[self.pos] != b'<' {
            return Err(plist_err(format!("expected '<' at byte {}", self.pos)));
        }
        self.pos += 1;
        if self.starts_with(b"/") {
            self.pos += 1;
            let name = self.read_name()?;
            let close = self.bytes[self.pos..]
                .iter()
                .position(|&b| b == b'>')
                .ok_or_else(|| plist_err(format!("unterminated closing tag </{name}>")))?;
            self.pos += close + 1;
            return Ok(Tag::Close(name));
        }
        let name = self.read_name()?;
        // Scan attributes until '>' or '/>'.
        let mut quote: Option<u8> = None;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
                continue;
            }
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'/' if self.pos < self.bytes.len() && self.bytes[self.pos] == b'>' => {
                    self.pos += 1;
                    return Ok(Tag::Open {
                        name,
                        self_closing: true,
                    });
                }
                b'>' => {
                    return Ok(Tag::Open {
                        name,
                        self_closing: false,
                    });
                }
                _ => {}
            }
        }
        Err(plist_err(format!("unterminated opening tag <{name}>")))
    }

    /// Read character data up to and including `</name>`.
    fn read_text_until_close(&mut self, name: &str, decode: bool) -> Result<String> {
        let mut out = String::new();
        loop {
            if self.eof() {
                return Err(plist_err(format!(
                    "unexpected end of document inside <{name}>"
                )));
            }
            if self.starts_with(b"</") {
                match self.read_tag()? {
                    Tag::Close(close) if close == name => return Ok(out),
                    Tag::Close(close) => {
                        return Err(plist_err(format!(
                            "mismatched closing tag </{close}> inside <{name}>"
                        )));
                    }
                    Tag::Open { .. } => return Err(plist_err("unexpected opening tag")),
                }
            } else if self.starts_with(b"<![CDATA[") {
                let start = self.pos + 9;
                let end = self.bytes[start..]
                    .windows(3)
                    .position(|w| w == b"]]>")
                    .ok_or_else(|| plist_err("unterminated CDATA section"))?;
                let text = std::str::from_utf8(&self.bytes[start..start + end])
                    .map_err(|_| plist_err("CDATA is not UTF-8"))?;
                out.push_str(text);
                self.pos = start + end + 3;
            } else if self.bytes[self.pos] == b'<' {
                return Err(plist_err(format!(
                    "unexpected markup inside <{name}> at byte {}",
                    self.pos
                )));
            } else {
                let start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'<' {
                    self.pos += 1;
                }
                let raw = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| plist_err("text is not UTF-8"))?;
                if decode {
                    out.push_str(&decode_entities(raw)?);
                } else {
                    out.push_str(raw);
                }
            }
        }
    }

    fn expect_close(&mut self, name: &str) -> Result<()> {
        match self.read_tag()? {
            Tag::Close(close) if close == name => Ok(()),
            Tag::Close(close) => Err(plist_err(format!(
                "mismatched closing tag </{close}>, expected </{name}>"
            ))),
            Tag::Open { name: other, .. } => Err(plist_err(format!(
                "unexpected <{other}> where </{name}> was expected"
            ))),
        }
    }

    fn parse_next_value(&mut self, depth: usize) -> Result<PlistValue> {
        let tag = self.read_tag()?;
        self.parse_value(tag, depth)
    }

    fn parse_value(&mut self, tag: Tag, depth: usize) -> Result<PlistValue> {
        if depth > MAX_DEPTH {
            return Err(plist_err("plist nesting is too deep"));
        }
        let (name, self_closing) = match tag {
            Tag::Open { name, self_closing } => (name, self_closing),
            Tag::Close(name) => {
                return Err(plist_err(format!(
                    "unexpected closing tag </{name}> where a value was expected"
                )));
            }
        };
        match name.as_str() {
            "dict" => {
                let mut map = BTreeMap::new();
                if self_closing {
                    return Ok(PlistValue::Dict(map));
                }
                loop {
                    match self.read_tag()? {
                        Tag::Close(close) if close == "dict" => break,
                        Tag::Close(close) => {
                            return Err(plist_err(format!(
                                "mismatched closing tag </{close}> inside <dict>"
                            )));
                        }
                        Tag::Open {
                            name: key_tag,
                            self_closing: key_closed,
                        } if key_tag == "key" => {
                            let key = if key_closed {
                                String::new()
                            } else {
                                self.read_text_until_close("key", true)?.trim().to_string()
                            };
                            let value = self.parse_next_value(depth + 1)?;
                            map.insert(key, value);
                        }
                        Tag::Open { name: other, .. } => {
                            return Err(plist_err(format!(
                                "expected <key> inside <dict>, found <{other}>"
                            )));
                        }
                    }
                }
                Ok(PlistValue::Dict(map))
            }
            "array" => {
                let mut items = Vec::new();
                if self_closing {
                    return Ok(PlistValue::Array(items));
                }
                loop {
                    match self.read_tag()? {
                        Tag::Close(close) if close == "array" => break,
                        Tag::Close(close) => {
                            return Err(plist_err(format!(
                                "mismatched closing tag </{close}> inside <array>"
                            )));
                        }
                        Tag::Open {
                            name: item_tag,
                            self_closing: item_closed,
                        } => {
                            let item = self.parse_value(
                                Tag::Open {
                                    name: item_tag,
                                    self_closing: item_closed,
                                },
                                depth + 1,
                            )?;
                            items.push(item);
                        }
                    }
                }
                Ok(PlistValue::Array(items))
            }
            "plist" => {
                if self_closing {
                    return Err(plist_err("<plist> contains no value"));
                }
                let value = self.parse_next_value(depth + 1)?;
                self.expect_close("plist")?;
                Ok(value)
            }
            "string" => {
                if self_closing {
                    Ok(PlistValue::String(String::new()))
                } else {
                    Ok(PlistValue::String(
                        self.read_text_until_close("string", true)?,
                    ))
                }
            }
            "key" => {
                // A key outside a dict still parses as text so callers can inspect it.
                let text = if self_closing {
                    String::new()
                } else {
                    self.read_text_until_close("key", true)?
                };
                Ok(PlistValue::String(text.trim().to_string()))
            }
            "integer" => {
                let text = if self_closing {
                    String::new()
                } else {
                    self.read_text_until_close("integer", true)?
                };
                let trimmed = text.trim();
                let value = trimmed
                    .parse::<i64>()
                    .map_err(|_| plist_err(format!("invalid <integer> value {trimmed:?}")))?;
                Ok(PlistValue::Integer(value))
            }
            "real" => {
                let text = if self_closing {
                    String::new()
                } else {
                    self.read_text_until_close("real", true)?
                };
                let trimmed = text.trim();
                let value = trimmed
                    .parse::<f64>()
                    .map_err(|_| plist_err(format!("invalid <real> value {trimmed:?}")))?;
                Ok(PlistValue::Real(value))
            }
            "true" | "false" => {
                if !self_closing {
                    let _ = self.read_text_until_close(&name, true)?;
                }
                Ok(PlistValue::Bool(name == "true"))
            }
            "data" => {
                let text = if self_closing {
                    String::new()
                } else {
                    self.read_text_until_close("data", false)?
                };
                Ok(PlistValue::Data(decode_base64(&text)?))
            }
            "date" => {
                let text = if self_closing {
                    String::new()
                } else {
                    self.read_text_until_close("date", true)?
                };
                Ok(PlistValue::Date(text.trim().to_string()))
            }
            other => Err(plist_err(format!("unsupported plist element <{other}>"))),
        }
    }
}

/// Parse an XML property list into a value tree.
///
/// The document may be wrapped in `<plist version="1.0">...</plist>` (the usual
/// form) or be a single bare value element.
pub fn parse_plist(xml: &str) -> Result<PlistValue> {
    let mut parser = Parser::new(xml);
    let value = parser.parse_next_value(0)?;
    parser.skip_misc()?;
    if !parser.eof() {
        return Err(plist_err(format!(
            "trailing content after the root value at byte {}",
            parser.pos
        )));
    }
    Ok(value)
}

fn decode_entities(raw: &str) -> Result<String> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let Some(end) = after.find(';') else {
            return Err(plist_err("unterminated XML entity"));
        };
        let entity = &after[..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => {
                entity[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        let Some(ch) = decoded else {
            return Err(plist_err(format!("unknown XML entity &{entity};")));
        };
        out.push(ch);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn decode_base64(raw: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len() / 4 * 3);
    let mut group = [0u8; 4];
    let mut count = 0usize;
    let mut saw_padding = false;
    for b in raw.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            saw_padding = true;
            continue;
        }
        if saw_padding {
            return Err(plist_err("invalid base64 data after padding"));
        }
        let value = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            other => {
                return Err(plist_err(format!(
                    "invalid base64 character {:?}",
                    other as char
                )));
            }
        };
        group[count] = value;
        count += 1;
        if count == 4 {
            out.push((group[0] << 2) | (group[1] >> 4));
            out.push((group[1] << 4) | (group[2] >> 2));
            out.push((group[2] << 6) | group[3]);
            count = 0;
        }
    }
    match count {
        0 => {}
        2 => out.push((group[0] << 2) | (group[1] >> 4)),
        3 => {
            out.push((group[0] << 2) | (group[1] >> 4));
            out.push((group[1] << 4) | (group[2] >> 2));
        }
        _ => return Err(plist_err("truncated base64 data")),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Name</key>
  <string>Tom &amp; Jerry &lt;3 &#x1F600;</string>
  <key>Empty</key>
  <string></string>
  <key>Count</key>
  <integer>42</integer>
  <key>Pi</key>
  <real>3.5</real>
  <key>Yes</key>
  <true/>
  <key>No</key>
  <false/>
  <key>Blob</key>
  <data>
    SGVsbG8gd29ybGQ=
  </data>
  <key>When</key>
  <date>2026-12-20T10:00:00Z</date>
  <key>List</key>
  <array>
    <string>a</string>
    <dict>
      <key>nested</key>
      <string>value</string>
    </dict>
  </array>
  <key>EmptyDict</key>
  <dict/>
  <!-- comment -->
</dict>
</plist>
"#;

    #[test]
    fn parses_plist_subset() {
        let value = parse_plist(SAMPLE).unwrap();
        assert_eq!(
            value.get("Name").and_then(PlistValue::as_str),
            Some("Tom & Jerry <3 \u{1F600}")
        );
        assert_eq!(value.get("Empty").and_then(PlistValue::as_str), Some(""));
        assert_eq!(value.get("Count").and_then(PlistValue::as_i64), Some(42));
        assert_eq!(value.get("Yes").and_then(PlistValue::as_bool), Some(true));
        assert_eq!(value.get("No").and_then(PlistValue::as_bool), Some(false));
        assert_eq!(
            value.get("Blob").and_then(PlistValue::as_data),
            Some(&b"Hello world"[..])
        );
        assert_eq!(
            value
                .get_path(&["List"])
                .and_then(PlistValue::as_array)
                .map(|a| a.len()),
            Some(2)
        );
        assert_eq!(
            value
                .get_path(&["List"])
                .and_then(|l| l.as_array())
                .and_then(|a| a[1].get("nested"))
                .and_then(PlistValue::as_str),
            Some("value")
        );
        assert_eq!(
            value
                .get("EmptyDict")
                .and_then(PlistValue::as_dict)
                .map(|d| d.len()),
            Some(0)
        );
        match value.get("Pi") {
            Some(PlistValue::Real(v)) => assert!((*v - 3.5).abs() < f64::EPSILON),
            other => panic!("unexpected {other:?}"),
        }
        assert!(
            matches!(value.get("When"), Some(PlistValue::Date(d)) if d == "2026-12-20T10:00:00Z")
        );
    }

    #[test]
    fn realistic_mesu_fragment() {
        // Mirrors the shape of mesu.apple.com/.../com_apple_macOSIPSW.xml.
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>MobileDeviceSoftwareVersionsByVersion</key>
  <dict>
    <key>1</key>
    <dict>
      <key>MobileDeviceSoftwareVersions</key>
      <dict>
        <key>VirtualMac2,1</key>
        <dict>
          <key>26C62</key>
          <dict>
            <key>Restore</key>
            <dict>
              <key>BuildVersion</key>
              <string>26C62</string>
              <key>FirmwareURL</key>
              <string>https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw</string>
              <key>ProductVersion</key>
              <string>27.3</string>
            </dict>
          </dict>
        </dict>
        <key>Macmini9,1</key>
        <dict>
          <key>26C62</key>
          <dict>
            <key>Restore</key>
            <dict>
              <key>BuildVersion</key>
              <string>26C62</string>
              <key>FirmwareSHA1</key>
              <string>01a520263721633a6f67b70dd7c3b54d544824b6</string>
              <key>FirmwareURL</key>
              <string>https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw</string>
              <key>ProductVersion</key>
              <string>27.3</string>
            </dict>
          </dict>
        </dict>
      </dict>
    </dict>
  </dict>
</dict>
</plist>
"#;
        let value = parse_plist(xml).unwrap();
        let restore = value
            .get_path(&[
                "MobileDeviceSoftwareVersionsByVersion",
                "1",
                "MobileDeviceSoftwareVersions",
                "VirtualMac2,1",
                "26C62",
                "Restore",
            ])
            .unwrap();
        assert_eq!(
            restore.get("FirmwareURL").and_then(PlistValue::as_str),
            Some(
                "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw"
            )
        );
    }

    #[test]
    fn rejects_malformed_documents() {
        assert!(parse_plist("<plist><dict><key>a</key></dict></plist>").is_err());
        assert!(parse_plist("<plist><dict><key>a</key><string>x</dict></plist>").is_err());
        assert!(parse_plist("<plist><dict><key>a</key><bogus/></dict></plist>").is_err());
        assert!(
            parse_plist("<plist><dict><key>a</key><string>&nope;</string></dict></plist>").is_err()
        );
        assert!(parse_plist("<plist><dict></plist>").is_err());
        assert!(parse_plist("").is_err());
        assert!(parse_plist("<plist><string>x</string></plist><extra/>").is_err());
    }

    #[test]
    fn bare_value_and_self_closing_scalars() {
        assert_eq!(
            parse_plist("<string>hi</string>").unwrap(),
            PlistValue::String("hi".into())
        );
        assert_eq!(
            parse_plist("<string/>").unwrap(),
            PlistValue::String(String::new())
        );
        assert_eq!(parse_plist("<true/>").unwrap(), PlistValue::Bool(true));
        assert_eq!(
            parse_plist("<data/>").unwrap(),
            PlistValue::Data(Vec::new())
        );
        assert_eq!(
            parse_plist("<plist version=\"1.0\"><array/></plist>").unwrap(),
            PlistValue::Array(Vec::new())
        );
    }

    #[test]
    fn base64_handles_padding() {
        assert_eq!(decode_base64("SGVsbG8gd29ybGQ=").unwrap(), b"Hello world");
        assert_eq!(decode_base64("YQ==").unwrap(), b"a");
        assert_eq!(decode_base64("YWI=").unwrap(), b"ab");
        assert_eq!(decode_base64("").unwrap(), b"");
        assert!(decode_base64("YQ=a").is_err());
        assert!(decode_base64("!!!").is_err());
    }

    #[test]
    fn handles_cdata_and_doctype_subset() {
        let xml = "<?xml version=\"1.0\"?>\n<!DOCTYPE plist [ <!ENTITY foo \"bar>\"> ]>\n<plist version=\"1.0\"><dict><key>k</key><string><![CDATA[a < b && c]]></string></dict></plist>";
        let value = parse_plist(xml).unwrap();
        assert_eq!(
            value.get("k").and_then(PlistValue::as_str),
            Some("a < b && c")
        );
    }
}
