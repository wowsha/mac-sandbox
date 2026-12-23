//! Minimal Apple property-list support for IOKit matching dictionaries and
//! registry properties.
//!
//! IOKit's userspace library serialises matching dictionaries with
//! `IOCFSerialize`: modern systems send the binary (`bplist00`) form, older
//! callers and the non-`_bin` MIG routines send XML plists. The registry also
//! stores property values as XML/binary-plist-compatible trees.
//!
//! This module implements enough of both formats for ABI traffic: booleans,
//! integers, reals, strings, data, arrays and dictionaries. It is not a
//! general CFPropertyList replacement (no UIDs, sets, dates or keyed
//! archives).

use std::collections::BTreeMap;
use std::fmt;

/// A property-list value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Integer(i64),
    Real(f64),
    String(String),
    Data(Vec<u8>),
    Array(Vec<Value>),
    Dictionary(Dictionary),
}

/// A property-list dictionary (sorted for deterministic serialisation).
pub type Dictionary = BTreeMap<String, Value>;

impl Value {
    pub fn string(s: impl Into<String>) -> Self {
        Value::String(s.into())
    }

    pub fn integer(v: i64) -> Self {
        Value::Integer(v)
    }

    pub fn unsigned(v: u64) -> Self {
        Value::Integer(v as i64)
    }

    pub fn data(bytes: impl Into<Vec<u8>>) -> Self {
        Value::Data(bytes.into())
    }

    pub fn array(values: Vec<Value>) -> Self {
        Value::Array(values)
    }

    pub fn dictionary(entries: impl IntoIterator<Item = (String, Value)>) -> Self {
        Value::Dictionary(entries.into_iter().collect())
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Integer(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Integer(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Value::Data(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&Dictionary> {
        match self {
            Value::Dictionary(v) => Some(v),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_dict()?.get(key)
    }
}

/// Errors returned by the plist codecs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlistError {
    Truncated(&'static str),
    Invalid(&'static str),
    Unsupported(&'static str),
    InvalidUtf8,
}

impl fmt::Display for PlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlistError::Truncated(what) => write!(f, "truncated {what}"),
            PlistError::Invalid(what) => write!(f, "invalid {what}"),
            PlistError::Unsupported(what) => write!(f, "unsupported {what}"),
            PlistError::InvalidUtf8 => write!(f, "invalid UTF-8 in string"),
        }
    }
}

impl std::error::Error for PlistError {}

/// Parses either a binary (`bplist00`) or XML property list.
pub fn parse(data: &[u8]) -> Result<Value, PlistError> {
    if data.starts_with(b"bplist00") {
        parse_binary(data)
    } else {
        parse_xml(data)
    }
}

// ---------------------------------------------------------------------------
// XML plist
// ---------------------------------------------------------------------------

/// Parses an XML property list.
///
/// The parser intentionally handles the small, regular subset emitted by
/// `CFPropertyListCreateData` and IOKit: a `<plist>` wrapper around `<dict>`,
/// `<array>`, `<string>`, `<integer>`, `<real>`, `<data>`, `<true/>`,
/// `<false/>` and `<date>`.
pub fn parse_xml(data: &[u8]) -> Result<Value, PlistError> {
    let text = std::str::from_utf8(data).map_err(|_| PlistError::InvalidUtf8)?;
    let mut parser = XmlParser { text, pos: 0 };
    loop {
        parser.skip_misc();
        if parser.at_end() {
            return Err(PlistError::Truncated("XML plist"));
        }
        if parser.starts_with("<?") {
            parser.skip_until("?>")?;
        } else if parser.starts_with("<!--") {
            parser.skip_until("-->")?;
        } else if parser.starts_with("<!") {
            // DOCTYPE, possibly with an internal subset.
            parser.skip_until_gt()?;
        } else if parser.starts_with("<plist") {
            parser.skip_tag()?;
            break;
        } else {
            break;
        }
    }
    let value = parser.parse_value()?;
    // Tolerate trailing whitespace and </plist>.
    Ok(value)
}

struct XmlParser<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> XmlParser<'a> {
    fn at_end(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    fn skip_misc(&mut self) {
        loop {
            let rest = self.rest();
            let trimmed = rest.trim_start();
            self.pos += rest.len() - trimmed.len();
            if trimmed.starts_with("<!--")
                && let Some(end) = trimmed.find("-->")
            {
                self.pos += end + 3;
                continue;
            }
            if trimmed.starts_with("<?")
                && let Some(end) = trimmed.find("?>")
            {
                self.pos += end + 2;
                continue;
            }
            break;
        }
    }

    fn starts_with(&self, s: &str) -> bool {
        self.rest().starts_with(s)
    }

    fn skip_until(&mut self, end: &str) -> Result<(), PlistError> {
        let rest = self.rest();
        let idx = rest
            .find(end)
            .ok_or(PlistError::Truncated("XML declaration"))?;
        self.pos += idx + end.len();
        Ok(())
    }

    fn skip_until_gt(&mut self) -> Result<(), PlistError> {
        let rest = self.rest();
        // Handle internal subset brackets in DOCTYPE.
        let mut depth = 0usize;
        for (i, ch) in rest.char_indices() {
            match ch {
                '[' => depth += 1,
                ']' => depth = depth.saturating_sub(1),
                '>' if depth == 0 => {
                    self.pos += i + 1;
                    return Ok(());
                }
                _ => {}
            }
        }
        Err(PlistError::Truncated("XML declaration"))
    }

    fn skip_tag(&mut self) -> Result<(), PlistError> {
        let rest = self.rest();
        let end = rest.find('>').ok_or(PlistError::Truncated("XML tag"))?;
        self.pos += end + 1;
        Ok(())
    }

    fn parse_value(&mut self) -> Result<Value, PlistError> {
        self.skip_misc();
        let rest = self.rest();
        if !rest.starts_with('<') {
            return Err(PlistError::Invalid("expected XML value"));
        }
        let after = &rest[1..];
        if after.starts_with("dict") {
            self.skip_tag()?;
            let mut dict = Dictionary::new();
            loop {
                self.skip_misc();
                if self.starts_with("</dict") {
                    self.skip_tag()?;
                    break;
                }
                if !self.starts_with("<key") {
                    return Err(PlistError::Invalid("expected <key> in dict"));
                }
                let key = self.read_element_text("key")?;
                let key = decode_entities(&key);
                let value = self.parse_value()?;
                dict.insert(key, value);
            }
            return Ok(Value::Dictionary(dict));
        }
        if after.starts_with("array") {
            self.skip_tag()?;
            let mut values = Vec::new();
            loop {
                self.skip_misc();
                if self.starts_with("</array") {
                    self.skip_tag()?;
                    break;
                }
                values.push(self.parse_value()?);
            }
            return Ok(Value::Array(values));
        }
        if after.starts_with("string") {
            let text = self.read_element_text("string")?;
            return Ok(Value::String(decode_entities(&text)));
        }
        if after.starts_with("integer") {
            let text = self.read_element_text("integer")?;
            let text = text.trim();
            let value =
                if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                    i64::from_str_radix(hex, 16)
                } else {
                    text.parse::<i64>()
                }
                .map_err(|_| PlistError::Invalid("integer"))?;
            return Ok(Value::Integer(value));
        }
        if after.starts_with("real") {
            let text = self.read_element_text("real")?;
            let value = text
                .trim()
                .parse::<f64>()
                .map_err(|_| PlistError::Invalid("real"))?;
            return Ok(Value::Real(value));
        }
        if after.starts_with("data") {
            let text = self.read_element_text("data")?;
            let bytes = decode_base64(&text)?;
            return Ok(Value::Data(bytes));
        }
        if after.starts_with("date") {
            let text = self.read_element_text("date")?;
            return Ok(Value::String(text.trim().to_string()));
        }
        if after.starts_with("true") {
            self.skip_tag()?;
            if self.starts_with("</true") {
                self.skip_tag()?;
            }
            return Ok(Value::Bool(true));
        }
        if after.starts_with("false") {
            self.skip_tag()?;
            if self.starts_with("</false") {
                self.skip_tag()?;
            }
            return Ok(Value::Bool(false));
        }
        Err(PlistError::Unsupported("XML plist element"))
    }

    fn read_element_text(&mut self, tag: &str) -> Result<String, PlistError> {
        self.skip_tag()?;
        let rest = self.rest();
        let close = format!("</{tag}");
        let idx = rest
            .find(&close)
            .ok_or(PlistError::Truncated("XML element text"))?;
        let text = rest[..idx].to_string();
        self.pos += idx;
        self.skip_tag()?;
        Ok(text)
    }
}

fn decode_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(end) = text[i..].find(';')
        {
            {
                let entity = &text[i + 1..i + end];
                let replacement = match entity {
                    "amp" => Some("&".to_string()),
                    "lt" => Some("<".to_string()),
                    "gt" => Some(">".to_string()),
                    "quot" => Some("\"".to_string()),
                    "apos" => Some("'".to_string()),
                    _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                        u32::from_str_radix(&entity[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                            .map(|c| c.to_string())
                    }
                    _ if entity.starts_with('#') => entity[1..]
                        .parse::<u32>()
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string()),
                    _ => None,
                };
                if let Some(value) = replacement {
                    out.push_str(&value);
                    i += end + 1;
                    continue;
                }
            }
        }
        let ch = text[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn xml_escape(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

/// Serialises a value as an XML property list (`plist version="1.0"`).
pub fn to_xml(value: &Value) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    out.push_str("<plist version=\"1.0\">\n");
    write_xml_value(value, &mut out);
    out.push_str("</plist>\n");
    out
}

fn write_xml_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("<dict/>\n"),
        Value::Bool(true) => out.push_str("<true/>\n"),
        Value::Bool(false) => out.push_str("<false/>\n"),
        Value::Integer(v) => {
            out.push_str("<integer>");
            out.push_str(&v.to_string());
            out.push_str("</integer>\n");
        }
        Value::Real(v) => {
            out.push_str("<real>");
            out.push_str(&v.to_string());
            out.push_str("</real>\n");
        }
        Value::String(s) => {
            out.push_str("<string>");
            xml_escape(s, out);
            out.push_str("</string>\n");
        }
        Value::Data(bytes) => {
            out.push_str("<data>");
            out.push_str(&encode_base64(bytes));
            out.push_str("</data>\n");
        }
        Value::Array(values) => {
            out.push_str("<array>\n");
            for value in values {
                write_xml_value(value, out);
            }
            out.push_str("</array>\n");
        }
        Value::Dictionary(dict) => {
            if dict.is_empty() {
                out.push_str("<dict/>\n");
                return;
            }
            out.push_str("<dict>\n");
            for (key, value) in dict {
                out.push_str("<key>");
                xml_escape(key, out);
                out.push_str("</key>\n");
                write_xml_value(value, out);
            }
            out.push_str("</dict>\n");
        }
    }
}

// ---------------------------------------------------------------------------
// Binary plist (bplist00)
// ---------------------------------------------------------------------------

/// Serialises a value as a binary property list (`bplist00`).
pub fn to_binary(value: &Value) -> Vec<u8> {
    let mut objects: Vec<Vec<u8>> = Vec::new();
    encode_object(value, &mut objects);
    let top = objects.len() - 1;
    finish_binary(&objects, top)
}

/// Object references in the generated binary plist always use four bytes.
/// This keeps encoding single-pass: the final object count is not known until
/// every nested container has been emitted.
const BPLIST_REF_SIZE: usize = 4;

fn finish_binary(objects: &[Vec<u8>], top: usize) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"bplist00");
    let mut offsets = Vec::with_capacity(objects.len());
    for object in objects {
        offsets.push(out.len() as u64);
        out.extend_from_slice(object);
    }
    let offset_table_offset = out.len() as u64;
    let num_objects = objects.len() as u64;
    let max_offset = offsets.iter().copied().max().unwrap_or(0);
    let offset_size = if max_offset <= 0xFF {
        1usize
    } else if max_offset <= 0xFFFF {
        2
    } else if max_offset <= 0xFFFF_FFFF {
        4
    } else {
        8
    };
    for offset in &offsets {
        write_be(&mut out, *offset, offset_size);
    }
    out.extend_from_slice(&[0u8; 6]);
    out.push(offset_size as u8);
    out.push(BPLIST_REF_SIZE as u8);
    write_be(&mut out, num_objects, 8);
    write_be(&mut out, top as u64, 8);
    write_be(&mut out, offset_table_offset, 8);
    out
}

fn write_be(out: &mut Vec<u8>, value: u64, size: usize) {
    for i in (0..size).rev() {
        out.push((value >> (i * 8)) as u8);
    }
}

fn encode_int_marker(out: &mut Vec<u8>, value: u64) {
    if value <= 0xFF {
        out.push(0x10);
        out.push(value as u8);
    } else if value <= 0xFFFF {
        out.push(0x11);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= 0xFFFF_FFFF {
        out.push(0x12);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(0x13);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn encode_length(out: &mut Vec<u8>, low_nibble: u8, len: usize) {
    if len < 15 {
        out.push((low_nibble << 4) | len as u8);
    } else {
        out.push((low_nibble << 4) | 0x0F);
        encode_int_marker(out, len as u64);
    }
}

fn encode_object(value: &Value, objects: &mut Vec<Vec<u8>>) -> usize {
    match value {
        Value::Array(values) => {
            let refs: Vec<usize> = values.iter().map(|v| encode_object(v, objects)).collect();
            let mut obj = Vec::new();
            encode_length(&mut obj, 0xA, refs.len());
            for r in refs {
                write_be(&mut obj, r as u64, BPLIST_REF_SIZE);
            }
            objects.push(obj);
            objects.len() - 1
        }
        Value::Dictionary(dict) => {
            let mut key_refs = Vec::with_capacity(dict.len());
            let mut val_refs = Vec::with_capacity(dict.len());
            for (k, v) in dict {
                let key_idx = encode_object(&Value::String(k.clone()), objects);
                let val_idx = encode_object(v, objects);
                key_refs.push(key_idx);
                val_refs.push(val_idx);
            }
            let mut obj = Vec::new();
            encode_length(&mut obj, 0xD, dict.len());
            for r in key_refs.into_iter().chain(val_refs) {
                write_be(&mut obj, r as u64, BPLIST_REF_SIZE);
            }
            objects.push(obj);
            objects.len() - 1
        }
        _ => {
            objects.push(encode_leaf(value));
            objects.len() - 1
        }
    }
}

fn encode_leaf(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    match value {
        Value::Null => out.push(0x00),
        Value::Bool(false) => out.push(0x08),
        Value::Bool(true) => out.push(0x09),
        Value::Integer(v) => {
            if *v >= 0 && *v <= 0xFFFF_FFFF {
                encode_int_marker(&mut out, *v as u64);
            } else {
                out.push(0x13);
                out.extend_from_slice(&(*v as u64).to_be_bytes());
            }
        }
        Value::Real(v) => {
            out.push(0x23);
            out.extend_from_slice(&v.to_be_bytes());
        }
        Value::String(s) => {
            if s.is_ascii() {
                encode_length(&mut out, 0x5, s.len());
                out.extend_from_slice(s.as_bytes());
            } else {
                let units: Vec<u16> = s.encode_utf16().collect();
                encode_length(&mut out, 0x6, units.len());
                for unit in units {
                    out.extend_from_slice(&unit.to_be_bytes());
                }
            }
        }
        Value::Data(bytes) => {
            encode_length(&mut out, 0x4, bytes.len());
            out.extend_from_slice(bytes);
        }
        Value::Array(_) | Value::Dictionary(_) => out.push(0x00),
    }
    out
}

/// Parses a binary property list.
pub fn parse_binary(data: &[u8]) -> Result<Value, PlistError> {
    if data.len() < 40 || !data.starts_with(b"bplist00") {
        return Err(PlistError::Invalid("binary plist header"));
    }
    let trailer = &data[data.len() - 32..];
    let offset_size = trailer[6] as usize;
    let ref_size = trailer[7] as usize;
    let num_objects = read_be(&trailer[8..16])?;
    let top_object = read_be(&trailer[16..24])?;
    let offset_table_offset = read_be(&trailer[24..32])?;
    if offset_table_offset > data.len() as u64 {
        return Err(PlistError::Truncated("offset table"));
    }
    if num_objects == 0 || top_object >= num_objects {
        return Err(PlistError::Invalid("top object"));
    }
    if offset_size == 0 || offset_size > 8 || ref_size == 0 || ref_size > 8 {
        return Err(PlistError::Invalid("trailer sizes"));
    }
    if offset_table_offset
        .checked_add(num_objects.saturating_mul(offset_size as u64))
        .is_none_or(|end| end > data.len() as u64)
    {
        return Err(PlistError::Truncated("offset table"));
    }
    let mut offsets = Vec::with_capacity(num_objects as usize);
    for i in 0..num_objects as usize {
        let start = offset_table_offset as usize + i * offset_size;
        let off = read_be(&data[start..start + offset_size])?;
        if off > data.len() as u64 {
            return Err(PlistError::Truncated("object offset"));
        }
        offsets.push(off as usize);
    }
    let mut parser = BinaryParser {
        data,
        offsets: &offsets,
        ref_size,
        depth: 0,
    };
    parser.parse_object(top_object as usize)
}

struct BinaryParser<'a> {
    data: &'a [u8],
    offsets: &'a [usize],
    ref_size: usize,
    depth: usize,
}

impl<'a> BinaryParser<'a> {
    fn parse_ref(&self, slice: &[u8]) -> Result<usize, PlistError> {
        if slice.len() < self.ref_size {
            return Err(PlistError::Truncated("object reference"));
        }
        let value = read_be(&slice[..self.ref_size])?;
        if value >= self.offsets.len() as u64 {
            return Err(PlistError::Invalid("object reference"));
        }
        Ok(value as usize)
    }

    fn read_count(&self, marker_low: u8, base: usize) -> Result<(usize, usize), PlistError> {
        if marker_low != 0x0F {
            return Ok((marker_low as usize, base));
        }
        let int_marker = *self
            .data
            .get(base)
            .ok_or(PlistError::Truncated("collection length"))?;
        if int_marker & 0xF0 != 0x10 {
            return Err(PlistError::Invalid("collection length marker"));
        }
        let size = 1usize << (int_marker & 0x0F);
        if size > 16 {
            return Err(PlistError::Unsupported("integer size"));
        }
        let bytes = self
            .data
            .get(base + 1..base + 1 + size)
            .ok_or(PlistError::Truncated("collection length"))?;
        let value = read_be(bytes)?;
        Ok((value as usize, base + 1 + size))
    }

    fn parse_object(&mut self, index: usize) -> Result<Value, PlistError> {
        self.depth += 1;
        if self.depth > 512 {
            return Err(PlistError::Invalid("plist nesting"));
        }
        let result = self.parse_object_inner(index);
        self.depth -= 1;
        result
    }

    fn parse_object_inner(&mut self, index: usize) -> Result<Value, PlistError> {
        let start = *self
            .offsets
            .get(index)
            .ok_or(PlistError::Invalid("object index"))?;
        let marker = *self
            .data
            .get(start)
            .ok_or(PlistError::Truncated("object"))?;
        let high = marker >> 4;
        let low = marker & 0x0F;
        match high {
            0x0 => match marker {
                0x00 => Ok(Value::Null),
                0x08 => Ok(Value::Bool(false)),
                0x09 => Ok(Value::Bool(true)),
                _ => Err(PlistError::Unsupported("binary plist marker")),
            },
            0x1 => {
                let size = 1usize << low;
                if size > 16 {
                    return Err(PlistError::Unsupported("integer size"));
                }
                let bytes = self
                    .data
                    .get(start + 1..start + 1 + size)
                    .ok_or(PlistError::Truncated("integer"))?;
                if size == 16 {
                    // Only values fitting in i64 are meaningful to IOKit here.
                    if bytes[..8].iter().any(|&b| b != 0) {
                        return Err(PlistError::Unsupported("16-byte integer"));
                    }
                    Ok(Value::Integer(read_be(&bytes[8..])? as i64))
                } else {
                    Ok(Value::Integer(read_be(bytes)? as i64))
                }
            }
            0x2 => {
                let size = 1usize << low;
                let bytes = self
                    .data
                    .get(start + 1..start + 1 + size)
                    .ok_or(PlistError::Truncated("real"))?;
                if size == 4 {
                    let bits = read_be(bytes)? as u32;
                    Ok(Value::Real(f32::from_bits(bits) as f64))
                } else if size == 8 {
                    Ok(Value::Real(f64::from_bits(read_be(bytes)?)))
                } else {
                    Err(PlistError::Unsupported("real size"))
                }
            }
            0x3 => {
                // Date: 8-byte big-endian double (seconds since 2001).
                let bytes = self
                    .data
                    .get(start + 1..start + 9)
                    .ok_or(PlistError::Truncated("date"))?;
                let seconds = f64::from_bits(read_be(bytes)?);
                Ok(Value::Real(seconds))
            }
            0x4 => {
                let (len, body) = self.read_count(low, start + 1)?;
                let bytes = self
                    .data
                    .get(body..body + len)
                    .ok_or(PlistError::Truncated("data"))?;
                Ok(Value::Data(bytes.to_vec()))
            }
            0x5 => {
                let (len, body) = self.read_count(low, start + 1)?;
                let bytes = self
                    .data
                    .get(body..body + len)
                    .ok_or(PlistError::Truncated("ASCII string"))?;
                Ok(Value::String(String::from_utf8_lossy(bytes).into_owned()))
            }
            0x6 => {
                let (len, body) = self.read_count(low, start + 1)?;
                let bytes = self
                    .data
                    .get(body..body + len * 2)
                    .ok_or(PlistError::Truncated("UTF-16 string"))?;
                let units: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_be_bytes(*pair))
                    .collect();
                let string: Result<String, _> = char::decode_utf16(units).collect();
                Ok(Value::String(string.map_err(|_| PlistError::InvalidUtf8)?))
            }
            0x7 => {
                // UTF-8 string (some newer writers).
                let (len, body) = self.read_count(low, start + 1)?;
                let bytes = self
                    .data
                    .get(body..body + len)
                    .ok_or(PlistError::Truncated("UTF-8 string"))?;
                let s = std::str::from_utf8(bytes).map_err(|_| PlistError::InvalidUtf8)?;
                Ok(Value::String(s.to_string()))
            }
            0x8 => {
                let size = low as usize + 1;
                let bytes = self
                    .data
                    .get(start + 1..start + 1 + size)
                    .ok_or(PlistError::Truncated("UID"))?;
                Ok(Value::Integer(read_be(bytes)? as i64))
            }
            0xA | 0xC => {
                let (len, body) = self.read_count(low, start + 1)?;
                let mut values = Vec::with_capacity(len.min(4096));
                let mut pos = body;
                for _ in 0..len {
                    let ref_index = self.parse_ref(
                        self.data
                            .get(pos..pos + self.ref_size)
                            .ok_or(PlistError::Truncated("array ref"))?,
                    )?;
                    pos += self.ref_size;
                    values.push(self.parse_object(ref_index)?);
                }
                Ok(Value::Array(values))
            }
            0xD => {
                let (len, mut pos) = self.read_count(low, start + 1)?;
                let keys_start = pos;
                let values_start = keys_start
                    .checked_add(
                        len.checked_mul(self.ref_size)
                            .ok_or(PlistError::Invalid("dict"))?,
                    )
                    .ok_or(PlistError::Invalid("dict"))?;
                let mut dict = Dictionary::new();
                let mut key_pos = keys_start;
                let mut val_pos = values_start;
                for _ in 0..len {
                    let key_ref = self.parse_ref(
                        self.data
                            .get(key_pos..key_pos + self.ref_size)
                            .ok_or(PlistError::Truncated("dict key ref"))?,
                    )?;
                    key_pos += self.ref_size;
                    let val_ref = self.parse_ref(
                        self.data
                            .get(val_pos..val_pos + self.ref_size)
                            .ok_or(PlistError::Truncated("dict value ref"))?,
                    )?;
                    val_pos += self.ref_size;
                    let key = match self.parse_object(key_ref)? {
                        Value::String(s) => s,
                        _ => return Err(PlistError::Invalid("dictionary key")),
                    };
                    let value = self.parse_object(val_ref)?;
                    dict.insert(key, value);
                }
                let _ = &mut pos;
                Ok(Value::Dictionary(dict))
            }
            _ => Err(PlistError::Unsupported("binary plist marker")),
        }
    }
}

fn read_be(bytes: &[u8]) -> Result<u64, PlistError> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(PlistError::Invalid("integer width"));
    }
    let mut value = 0u64;
    for &byte in bytes {
        value = (value << 8) | u64::from(byte);
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// Base64
// ---------------------------------------------------------------------------

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(BASE64_TABLE[(b0 >> 2) as usize] as char);
        out.push(BASE64_TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64_TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_base64(text: &str) -> Result<Vec<u8>, PlistError> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        if byte.is_ascii_whitespace() || byte == b'=' {
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(PlistError::Invalid("base64")),
        } as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        let mut dict = Dictionary::new();
        dict.insert("IOProviderClass".into(), Value::String("IOService".into()));
        dict.insert(
            "IONameMatch".into(),
            Value::Array(vec![
                Value::String("AppleSMC".into()),
                Value::String("AppleSMC*".into()),
            ]),
        );
        dict.insert(
            "IOPropertyMatch".into(),
            Value::Dictionary({
                let mut d = Dictionary::new();
                d.insert("IOPlatformUUID".into(), Value::String("A-B-C".into()));
                d.insert("flag".into(), Value::Bool(true));
                d.insert("count".into(), Value::Integer(42));
                d.insert("blob".into(), Value::Data(vec![0, 1, 2, 0xfe]));
                d
            }),
        );
        Value::Dictionary(dict)
    }

    #[test]
    fn binary_round_trip() {
        let value = sample();
        let bytes = to_binary(&value);
        assert!(bytes.starts_with(b"bplist00"));
        let parsed = parse_binary(&bytes).unwrap();
        assert_eq!(parsed, value);
    }

    #[test]
    fn xml_round_trip() {
        let value = sample();
        let xml = to_xml(&value);
        let parsed = parse_xml(xml.as_bytes()).unwrap();
        assert_eq!(parsed, value);
    }

    #[test]
    fn parse_xml_matching_dictionary() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>IOProviderClass</key><string>IOPlatformExpertDevice</string>
  <key>IOPropertyMatch</key>
  <dict><key>model</key><string>VirtualMac2,1</string></dict>
</dict>
</plist>"#;
        let parsed = parse(xml).unwrap();
        assert_eq!(
            parsed.get("IOProviderClass").and_then(Value::as_str),
            Some("IOPlatformExpertDevice")
        );
        assert_eq!(
            parsed
                .get("IOPropertyMatch")
                .and_then(|v| v.get("model"))
                .and_then(Value::as_str),
            Some("VirtualMac2,1")
        );
    }

    #[test]
    fn parse_binary_negative_integer_and_unicode() {
        let mut dict = Dictionary::new();
        dict.insert("neg".into(), Value::Integer(-7));
        dict.insert("uni".into(), Value::String("m\u{00e4}c".into()));
        let bytes = to_binary(&Value::Dictionary(dict.clone()));
        let parsed = parse_binary(&bytes).unwrap();
        assert_eq!(parsed, Value::Dictionary(dict));
    }

    #[test]
    fn parse_rejects_bad_input() {
        assert!(parse_binary(b"not a plist").is_err());
        assert!(parse_xml(b"<plist><dict><key>a</key></dict></plist>").is_err());
    }
}
