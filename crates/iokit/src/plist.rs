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
    /// Date as seconds since the CoreFoundation reference date
    /// (2001-01-01T00:00:00Z).
    Date(f64),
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

/// Maximum nesting depth accepted for XML plists. Real IOKit property lists
/// are shallow; the limit keeps hostile input from exhausting the host stack.
const XML_MAX_DEPTH: usize = 128;
/// Maximum nesting depth accepted for binary plists.
const BINARY_MAX_DEPTH: usize = 128;
/// Maximum number of binary-plist objects expanded for one input. This also
/// bounds object-reference DAG amplification (shared refs can otherwise make a
/// tiny file expand exponentially).
const BINARY_MAX_NODES: usize = 16_384;

/// Parses either an IOKit `OSSerialize` binary blob (`d3 00 00 00`), a CF
/// binary property list (`bplist00`) or an XML property list.
pub fn parse(data: &[u8]) -> Result<Value, PlistError> {
    if data.len() >= 4 && data[0] == 0xd3 && data[1..4] == [0, 0, 0] {
        parse_osserialize(data)
    } else if data.first() == Some(&0xd4) {
        Err(PlistError::Unsupported("indexed OSerialize blob"))
    } else if data.starts_with(b"bplist00") {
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
    let mut parser = XmlParser {
        text,
        pos: 0,
        depth: 0,
    };
    let mut had_plist = false;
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
            had_plist = true;
            break;
        } else {
            break;
        }
    }
    let value = parser.parse_value()?;
    if had_plist {
        parser.skip_misc();
        if !parser.starts_with("</plist") {
            return Err(PlistError::Truncated("closing </plist>"));
        }
        parser.skip_tag()?;
    }
    parser.skip_misc();
    if !parser.at_end() {
        return Err(PlistError::Invalid("trailing XML data"));
    }
    Ok(value)
}

struct XmlParser<'a> {
    text: &'a str,
    pos: usize,
    depth: usize,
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
        let _ = self.skip_open_tag()?;
        Ok(())
    }

    /// Skips an XML tag and reports whether it was self-closing (`<tag/>`).
    fn skip_open_tag(&mut self) -> Result<bool, PlistError> {
        let rest = self.rest();
        let end = rest.find('>').ok_or(PlistError::Truncated("XML tag"))?;
        let self_closing = end > 0 && rest.as_bytes()[end - 1] == b'/';
        self.pos += end + 1;
        Ok(self_closing)
    }

    fn parse_value(&mut self) -> Result<Value, PlistError> {
        if self.depth >= XML_MAX_DEPTH {
            return Err(PlistError::Invalid("plist nesting"));
        }
        self.depth += 1;
        let result = self.parse_value_inner();
        self.depth -= 1;
        result
    }

    fn starts_with_tag(&self, tag: &str) -> bool {
        let rest = self.rest();
        let Some(after) = rest.strip_prefix('<') else {
            return false;
        };
        let Some(tail) = after.strip_prefix(tag) else {
            return false;
        };
        matches!(
            tail.as_bytes().first(),
            None | Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')
        )
    }

    fn parse_value_inner(&mut self) -> Result<Value, PlistError> {
        self.skip_misc();
        let rest = self.rest();
        if !rest.starts_with('<') {
            return Err(PlistError::Invalid("expected XML value"));
        }
        if self.starts_with_tag("dict") {
            if self.skip_open_tag()? {
                return Ok(Value::Dictionary(Dictionary::new()));
            }
            let mut dict = Dictionary::new();
            loop {
                self.skip_misc();
                if self.starts_with("</dict") {
                    self.skip_tag()?;
                    break;
                }
                if !self.starts_with_tag("key") {
                    return Err(PlistError::Invalid("expected <key> in dict"));
                }
                let key = self.read_element_text("key")?;
                let key = decode_entities(&key)?;
                let value = self.parse_value()?;
                dict.insert(key, value);
            }
            return Ok(Value::Dictionary(dict));
        }
        if self.starts_with_tag("array") {
            if self.skip_open_tag()? {
                return Ok(Value::Array(Vec::new()));
            }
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
        if self.starts_with_tag("string") {
            let text = self.read_element_text("string")?;
            return Ok(Value::String(decode_entities(&text)?));
        }
        if self.starts_with_tag("integer") {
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
        if self.starts_with_tag("real") {
            let text = self.read_element_text("real")?;
            let value = text
                .trim()
                .parse::<f64>()
                .map_err(|_| PlistError::Invalid("real"))?;
            return Ok(Value::Real(value));
        }
        if self.starts_with_tag("data") {
            let text = self.read_element_text("data")?;
            let bytes = decode_base64(&text)?;
            return Ok(Value::Data(bytes));
        }
        if self.starts_with_tag("date") {
            let text = self.read_element_text("date")?;
            let seconds = parse_iso8601_date(text.trim())
                .ok_or(PlistError::Invalid("date"))?;
            return Ok(Value::Date(seconds));
        }
        if self.starts_with_tag("true") {
            self.skip_tag()?;
            if self.starts_with("</true") {
                self.skip_tag()?;
            }
            return Ok(Value::Bool(true));
        }
        if self.starts_with_tag("false") {
            self.skip_tag()?;
            if self.starts_with("</false") {
                self.skip_tag()?;
            }
            return Ok(Value::Bool(false));
        }
        Err(PlistError::Unsupported("XML plist element"))
    }

    fn read_element_text(&mut self, tag: &str) -> Result<String, PlistError> {
        if self.skip_open_tag()? {
            return Ok(String::new());
        }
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

fn decode_entities(text: &str) -> Result<String, PlistError> {
    if !text.contains('&') {
        return Ok(text.to_string());
    }
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let Some(end) = text[i..].find(';') else {
                return Err(PlistError::Invalid("XML entity"));
            };
            let entity = &text[i + 1..i + end];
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
                return Err(PlistError::Invalid("XML entity"));
            };
            out.push(ch);
            i += end + 1;
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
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

const SECONDS_1970_TO_2001: i64 = 978_307_200;

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

/// Parses a property-list XML `<date>` value (`YYYY-MM-DDTHH:MM:SSZ`) into
/// seconds since 2001-01-01T00:00:00Z.
fn parse_iso8601_date(text: &str) -> Option<f64> {
    let text = text.trim();
    let (date_part, time_part) = text.split_once('T').or_else(|| text.split_once(' '))?;
    let mut date_iter = date_part.split('-');
    let year: i64 = date_iter.next()?.parse().ok()?;
    let month: u32 = date_iter.next()?.parse().ok()?;
    let day: u32 = date_iter.next()?.parse().ok()?;
    if date_iter.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (clock, offset_seconds) = if let Some(stripped) = time_part.strip_suffix('Z') {
        (stripped, 0i64)
    } else if let Some(stripped) = time_part.strip_suffix('z') {
        (stripped, 0i64)
    } else if let Some(index) = time_part.rfind(['+', '-']) {
        let (clock, offset) = time_part.split_at(index);
        let sign = if offset.starts_with('-') { -1i64 } else { 1 };
        let mut parts = offset[1..].split(':');
        let oh: i64 = parts.next()?.parse().ok()?;
        let om: i64 = parts.next().unwrap_or("0").parse().ok()?;
        (clock, sign * (oh * 3600 + om * 60))
    } else {
        (time_part, 0i64)
    };
    let mut time_iter = clock.split(':');
    let hour: i64 = time_iter.next()?.parse().ok()?;
    let minute: i64 = time_iter.next()?.parse().ok()?;
    let second_text = time_iter.next()?;
    if time_iter.next().is_some() || hour > 23 || minute > 59 {
        return None;
    }
    let (whole_second, fraction) = match second_text.split_once('.') {
        Some((whole, frac)) => {
            let frac_value = if frac.is_empty() {
                0.0
            } else {
                format!("0.{frac}").parse::<f64>().ok()?
            };
            (whole.parse::<i64>().ok()?, frac_value)
        }
        None => (second_text.parse::<i64>().ok()?, 0.0),
    };
    if !(0..=60).contains(&whole_second) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + whole_second
        - offset_seconds
        - SECONDS_1970_TO_2001;
    Some(seconds as f64 + fraction)
}

/// Formats seconds since 2001-01-01T00:00:00Z as a property-list XML
/// `<date>` value.
fn format_iso8601_date(seconds: f64) -> String {
    let total = (seconds + SECONDS_1970_TO_2001 as f64).floor();
    let total = if total.is_finite() { total as i64 } else { 0 };
    let days = total.div_euclid(86_400);
    let rem = total.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    )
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
        Value::Date(seconds) => {
            out.push_str("<date>");
            out.push_str(&format_iso8601_date(*seconds));
            out.push_str("</date>\n");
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
        Value::Date(v) => {
            out.push(0x33);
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
    let table_len = num_objects
        .checked_mul(offset_size as u64)
        .ok_or(PlistError::Truncated("offset table"))?;
    let table_end = offset_table_offset
        .checked_add(table_len)
        .ok_or(PlistError::Truncated("offset table"))?;
    if table_end > data.len() as u64 {
        return Err(PlistError::Truncated("offset table"));
    }
    let num_objects =
        usize::try_from(num_objects).map_err(|_| PlistError::Truncated("offset table"))?;
    let offset_table_offset =
        usize::try_from(offset_table_offset).map_err(|_| PlistError::Truncated("offset table"))?;
    let mut offsets = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let start = i
            .checked_mul(offset_size)
            .and_then(|rel| offset_table_offset.checked_add(rel))
            .ok_or(PlistError::Truncated("offset table"))?;
        let end = start
            .checked_add(offset_size)
            .ok_or(PlistError::Truncated("offset table"))?;
        let entry = data
            .get(start..end)
            .ok_or(PlistError::Truncated("offset table"))?;
        let off = read_be(entry)?;
        if off >= offset_table_offset as u64 {
            return Err(PlistError::Truncated("object offset"));
        }
        offsets.push(off as usize);
    }
    let mut parser = BinaryParser {
        data,
        offsets: &offsets,
        ref_size,
        depth: 0,
        budget: BINARY_MAX_NODES,
        object_end: offset_table_offset,
    };
    parser.parse_object(top_object as usize)
}

struct BinaryParser<'a> {
    data: &'a [u8],
    offsets: &'a [usize],
    ref_size: usize,
    depth: usize,
    budget: usize,
    /// Objects live before the offset table; payloads may not cross it.
    object_end: usize,
}

impl<'a> BinaryParser<'a> {
    fn slice_at(
        &self,
        start: usize,
        len: usize,
        what: &'static str,
    ) -> Result<&'a [u8], PlistError> {
        let end = start.checked_add(len).ok_or(PlistError::Truncated(what))?;
        if end > self.object_end {
            return Err(PlistError::Truncated(what));
        }
        self.data.get(start..end).ok_or(PlistError::Truncated(what))
    }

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
        if !matches!(size, 1 | 2 | 4 | 8) {
            return Err(PlistError::Unsupported("integer size"));
        }
        let bytes_start = base
            .checked_add(1)
            .ok_or(PlistError::Truncated("collection length"))?;
        let bytes = self.slice_at(bytes_start, size, "collection length")?;
        let value = read_be(bytes)?;
        let next = bytes_start
            .checked_add(size)
            .ok_or(PlistError::Truncated("collection length"))?;
        let value =
            usize::try_from(value).map_err(|_| PlistError::Unsupported("collection length"))?;
        Ok((value, next))
    }

    fn parse_object(&mut self, index: usize) -> Result<Value, PlistError> {
        if self.depth >= BINARY_MAX_DEPTH {
            return Err(PlistError::Invalid("plist nesting"));
        }
        if self.budget == 0 {
            return Err(PlistError::Unsupported("plist node limit"));
        }
        self.budget -= 1;
        self.depth += 1;
        let result = self.parse_object_inner(index);
        self.depth -= 1;
        result
    }

    fn parse_object_inner(&mut self, index: usize) -> Result<Value, PlistError> {
        let start = *self
            .offsets
            .get(index)
            .ok_or(PlistError::Invalid("object index"))?;
        if start >= self.object_end {
            return Err(PlistError::Truncated("object"));
        }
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
                if !matches!(size, 1 | 2 | 4 | 8 | 16) {
                    return Err(PlistError::Unsupported("integer size"));
                }
                let body = start
                    .checked_add(1)
                    .ok_or(PlistError::Truncated("integer"))?;
                let bytes = self.slice_at(body, size, "integer")?;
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
                if !matches!(size, 4 | 8) {
                    return Err(PlistError::Unsupported("real size"));
                }
                let body = start.checked_add(1).ok_or(PlistError::Truncated("real"))?;
                let bytes = self.slice_at(body, size, "real")?;
                if size == 4 {
                    let bits = read_be(bytes)? as u32;
                    Ok(Value::Real(f32::from_bits(bits) as f64))
                } else {
                    Ok(Value::Real(f64::from_bits(read_be(bytes)?)))
                }
            }
            0x3 => {
                // Date: only marker 0x33 is defined (8-byte big-endian double,
                // seconds since 2001).
                if marker != 0x33 {
                    return Err(PlistError::Unsupported("date marker"));
                }
                let body = start.checked_add(1).ok_or(PlistError::Truncated("date"))?;
                let bytes = self.slice_at(body, 8, "date")?;
                let seconds = f64::from_bits(read_be(bytes)?);
                Ok(Value::Date(seconds))
            }
            0x4 => {
                let body_start = start
                    .checked_add(1)
                    .ok_or(PlistError::Truncated("object"))?;
                let (len, body) = self.read_count(low, body_start)?;
                let bytes = self.slice_at(body, len, "data")?;
                Ok(Value::Data(bytes.to_vec()))
            }
            0x5 => {
                let body_start = start
                    .checked_add(1)
                    .ok_or(PlistError::Truncated("object"))?;
                let (len, body) = self.read_count(low, body_start)?;
                let bytes = self.slice_at(body, len, "ASCII string")?;
                Ok(Value::String(String::from_utf8_lossy(bytes).into_owned()))
            }
            0x6 => {
                let body_start = start
                    .checked_add(1)
                    .ok_or(PlistError::Truncated("object"))?;
                let (len, body) = self.read_count(low, body_start)?;
                let byte_len = len
                    .checked_mul(2)
                    .ok_or(PlistError::Truncated("UTF-16 string"))?;
                let bytes = self.slice_at(body, byte_len, "UTF-16 string")?;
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
                let body_start = start
                    .checked_add(1)
                    .ok_or(PlistError::Truncated("object"))?;
                let (len, body) = self.read_count(low, body_start)?;
                let bytes = self.slice_at(body, len, "UTF-8 string")?;
                let s = std::str::from_utf8(bytes).map_err(|_| PlistError::InvalidUtf8)?;
                Ok(Value::String(s.to_string()))
            }
            0x8 => {
                let size = low as usize + 1;
                if size > 8 {
                    return Err(PlistError::Unsupported("UID size"));
                }
                let body = start.checked_add(1).ok_or(PlistError::Truncated("UID"))?;
                let bytes = self.slice_at(body, size, "UID")?;
                Ok(Value::Integer(read_be(bytes)? as i64))
            }
            0xA | 0xC => {
                let body_start = start
                    .checked_add(1)
                    .ok_or(PlistError::Truncated("object"))?;
                let (len, body) = self.read_count(low, body_start)?;
                if len > BINARY_MAX_NODES {
                    return Err(PlistError::Unsupported("array too large"));
                }
                let refs_bytes = len
                    .checked_mul(self.ref_size)
                    .ok_or(PlistError::Truncated("array refs"))?;
                let _ = self.slice_at(body, refs_bytes, "array refs")?;
                let mut values = Vec::with_capacity(len.min(4096));
                let mut pos = body;
                for _ in 0..len {
                    let ref_bytes = self.slice_at(pos, self.ref_size, "array ref")?;
                    let ref_index = self.parse_ref(ref_bytes)?;
                    pos = pos
                        .checked_add(self.ref_size)
                        .ok_or(PlistError::Truncated("array refs"))?;
                    values.push(self.parse_object(ref_index)?);
                }
                Ok(Value::Array(values))
            }
            0xD => {
                let body_start = start
                    .checked_add(1)
                    .ok_or(PlistError::Truncated("object"))?;
                let (len, pos) = self.read_count(low, body_start)?;
                if len > BINARY_MAX_NODES {
                    return Err(PlistError::Unsupported("dictionary too large"));
                }
                let keys_start = pos;
                let refs_bytes = len
                    .checked_mul(self.ref_size)
                    .ok_or(PlistError::Invalid("dict"))?;
                let values_start = keys_start
                    .checked_add(refs_bytes)
                    .ok_or(PlistError::Truncated("dict"))?;
                let total_bytes = refs_bytes
                    .checked_mul(2)
                    .ok_or(PlistError::Truncated("dict"))?;
                let _ = self.slice_at(keys_start, total_bytes, "dict")?;
                let mut dict = Dictionary::new();
                let mut key_pos = keys_start;
                let mut val_pos = values_start;
                for _ in 0..len {
                    let key_bytes = self.slice_at(key_pos, self.ref_size, "dict key ref")?;
                    let key_ref = self.parse_ref(key_bytes)?;
                    key_pos = key_pos
                        .checked_add(self.ref_size)
                        .ok_or(PlistError::Truncated("dict key ref"))?;
                    let val_bytes = self.slice_at(val_pos, self.ref_size, "dict value ref")?;
                    let val_ref = self.parse_ref(val_bytes)?;
                    val_pos = val_pos
                        .checked_add(self.ref_size)
                        .ok_or(PlistError::Truncated("dict value ref"))?;
                    let key = match self.parse_object(key_ref)? {
                        Value::String(s) => s,
                        _ => return Err(PlistError::Invalid("dictionary key")),
                    };
                    let value = self.parse_object(val_ref)?;
                    dict.insert(key, value);
                }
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

// ---------------------------------------------------------------------------
// IOKit OSSerialize binary format (`\323\0\0\0`, little-endian words)
// ---------------------------------------------------------------------------

const OS_END_COLLECTION: u32 = 0x8000_0000;
const OS_TYPE_MASK: u32 = 0x7f00_0000;
const OS_LEN_MASK: u32 = 0x00ff_ffff;
const OS_DICT: u32 = 0x0100_0000;
const OS_ARRAY: u32 = 0x0200_0000;
const OS_SET: u32 = 0x0300_0000;
const OS_NUMBER: u32 = 0x0400_0000;
const OS_SYMBOL: u32 = 0x0800_0000;
const OS_STRING: u32 = 0x0900_0000;
const OS_DATA: u32 = 0x0a00_0000;
const OS_BOOL: u32 = 0x0b00_0000;
const OS_OBJECT: u32 = 0x0c00_0000;

/// Serialises a value in IOKit's `OSSerialize` binary format (`d3 00 00 00`),
/// the format used by the Mach `*_bin` routines and by modern libIOKit
/// matching dictionaries (unlike CF's `bplist00`).
pub fn to_osserialize(value: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&[0xd3, 0, 0, 0]);
    // XNU's serializer starts with endCollection set so the root object (or
    // its last child) carries the end-of-collection bit.
    let mut end_collection = true;
    encode_os_value(value, &mut out, &mut end_collection);
    out
}

fn os_word(out: &mut Vec<u8>, word: u32) {
    out.extend_from_slice(&word.to_le_bytes());
}

fn os_tag(out: &mut Vec<u8>, kind: u32, len: usize, end_collection: &mut bool) {
    let mut word = kind | (len as u32 & OS_LEN_MASK);
    if *end_collection {
        word |= OS_END_COLLECTION;
    }
    *end_collection = false;
    os_word(out, word);
}

fn os_pad(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn encode_os_symbol(out: &mut Vec<u8>, key: &str, end_collection: &mut bool) {
    let bytes = key.as_bytes();
    os_tag(out, OS_SYMBOL, bytes.len() + 1, end_collection);
    out.extend_from_slice(bytes);
    out.push(0);
    os_pad(out);
}

fn encode_os_value(value: &Value, out: &mut Vec<u8>, end_collection: &mut bool) {
    match value {
        Value::Dictionary(dict) => {
            os_tag(out, OS_DICT, dict.len(), end_collection);
            let count = dict.len();
            for (index, (key, value)) in dict.iter().enumerate() {
                encode_os_symbol(out, key, end_collection);
                *end_collection = index + 1 == count;
                encode_os_value(value, out, end_collection);
            }
        }
        Value::Array(values) => {
            os_tag(out, OS_ARRAY, values.len(), end_collection);
            let count = values.len();
            for (index, value) in values.iter().enumerate() {
                *end_collection = index + 1 == count;
                encode_os_value(value, out, end_collection);
            }
        }
        Value::String(text) => {
            let bytes = text.as_bytes();
            os_tag(out, OS_STRING, bytes.len(), end_collection);
            out.extend_from_slice(bytes);
            os_pad(out);
        }
        Value::Data(bytes) => {
            os_tag(out, OS_DATA, bytes.len(), end_collection);
            out.extend_from_slice(bytes);
            os_pad(out);
        }
        Value::Integer(number) => {
            os_tag(out, OS_NUMBER, 64, end_collection);
            out.extend_from_slice(&(*number as u64).to_le_bytes());
        }
        Value::Real(number) | Value::Date(number) => {
            os_tag(out, OS_NUMBER, 63, end_collection);
            out.extend_from_slice(&number.to_bits().to_le_bytes());
        }
        Value::Bool(value) => {
            os_tag(out, OS_BOOL, usize::from(*value), end_collection);
        }
        Value::Null => {
            os_tag(out, OS_DATA, 0, end_collection);
        }
    }
}

/// Parses an IOKit `OSSerialize` binary blob (`d3 00 00 00` signature).
pub fn parse_osserialize(data: &[u8]) -> Result<Value, PlistError> {
    if data.len() < 4 || data[0] != 0xd3 || data[1..4] != [0, 0, 0] {
        return Err(PlistError::Invalid("OSSerialize signature"));
    }
    let mut parser = OsParser {
        data,
        pos: 4,
        objects: Vec::new(),
        depth: 0,
        budget: BINARY_MAX_NODES,
    };
    let value = parser.parse_value()?;
    if parser.pos != data.len() {
        return Err(PlistError::Invalid("OSSerialize trailing bytes"));
    }
    Ok(value)
}

struct OsParser<'a> {
    data: &'a [u8],
    pos: usize,
    objects: Vec<Value>,
    depth: usize,
    budget: usize,
}

impl OsParser<'_> {
    fn take(&mut self, len: usize) -> Result<&[u8], PlistError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(PlistError::Truncated("OSSerialize payload"))?;
        if end > self.data.len() {
            return Err(PlistError::Truncated("OSSerialize payload"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn word(&mut self) -> Result<u32, PlistError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
    }

    fn padded_len(len: usize) -> Result<usize, PlistError> {
        len.checked_add(3)
            .map(|value| value & !3)
            .ok_or(PlistError::Truncated("OSSerialize payload"))
    }

    fn record(&mut self, value: Value) -> Result<Value, PlistError> {
        if self.objects.len() >= BINARY_MAX_NODES {
            return Err(PlistError::Unsupported("OSSerialize node limit"));
        }
        self.objects.push(value.clone());
        Ok(value)
    }

    fn parse_value(&mut self) -> Result<Value, PlistError> {
        if self.depth >= BINARY_MAX_DEPTH {
            return Err(PlistError::Invalid("OSSerialize nesting"));
        }
        if self.budget == 0 {
            return Err(PlistError::Unsupported("OSSerialize node limit"));
        }
        self.budget -= 1;
        self.depth += 1;
        let result = self.parse_value_inner();
        self.depth -= 1;
        result
    }

    fn parse_value_inner(&mut self) -> Result<Value, PlistError> {
        let word = self.word()?;
        let kind = word & OS_TYPE_MASK;
        let len = (word & OS_LEN_MASK) as usize;
        match kind {
            OS_OBJECT => self
                .objects
                .get(len)
                .cloned()
                .ok_or(PlistError::Invalid("OSSerialize object reference")),
            OS_DICT => {
                if len > BINARY_MAX_NODES {
                    return Err(PlistError::Unsupported("OSSerialize dictionary"));
                }
                if self.objects.len() >= BINARY_MAX_NODES {
                    return Err(PlistError::Unsupported("OSSerialize node limit"));
                }
                let index = self.objects.len();
                self.objects.push(Value::Null);
                let mut dict = Dictionary::new();
                for _ in 0..len {
                    let key = match self.parse_value()? {
                        Value::String(text) => text,
                        _ => return Err(PlistError::Invalid("OSSerialize dictionary key")),
                    };
                    let value = self.parse_value()?;
                    dict.insert(key, value);
                }
                let value = Value::Dictionary(dict);
                self.objects[index] = value.clone();
                Ok(value)
            }
            OS_ARRAY | OS_SET => {
                if len > BINARY_MAX_NODES {
                    return Err(PlistError::Unsupported("OSSerialize array"));
                }
                if self.objects.len() >= BINARY_MAX_NODES {
                    return Err(PlistError::Unsupported("OSSerialize node limit"));
                }
                let index = self.objects.len();
                self.objects.push(Value::Null);
                let mut values = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    values.push(self.parse_value()?);
                }
                let value = Value::Array(values);
                self.objects[index] = value.clone();
                Ok(value)
            }
            OS_NUMBER => {
                let raw = self.take(8)?;
                let bits = u64::from_le_bytes(raw.try_into().expect("8 bytes"));
                let value = match len {
                    63 => Value::Real(f64::from_bits(bits)),
                    31 => Value::Real(f64::from(f32::from_bits(bits as u32))),
                    8 | 16 | 32 | 64 => Value::Integer(bits as i64),
                    _ => return Err(PlistError::Unsupported("OSSerialize number width")),
                };
                self.record(value)
            }
            OS_SYMBOL => {
                if len == 0 {
                    return Err(PlistError::Invalid("OSSerialize symbol"));
                }
                let padded = Self::padded_len(len)?;
                let bytes = self.take(padded)?;
                if bytes[len - 1] != 0 {
                    return Err(PlistError::Invalid("OSSerialize symbol terminator"));
                }
                let text = std::str::from_utf8(&bytes[..len - 1])
                    .map_err(|_| PlistError::InvalidUtf8)?;
                let value = Value::String(text.to_string());
                self.record(value)
            }
            OS_STRING => {
                let padded = Self::padded_len(len)?;
                let bytes = self.take(padded)?;
                let text = std::str::from_utf8(&bytes[..len])
                    .map_err(|_| PlistError::InvalidUtf8)?;
                let value = Value::String(text.to_string());
                self.record(value)
            }
            OS_DATA => {
                let padded = Self::padded_len(len)?;
                let bytes = self.take(padded)?;
                let value = Value::Data(bytes[..len].to_vec());
                self.record(value)
            }
            OS_BOOL => self.record(Value::Bool(len != 0)),
            _ => Err(PlistError::Unsupported("OSSerialize object type")),
        }
    }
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

    // -----------------------------------------------------------------
    // Deterministic robustness / fuzz tests
    // -----------------------------------------------------------------

    fn stress_scale() -> usize {
        std::env::var("LSE_STRESS_SCALE")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(1)
            .clamp(1, 8)
    }

    fn xorshift64(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    fn random_bytes(state: &mut u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let word = xorshift64(state).to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&word[..take]);
        }
        out
    }

    fn write_be_at(buf: &mut [u8], start: usize, value: u64, width: usize) {
        let bytes = value.to_be_bytes();
        buf[start..start + width].copy_from_slice(&bytes[8 - width..]);
    }

    fn patch_trailer(buf: &mut [u8], trailer_offset: usize, value: u64, width: usize) {
        let start = buf.len() - 32 + trailer_offset;
        write_be_at(buf, start, value, width);
    }

    /// Builds a syntactically valid bplist wrapper around raw object bytes.
    fn make_bplist(
        objects: &[Vec<u8>],
        top: usize,
        offset_size: usize,
        ref_size: usize,
    ) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(b"bplist00");
        let mut offsets = Vec::with_capacity(objects.len());
        for object in objects {
            offsets.push(data.len() as u64);
            data.extend_from_slice(object);
        }
        let offset_table_offset = data.len() as u64;
        for offset in &offsets {
            let mut bytes = [0u8; 8];
            bytes[8 - offset_size..].copy_from_slice(&offset.to_be_bytes()[8 - offset_size..]);
            data.extend_from_slice(&bytes[8 - offset_size..]);
        }
        data.extend_from_slice(&[0u8; 6]);
        data.push(offset_size as u8);
        data.push(ref_size as u8);
        data.extend_from_slice(&(objects.len() as u64).to_be_bytes());
        data.extend_from_slice(&(top as u64).to_be_bytes());
        data.extend_from_slice(&offset_table_offset.to_be_bytes());
        data
    }

    fn int_object_marker(value: u64, width: usize) -> Vec<u8> {
        let marker = match width {
            1 => 0x10,
            2 => 0x11,
            4 => 0x12,
            8 => 0x13,
            _ => panic!("bad width"),
        };
        let mut out = vec![marker];
        let bytes = value.to_be_bytes();
        out.extend_from_slice(&bytes[8 - width..]);
        out
    }

    fn count_object(marker: u8, count: u64) -> Vec<u8> {
        let mut out = vec![marker | 0x0F];
        out.extend_from_slice(&int_object_marker(count, 8));
        out
    }

    #[test]
    fn fuzz_pseudo_random_buffers_are_rejected_without_panicking() {
        let scale = stress_scale();
        let rounds = 10_000usize * scale;
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let started = std::time::Instant::now();
        let mut accepted = 0usize;
        for i in 0..rounds {
            let len = if i % 50 == 0 {
                (xorshift64(&mut state) as usize) % 4096
            } else {
                (xorshift64(&mut state) as usize) % 257
            };
            let mut buf = random_bytes(&mut state, len);
            // Occasionally put a real magic in front so the binary parser gets
            // past its initial header check with random bytes following.
            if i % 37 == 0 && buf.len() >= 8 {
                buf[..8].copy_from_slice(b"bplist00");
            } else if i % 53 == 0 && buf.len() >= 7 {
                buf[..7].copy_from_slice(b"<plist>");
            }
            let result = parse(&buf);
            if result.is_ok() {
                accepted += 1;
            }
            // Exercise both codecs directly as well; invalid UTF-8 must fail
            // cleanly and the binary parser must reject arbitrary headers.
            let _ = parse_xml(&buf);
            let _ = parse_binary(&buf);
        }
        assert_eq!(
            accepted, 0,
            "random fuzz buffers unexpectedly parsed as valid plists"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10 * scale as u64),
            "random fuzz pass took too long"
        );
    }

    #[test]
    fn fuzz_mutations_truncations_and_duplications() {
        let value = sample();
        let xml = to_xml(&value);
        let xml_bytes = xml.as_bytes();
        let bin = to_binary(&value);
        let started = std::time::Instant::now();

        // Truncation at every byte boundary. Every proper binary prefix has no
        // complete trailer; every XML prefix before the final newline lacks a
        // complete document.
        for len in 0..bin.len() {
            assert!(
                parse_binary(&bin[..len]).is_err(),
                "truncated binary plist at {len} unexpectedly parsed"
            );
        }
        assert!(parse_binary(&bin).is_ok());
        for len in 0..xml_bytes.len() - 1 {
            assert!(
                parse_xml(&xml_bytes[..len]).is_err(),
                "truncated XML plist at {len} unexpectedly parsed"
            );
        }
        assert!(parse_xml(&xml_bytes[..xml_bytes.len() - 1]).is_ok());

        // Single-byte flips at every offset. Some flips in string content stay
        // valid, so only panic-freedom and bounded runtime are asserted here.
        let masks = [0x01u8, 0x80, 0xff];
        for idx in 0..bin.len() {
            for mask in masks {
                let mut mutated = bin.clone();
                mutated[idx] ^= mask;
                let _ = parse_binary(&mutated);
                let _ = parse(&mutated);
            }
        }
        for idx in 0..xml_bytes.len() {
            for mask in [0x01u8, 0x80] {
                let mut mutated = xml_bytes.to_vec();
                mutated[idx] ^= mask;
                let _ = parse_xml(&mutated);
                let _ = parse(&mutated);
            }
        }

        // Structural flips that must be rejected.
        let mut bad_magic = bin.clone();
        bad_magic[0] ^= 0x01;
        assert!(parse_binary(&bad_magic).is_err());
        let mut bad_plist = xml_bytes.to_vec();
        bad_plist[0] = b' ';
        assert!(parse_xml(&bad_plist).is_err());
        for bad in [
            xml.replace("</plist>", ""),
            xml.replace("</dict>", "</array>"),
            xml.replace("<string>", "<strin>"),
            format!("{xml}<extra/>"),
            xml.replace(">A-B-C<", ">A-B-C"),
        ] {
            assert!(
                parse_xml(bad.as_bytes()).is_err(),
                "expected malformed XML to fail: {bad:?}"
            );
        }

        // Duplicating spans at many positions must never panic (usually it
        // corrupts the trailer/lengths and is rejected).
        let mut err_count = 0usize;
        for &(start, span_len) in &[
            (0usize, 8usize),
            (8usize, bin.len().saturating_sub(8) / 2),
            (bin.len() / 2, bin.len() / 4),
        ] {
            if span_len == 0 || start + span_len > bin.len() {
                continue;
            }
            for dest in [0, 1, 8, bin.len() / 2, bin.len()] {
                if dest > bin.len() {
                    continue;
                }
                let mut duplicated = bin.clone();
                let span = bin[start..start + span_len].to_vec();
                duplicated.splice(dest..dest, span);
                if parse_binary(&duplicated).is_err() {
                    err_count += 1;
                }
            }
        }
        assert!(err_count > 0, "duplicated binary spans should be rejected");
        for (start, span_len) in [(0usize, 20usize), (xml_bytes.len() / 2, 40usize)] {
            if start + span_len > xml_bytes.len() {
                continue;
            }
            for dest in [0, 10, xml_bytes.len() / 2, xml_bytes.len()] {
                let mut duplicated = xml_bytes.to_vec();
                let span = xml_bytes[start..start + span_len].to_vec();
                duplicated.splice(dest..dest, span);
                let _ = parse_xml(&duplicated);
            }
        }

        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "mutation pass took too long"
        );
    }

    #[test]
    fn fuzz_absurd_lengths_counts_offsets_and_integer_edges() {
        let base = to_binary(&Value::String("x".into()));

        // Trailer fields: huge object count, top object, offset table offset.
        for (trailer_offset, width, value) in [
            (8usize, 8usize, u64::MAX), // num_objects
            (16, 8, u64::MAX),          // top_object
            (16, 8, 10_000),            // top_object >= num_objects
            (24, 8, u64::MAX),          // offset_table_offset
            (24, 8, base.len() as u64), // offset table starts at EOF
        ] {
            let mut mutated = base.clone();
            patch_trailer(&mut mutated, trailer_offset, value, width);
            assert!(
                parse_binary(&mutated).is_err(),
                "absurd trailer offset {trailer_offset} must fail"
            );
        }
        for bad_size in [0u8, 9, 255] {
            let mut mutated = base.clone();
            let offset_pos = mutated.len() - 32 + 6;
            mutated[offset_pos] = bad_size;
            assert!(parse_binary(&mutated).is_err());
            let mut mutated = base.clone();
            let ref_pos = mutated.len() - 32 + 7;
            mutated[ref_pos] = bad_size;
            assert!(parse_binary(&mutated).is_err());
        }

        // Out-of-range object offsets in the offset table.
        let offset_table = {
            let trailer = &base[base.len() - 32..];
            u64::from_be_bytes(trailer[24..32].try_into().unwrap()) as usize
        };
        let mut bad_offset = base.clone();
        bad_offset[offset_table] = 0xff;
        assert!(parse_binary(&bad_offset).is_err());

        // Raw object markers with absurd counts/lengths.
        let huge_counts = [
            count_object(0x40, u64::MAX),   // data, len=u64::MAX
            count_object(0x50, u64::MAX),   // ASCII string
            count_object(0x60, u64::MAX),   // UTF-16 string (len*2 overflow)
            count_object(0x70, u64::MAX),   // UTF-8 string
            count_object(0xA0, u64::MAX),   // array
            count_object(0xD0, u64::MAX),   // dict
            count_object(0xA0, 1u64 << 40), // array beyond node limit
            count_object(0xD0, 1u64 << 40), // dict beyond node limit
        ];
        for (index, object) in huge_counts.into_iter().enumerate() {
            let mut copy = object.clone();
            let plist = make_bplist(&[copy.clone()], 0, 1, 1);
            assert!(
                parse_binary(&plist).is_err(),
                "huge object count case {index} must fail"
            );
            // Also ensure 16-byte integer markers inside counts fail cleanly.
            copy.truncate(1);
            copy.push(0x14);
            copy.extend_from_slice(&[0u8; 16]);
            let plist = make_bplist(&[copy], 0, 1, 1);
            assert!(parse_binary(&plist).is_err());
        }

        // Bad integer/real/string markers and one-byte truncated objects.
        let bad_objects: Vec<Vec<u8>> = vec![
            vec![0x1F],       // integer with 32 KiB payload marker
            vec![0x27],       // real with 128-byte payload marker
            vec![0x2F],       // real with huge payload marker
            vec![0x3F],       // date marker with odd nibble (still 8 bytes expected)
            vec![0x90],       // UID with 1 byte missing
            vec![0x51],       // ASCII string claiming 1 byte, none present
            vec![0x4F, 0x10], // data count marker without count byte
            vec![0xD1],       // dict claiming one pair, no refs
            vec![0xA1],       // array claiming one ref, no ref
            vec![0xA1, 0x09], // array ref to nonexistent object index
        ];
        for (index, object) in bad_objects.into_iter().enumerate() {
            let plist = make_bplist(std::slice::from_ref(&object), 0, 1, 1);
            assert!(
                parse_binary(&plist).is_err(),
                "bad object {index} {object:02x?} unexpectedly parsed"
            );
        }

        // Huge offset table / object counts in the trailer with a short buffer.
        let tiny = b"bplist00";
        assert!(parse_binary(tiny).is_err());
        let mut short = vec![0u8; 40];
        short[..8].copy_from_slice(b"bplist00");
        assert!(parse_binary(&short).is_err());
    }

    #[test]
    fn fuzz_nesting_and_dag_amplification_are_bounded() {
        let started = std::time::Instant::now();

        // Deep XML arrays and dictionaries must hit the XML depth limit.
        let mut xml_arrays = String::from("<plist version=\"1.0\">");
        for _ in 0..500 {
            xml_arrays.push_str("<array>");
        }
        xml_arrays.push_str("<string>x</string>");
        for _ in 0..500 {
            xml_arrays.push_str("</array>");
        }
        xml_arrays.push_str("</plist>");
        assert!(parse_xml(xml_arrays.as_bytes()).is_err());

        let mut xml_dicts = String::from("<plist version=\"1.0\">");
        for _ in 0..300 {
            xml_dicts.push_str("<dict><key>k</key>");
        }
        xml_dicts.push_str("<true/>");
        for _ in 0..300 {
            xml_dicts.push_str("</dict>");
        }
        xml_dicts.push_str("</plist>");
        assert!(parse_xml(xml_dicts.as_bytes()).is_err());

        // Deep binary array chain (objects 0..depth-1 each reference the next).
        let depth = 600usize;
        let mut objects = Vec::with_capacity(depth);
        for i in 0..depth {
            if i + 1 == depth {
                objects.push(vec![0x09]); // true
            } else {
                objects.push(vec![0xA1, (i + 1) as u8]);
            }
        }
        let deep = make_bplist(&objects, 0, 2, 1);
        assert!(parse_binary(&deep).is_err());

        // Binary reference DAG: each level branches 100 ways into the next;
        // without a node budget this would expand 100^5 times.
        let mut dag_objects: Vec<Vec<u8>> = Vec::new();
        for level in 0..5usize {
            let mut object = vec![0xAF];
            object.extend_from_slice(&int_object_marker(100, 1));
            for _ in 0..100 {
                object.push((level + 1) as u8);
            }
            dag_objects.push(object);
        }
        dag_objects.push(vec![0x09]);
        let dag = make_bplist(&dag_objects, 0, 2, 1);
        assert!(dag.len() < 2048);
        assert!(parse_binary(&dag).is_err());

        // Binary dictionary DAG too: 4 levels, 30 keys and 30 branching
        // values each. The last level references a tiny string/true pair.
        let mut dict_objects: Vec<Vec<u8>> = Vec::new();
        for level in 0..4usize {
            let mut object = vec![0xDF];
            object.extend_from_slice(&int_object_marker(30, 1));
            let next_dict = if level + 1 < 4 { (level + 1) as u8 } else { 4 };
            object.extend(std::iter::repeat_n(4u8, 30)); // key object 4 = "k"
            object.extend(std::iter::repeat_n(next_dict, 30)); // next dict / true
            dict_objects.push(object);
        }
        dict_objects.push(vec![0x51, b'k']);
        dict_objects.push(vec![0x09]);
        let dict_tree = make_bplist(&dict_objects, 0, 2, 1);
        assert!(parse_binary(&dict_tree).is_err());

        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "nesting/DAG robustness test took too long"
        );
    }

    #[test]
    fn parser_handles_random_bytes_in_every_prefix_class() {
        // Targeted malformed inputs that historically trigger unchecked
        // arithmetic, huge preallocations or recursion issues.
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"bplist00".to_vec(),
            b"bplist00\x00".to_vec(),
            b"bplist00".iter().copied().chain([0u8; 100]).collect(),
            b"<plist".to_vec(),
            b"<plist></plist>".to_vec(),
            b"<plist><array>".to_vec(),
            b"<plist><dict><key>a</key></dict></plist>".to_vec(),
            b"<plist><dict><key>a</key><string>x</string></dict></plist>garbage".to_vec(),
            b"<plist><integer>not-an-int</integer></plist>".to_vec(),
            b"<plist><real>NaN-not</real></plist>".to_vec(),
            b"<plist><data>!!!!</data></plist>".to_vec(),
            b"<plist><string>&#x110000;</string></plist>".to_vec(),
            b"<plist><string>&amp;&amp;&amp;</string></plist>".to_vec(),
            b"<plist><true/></plist>".to_vec(),
        ];
        let expected = [
            false, false, false, false, false, false, false, false, false, false, false, false,
            false, true, true,
        ];
        assert_eq!(cases.len(), expected.len());
        for (index, (case, should_parse)) in cases.iter().zip(expected).enumerate() {
            let result = parse(case);
            assert_eq!(
                result.is_ok(),
                should_parse,
                "case {index} {case:02x?} returned {result:?}"
            );
        }
        // Invalid UTF-8 must be rejected by the XML parser, not panic.
        assert!(parse_xml(&[0xff, 0xfe, 0xfd]).is_err());
        // Binary parser must reject arbitrary short/noisy buffers.
        let mut state = 0x1234_5678_9abc_def0u64;
        for len in 0..64usize {
            let buf = random_bytes(&mut state, len);
            assert!(parse_binary(&buf).is_err());
        }
    }
}
