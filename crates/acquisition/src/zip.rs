//! Small ZIP / ZIP64 central-directory reader.
//!
//! Only what the acquisition layer needs: entry names, methods, sizes, CRCs, and
//! local-header offsets. Works over any [`RangeReader`], so the same code indexes a
//! local IPSW or the tail of a remote one using a handful of ranged GETs.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{AcquireError, Result};
use crate::http::HttpClient;

const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_LOCATOR: u32 = 0x0706_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const SIG_CENTRAL_HEADER: u32 = 0x0201_4b50;
const SIG_LOCAL_HEADER: u32 = 0x0403_4b50;
const ZIP64_EXTRA_ID: u16 = 0x0001;
/// Bytes read from the end of the archive when looking for the EOCD record.
const TAIL_READ_SIZE: u64 = 128 * 1024;
/// Largest central directory we are willing to buffer.
const MAX_CENTRAL_DIRECTORY: u64 = 256 * 1024 * 1024;
/// Largest single ranged read accepted by [`RangeReader`] implementations here.
const MAX_SINGLE_READ: u64 = 256 * 1024 * 1024;

/// Random-access byte reader used for ZIP structures.
pub trait RangeReader: Sync {
    /// Total number of bytes in the archive.
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Read exactly `len` bytes starting at absolute `offset`.
    fn read_range(&self, offset: u64, len: u64) -> Result<Vec<u8>>;
}

fn check_read_bounds(total: u64, offset: u64, len: u64, what: &str) -> Result<()> {
    if len > MAX_SINGLE_READ {
        return Err(AcquireError::Zip(format!(
            "{what}: refusing to read {len} bytes in one go (limit {MAX_SINGLE_READ})"
        )));
    }
    let end = offset
        .checked_add(len)
        .ok_or_else(|| AcquireError::Zip(format!("{what}: range offset overflow")))?;
    if end > total {
        return Err(AcquireError::Zip(format!(
            "{what}: range {offset}+{len} extends beyond the {total}-byte archive"
        )));
    }
    Ok(())
}

/// [`RangeReader`] over an in-memory slice (tests and small tools).
pub struct SliceRangeReader<'a> {
    data: &'a [u8],
}

impl<'a> SliceRangeReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
}

impl RangeReader for SliceRangeReader<'_> {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_range(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        check_read_bounds(self.len(), offset, len, "slice read")?;
        let start = offset as usize;
        Ok(self.data[start..start + len as usize].to_vec())
    }
}

/// [`RangeReader`] over a local file.
pub struct FileRangeReader {
    file: Mutex<File>,
    len: u64,
}

impl FileRangeReader {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).map_err(|e| AcquireError::io(path, e))?;
        let len = file
            .metadata()
            .map_err(|e| AcquireError::io(path, e))?
            .len();
        Ok(Self {
            file: Mutex::new(file),
            len,
        })
    }
}

impl RangeReader for FileRangeReader {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_range(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        check_read_bounds(self.len, offset, len, "file read")?;
        let mut file = self
            .file
            .lock()
            .map_err(|_| AcquireError::Internal("file range reader lock poisoned".into()))?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| AcquireError::Io {
                path: None,
                message: format!("seek to {offset}: {e}"),
            })?;
        let mut buf = vec![0u8; len as usize];
        file.read_exact(&mut buf).map_err(|e| AcquireError::Io {
            path: None,
            message: format!("read {len} bytes at {offset}: {e}"),
        })?;
        Ok(buf)
    }
}

/// [`RangeReader`] over HTTPS using single ranged GET requests (206 only).
pub struct HttpRangeReader<'a> {
    client: &'a HttpClient,
    url: &'a str,
    total_len: u64,
    timeout: Duration,
}

impl<'a> HttpRangeReader<'a> {
    pub fn new(client: &'a HttpClient, url: &'a str, total_len: u64, timeout: Duration) -> Self {
        Self {
            client,
            url,
            total_len,
            timeout,
        }
    }
}

impl RangeReader for HttpRangeReader<'_> {
    fn len(&self) -> u64 {
        self.total_len
    }

    fn read_range(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        check_read_bounds(self.total_len, offset, len, "HTTP range read")?;
        if len == 0 {
            return Ok(Vec::new());
        }
        self.client
            .get_range_bytes(self.url, offset, len, self.timeout)
            .map_err(|e| {
                AcquireError::http(
                    format!("ZIP range read at offset {offset} ({len} bytes)"),
                    e.message().to_string(),
                )
            })
    }
}

/// One central-directory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZipEntry {
    pub name: String,
    pub method: u16,
    pub flags: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
    pub is_dir: bool,
}

impl ZipEntry {
    pub fn is_stored(&self) -> bool {
        self.method == 0
    }

    pub fn is_deflated(&self) -> bool {
        self.method == 8
    }

    /// True when the member name is relative, has no NUL, and contains no `..` components.
    pub fn has_safe_name(&self) -> bool {
        is_safe_member_name(&self.name)
    }
}

/// Conservative member-name check for later extraction (no absolute paths, drive
/// letters, backslashes, NULs, empty components, or `..` components).
pub fn is_safe_member_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    if name.contains(':') {
        return false;
    }
    if name.chars().any(|c| c.is_control()) {
        return false;
    }
    let trimmed = name.strip_suffix('/').unwrap_or(name);
    if trimmed.is_empty() {
        return false;
    }
    trimmed
        .split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Parsed ZIP / ZIP64 archive index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipIndex {
    entries: Vec<ZipEntry>,
    cd_offset: u64,
    cd_size: u64,
    archive_len: u64,
    zip64: bool,
    comment_len: u16,
}

impl ZipIndex {
    /// Index a local archive file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let reader = FileRangeReader::open(path)?;
        Self::from_reader(&reader)
    }

    /// Index an in-memory archive (convenience for tests).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_reader(&SliceRangeReader::new(bytes))
    }

    /// Index an archive through any [`RangeReader`]: reads the tail (up to 128 KiB),
    /// the ZIP64 EOCD record if needed, and the central directory.
    pub fn from_reader(reader: &dyn RangeReader) -> Result<Self> {
        let total = reader.len();
        if total < 22 {
            return Err(AcquireError::Zip(format!(
                "file is too small to be a ZIP archive ({total} bytes)"
            )));
        }
        let tail_len = total.min(TAIL_READ_SIZE);
        let tail_start = total - tail_len;
        let tail = reader.read_range(tail_start, tail_len)?;
        let eocd_rel = find_eocd(&tail).ok_or_else(|| {
            AcquireError::Zip(
                "end-of-central-directory record not found in the last 128 KiB".into(),
            )
        })?;
        let eocd = parse_eocd(&tail, eocd_rel)?;

        let mut entries_total = eocd.entries_total as u64;
        let mut cd_size = eocd.cd_size as u64;
        let mut cd_offset = eocd.cd_offset as u64;
        let needs_zip64 = eocd.entries_total == 0xFFFF
            || eocd.cd_size == 0xFFFF_FFFF
            || eocd.cd_offset == 0xFFFF_FFFF
            || eocd.entries_disk == 0xFFFF;
        let mut zip64 = false;
        if needs_zip64 {
            if eocd_rel < 20 {
                return Err(AcquireError::Zip(
                    "ZIP64 locator not found immediately before the EOCD record".into(),
                ));
            }
            let locator = parse_zip64_locator(&tail[eocd_rel - 20..eocd_rel])?;
            let z64_offset = locator.zip64_eocd_offset;
            let z64_buf = if z64_offset >= tail_start && z64_offset + 56 <= total {
                let rel = (z64_offset - tail_start) as usize;
                tail[rel..rel + 56].to_vec()
            } else {
                check_read_bounds(total, z64_offset, 56, "ZIP64 EOCD read")?;
                reader.read_range(z64_offset, 56)?
            };
            let z = parse_zip64_eocd(&z64_buf)?;
            entries_total = z.entries_total;
            cd_size = z.cd_size;
            cd_offset = z.cd_offset;
            zip64 = true;
        }

        if cd_size > MAX_CENTRAL_DIRECTORY {
            return Err(AcquireError::Zip(format!(
                "central directory is too large ({cd_size} bytes; limit {MAX_CENTRAL_DIRECTORY})"
            )));
        }
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| AcquireError::Zip("central directory offset overflows".into()))?;
        if cd_end > total {
            return Err(AcquireError::Zip(format!(
                "central directory (offset {cd_offset}, {cd_size} bytes) extends beyond the {total}-byte archive"
            )));
        }
        let cd = if cd_offset >= tail_start && cd_end <= total {
            let rel = (cd_offset - tail_start) as usize;
            tail[rel..rel + cd_size as usize].to_vec()
        } else {
            check_read_bounds(total, cd_offset, cd_size, "central directory read")?;
            reader.read_range(cd_offset, cd_size)?
        };
        let entries = parse_central_directory(&cd, cd_offset, total)?;
        if entries.len() as u64 != entries_total {
            return Err(AcquireError::Zip(format!(
                "central directory header says {entries_total} entries but {} were parsed",
                entries.len()
            )));
        }
        Ok(Self {
            entries,
            cd_offset,
            cd_size,
            archive_len: total,
            zip64,
            comment_len: eocd.comment_len,
        })
    }

    pub fn entries(&self) -> &[ZipEntry] {
        &self.entries
    }

    pub fn get(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn cd_offset(&self) -> u64 {
        self.cd_offset
    }

    pub fn cd_size(&self) -> u64 {
        self.cd_size
    }

    pub fn archive_len(&self) -> u64 {
        self.archive_len
    }

    pub fn is_zip64(&self) -> bool {
        self.zip64
    }

    pub fn comment_len(&self) -> u16 {
        self.comment_len
    }

    /// Total uncompressed size of all entries (saturating).
    pub fn total_uncompressed_size(&self) -> u64 {
        self.entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.uncompressed_size))
    }
}

/// Locate the absolute data offset of a member by reading its local file header.
///
/// The central directory does not store the local header's name/extra lengths, so
/// this small read is required before fetching a member's compressed bytes.
pub fn member_data_offset(entry: &ZipEntry, reader: &dyn RangeReader) -> Result<u64> {
    let total = reader.len();
    check_read_bounds(
        total,
        entry.local_header_offset,
        30,
        "local file header read",
    )?;
    let header = reader.read_range(entry.local_header_offset, 30)?;
    let sig = u32_at(&header, 0)?;
    if sig != SIG_LOCAL_HEADER {
        return Err(AcquireError::Zip(format!(
            "bad local file header signature for {:?} at offset {}",
            entry.name, entry.local_header_offset
        )));
    }
    let name_len = u16_at(&header, 26)? as u64;
    let extra_len = u16_at(&header, 28)? as u64;
    let data_offset = entry
        .local_header_offset
        .checked_add(30)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| AcquireError::Zip("local header offset overflow".into()))?;
    let data_end = data_offset
        .checked_add(entry.compressed_size)
        .ok_or_else(|| AcquireError::Zip("member data range overflow".into()))?;
    if data_end > total {
        return Err(AcquireError::Zip(format!(
            "member {:?} data (offset {data_offset}, {} bytes) extends beyond the {total}-byte archive",
            entry.name, entry.compressed_size
        )));
    }
    Ok(data_offset)
}

struct Eocd {
    entries_disk: u16,
    entries_total: u16,
    cd_size: u32,
    cd_offset: u32,
    comment_len: u16,
}

fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    let mut i = tail.len() - 22;
    loop {
        if tail[i..i + 4] == SIG_EOCD.to_le_bytes() {
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if i + 22 + comment_len == tail.len() {
                return Some(i);
            }
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

fn parse_eocd(tail: &[u8], rel: usize) -> Result<Eocd> {
    let buf = &tail[rel..];
    if u32_at(buf, 0)? != SIG_EOCD {
        return Err(AcquireError::Zip("bad EOCD signature".into()));
    }
    let disk_no = u16_at(buf, 4)?;
    let cd_disk = u16_at(buf, 6)?;
    let entries_disk = u16_at(buf, 8)?;
    let entries_total = u16_at(buf, 10)?;
    let cd_size = u32_at(buf, 12)?;
    let cd_offset = u32_at(buf, 16)?;
    let comment_len = u16_at(buf, 20)?;
    let multi_disk_sentinel = disk_no == 0xFFFF || cd_disk == 0xFFFF;
    if !multi_disk_sentinel && (disk_no != 0 || cd_disk != 0) {
        return Err(AcquireError::Zip(
            "multi-disk ZIP archives are not supported".into(),
        ));
    }
    if entries_disk != entries_total && entries_disk != 0xFFFF && entries_total != 0xFFFF {
        return Err(AcquireError::Zip(
            "EOCD entry counts disagree between disk and total".into(),
        ));
    }
    Ok(Eocd {
        entries_disk,
        entries_total,
        cd_size,
        cd_offset,
        comment_len,
    })
}

struct Zip64Locator {
    zip64_eocd_offset: u64,
}

fn parse_zip64_locator(buf: &[u8]) -> Result<Zip64Locator> {
    if u32_at(buf, 0)? != SIG_ZIP64_LOCATOR {
        return Err(AcquireError::Zip(
            "ZIP64 EOCD locator signature missing (needed for ZIP64 archives)".into(),
        ));
    }
    let disk_with_eocd = u32_at(buf, 4)?;
    let zip64_eocd_offset = u64_at(buf, 8)?;
    let total_disks = u32_at(buf, 16)?;
    if disk_with_eocd != 0 || total_disks > 1 {
        return Err(AcquireError::Zip(
            "multi-disk ZIP64 archives are not supported".into(),
        ));
    }
    Ok(Zip64Locator { zip64_eocd_offset })
}

struct Zip64Eocd {
    entries_total: u64,
    cd_size: u64,
    cd_offset: u64,
}

fn parse_zip64_eocd(buf: &[u8]) -> Result<Zip64Eocd> {
    if u32_at(buf, 0)? != SIG_ZIP64_EOCD {
        return Err(AcquireError::Zip("bad ZIP64 EOCD signature".into()));
    }
    let record_size = u64_at(buf, 4)?;
    if record_size < 44 {
        return Err(AcquireError::Zip(format!(
            "ZIP64 EOCD record size {record_size} is too small"
        )));
    }
    let disk_no = u32_at(buf, 16)?;
    let cd_disk = u32_at(buf, 20)?;
    if disk_no != 0 || cd_disk != 0 {
        return Err(AcquireError::Zip(
            "multi-disk ZIP64 archives are not supported".into(),
        ));
    }
    let entries_disk = u64_at(buf, 24)?;
    let entries_total = u64_at(buf, 32)?;
    let cd_size = u64_at(buf, 40)?;
    let cd_offset = u64_at(buf, 48)?;
    if entries_disk != entries_total {
        return Err(AcquireError::Zip(
            "ZIP64 EOCD entry counts disagree between disk and total".into(),
        ));
    }
    Ok(Zip64Eocd {
        entries_total,
        cd_size,
        cd_offset,
    })
}

fn parse_central_directory(cd: &[u8], cd_offset: u64, archive_len: u64) -> Result<Vec<ZipEntry>> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos < cd.len() {
        let absolute = cd_offset + pos as u64;
        if cd.len() - pos < 46 {
            return Err(AcquireError::Zip(format!(
                "truncated central directory header at offset {absolute}"
            )));
        }
        if u32_at(cd, pos)? != SIG_CENTRAL_HEADER {
            return Err(AcquireError::Zip(format!(
                "bad central directory signature at offset {absolute}"
            )));
        }
        let flags = u16_at(cd, pos + 8)?;
        let method = u16_at(cd, pos + 10)?;
        let crc32 = u32_at(cd, pos + 16)?;
        let comp32 = u32_at(cd, pos + 20)?;
        let uncomp32 = u32_at(cd, pos + 24)?;
        let name_len = u16_at(cd, pos + 28)? as usize;
        let extra_len = u16_at(cd, pos + 30)? as usize;
        let comment_len = u16_at(cd, pos + 32)? as usize;
        let disk_start16 = u16_at(cd, pos + 34)?;
        let local32 = u32_at(cd, pos + 42)?;

        let name_start = pos + 46;
        let name_end = name_start + name_len;
        let extra_end = name_end + extra_len;
        let entry_end = extra_end + comment_len;
        if entry_end > cd.len() {
            return Err(AcquireError::Zip(format!(
                "truncated central directory entry at offset {absolute}"
            )));
        }
        let name_bytes = &cd[name_start..name_end];
        if name_bytes.contains(&0) {
            return Err(AcquireError::Zip(format!(
                "NUL byte in ZIP entry name at offset {absolute}"
            )));
        }
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| {
                AcquireError::Zip(format!(
                    "ZIP entry name at offset {absolute} is not valid UTF-8"
                ))
            })?
            .to_string();

        let mut compressed_size = comp32 as u64;
        let mut uncompressed_size = uncomp32 as u64;
        let mut local_header_offset = local32 as u64;
        let mut disk_start = disk_start16 as u32;
        let mut have_uncomp = uncomp32 != 0xFFFF_FFFF;
        let mut have_comp = comp32 != 0xFFFF_FFFF;
        let mut have_local = local32 != 0xFFFF_FFFF;
        let mut have_disk = disk_start16 != 0xFFFF;

        let extra = &cd[name_end..extra_end];
        let mut ep = 0usize;
        while ep + 4 <= extra.len() {
            let id = u16_at(extra, ep)?;
            let size = u16_at(extra, ep + 2)? as usize;
            let data_start = ep + 4;
            let data_end = data_start + size;
            if data_end > extra.len() {
                return Err(AcquireError::Zip(format!(
                    "truncated extra field in central directory entry {name:?}"
                )));
            }
            if id == ZIP64_EXTRA_ID {
                let data = &extra[data_start..data_end];
                let mut q = 0usize;
                let mut take_u64 = |what: &str| -> Result<u64> {
                    if q + 8 > data.len() {
                        return Err(AcquireError::Zip(format!(
                            "ZIP64 extra field of {name:?} is too short for {what}"
                        )));
                    }
                    let value = u64_at(data, q)?;
                    q += 8;
                    Ok(value)
                };
                if !have_uncomp {
                    uncompressed_size = take_u64("uncompressed size")?;
                    have_uncomp = true;
                }
                if !have_comp {
                    compressed_size = take_u64("compressed size")?;
                    have_comp = true;
                }
                if !have_local {
                    local_header_offset = take_u64("local header offset")?;
                    have_local = true;
                }
                if !have_disk {
                    if q + 4 > data.len() {
                        return Err(AcquireError::Zip(format!(
                            "ZIP64 extra field of {name:?} is too short for disk start"
                        )));
                    }
                    disk_start = u32_at(data, q)?;
                    have_disk = true;
                }
            }
            ep = data_end;
        }
        if !have_uncomp || !have_comp || !have_local {
            return Err(AcquireError::Zip(format!(
                "central directory entry {name:?} uses ZIP64 sentinels without a complete ZIP64 extra field"
            )));
        }
        if !have_disk {
            return Err(AcquireError::Zip(format!(
                "central directory entry {name:?} has a disk-start sentinel without a ZIP64 extra field"
            )));
        }
        if disk_start != 0 {
            return Err(AcquireError::Zip(format!(
                "central directory entry {name:?} lives on disk {disk_start}; multi-disk archives are not supported"
            )));
        }
        if local_header_offset >= archive_len {
            return Err(AcquireError::Zip(format!(
                "central directory entry {name:?} has local header offset {local_header_offset} beyond the {archive_len}-byte archive"
            )));
        }
        entries.push(ZipEntry {
            is_dir: name.ends_with('/'),
            name,
            method,
            flags,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });
        pos = entry_end;
    }
    Ok(entries)
}

fn u16_at(buf: &[u8], off: usize) -> Result<u16> {
    buf.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| AcquireError::Zip("unexpected end of ZIP structure".into()))
}

fn u32_at(buf: &[u8], off: usize) -> Result<u32> {
    buf.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| AcquireError::Zip("unexpected end of ZIP structure".into()))
}

fn u64_at(buf: &[u8], off: usize) -> Result<u64> {
    buf.get(off..off + 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
        .ok_or_else(|| AcquireError::Zip("unexpected end of ZIP structure".into()))
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Synthetic ZIP archive builder for unit tests (stored and deflated members,
    //! optional ZIP64 records and archive comment).

    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;

    pub struct TestEntry<'a> {
        pub name: &'a str,
        pub data: &'a [u8],
        pub deflate: bool,
    }

    pub fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= byte as u32;
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    pub fn deflate(data: &[u8]) -> Vec<u8> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    pub fn build_zip(entries: &[TestEntry<'_>], zip64: bool) -> Vec<u8> {
        build_zip_with_comment(entries, zip64, b"")
    }

    pub fn build_zip_with_comment(
        entries: &[TestEntry<'_>],
        zip64: bool,
        comment: &[u8],
    ) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        struct Central {
            name: String,
            method: u16,
            crc: u32,
            comp: u64,
            uncomp: u64,
            offset: u64,
        }
        let mut central = Vec::new();
        for entry in entries {
            let offset = out.len() as u64;
            let payload = if entry.deflate {
                deflate(entry.data)
            } else {
                entry.data.to_vec()
            };
            let method: u16 = if entry.deflate { 8 } else { 0 };
            let crc = crc32(entry.data);
            let name = entry.name.as_bytes();
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&(if zip64 { 45u16 } else { 20u16 }).to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 names
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            if zip64 {
                out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            } else {
                out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                out.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
            }
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(if zip64 { 16u16 } else { 0u16 }).to_le_bytes());
            if zip64 {
                out.extend_from_slice(&(entry.data.len() as u64).to_le_bytes());
                out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            }
            out.extend_from_slice(name);
            out.extend_from_slice(&payload);
            central.push(Central {
                name: entry.name.to_string(),
                method,
                crc,
                comp: payload.len() as u64,
                uncomp: entry.data.len() as u64,
                offset,
            });
        }
        let cd_offset = out.len() as u64;
        for c in &central {
            let name = c.name.as_bytes();
            out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            out.extend_from_slice(&(if zip64 { 45u16 } else { 20u16 }).to_le_bytes());
            out.extend_from_slice(&(if zip64 { 45u16 } else { 20u16 }).to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&c.method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&c.crc.to_le_bytes());
            if zip64 {
                out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                out.extend_from_slice(&(name.len() as u16).to_le_bytes());
                out.extend_from_slice(&(28u16).to_le_bytes()); // 4-byte header + 24-byte payload
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            } else {
                out.extend_from_slice(&(c.comp as u32).to_le_bytes());
                out.extend_from_slice(&(c.uncomp as u32).to_le_bytes());
                out.extend_from_slice(&(name.len() as u16).to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&(c.offset as u32).to_le_bytes());
            }
            out.extend_from_slice(name);
            if zip64 {
                out.extend_from_slice(&0x0001u16.to_le_bytes());
                out.extend_from_slice(&24u16.to_le_bytes());
                out.extend_from_slice(&c.uncomp.to_le_bytes());
                out.extend_from_slice(&c.comp.to_le_bytes());
                out.extend_from_slice(&c.offset.to_le_bytes());
            }
        }
        let cd_size = out.len() as u64 - cd_offset;
        let count = central.len() as u64;
        if zip64 {
            let z64_offset = out.len() as u64;
            out.extend_from_slice(&0x0606_4b50u32.to_le_bytes());
            out.extend_from_slice(&44u64.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&cd_size.to_le_bytes());
            out.extend_from_slice(&cd_offset.to_le_bytes());
            out.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&z64_offset.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0xFFFFu16.to_le_bytes());
            out.extend_from_slice(&0xFFFFu16.to_le_bytes());
            out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        } else {
            out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&(count as u16).to_le_bytes());
            out.extend_from_slice(&(count as u16).to_le_bytes());
            out.extend_from_slice(&(cd_size as u32).to_le_bytes());
            out.extend_from_slice(&(cd_offset as u32).to_le_bytes());
            out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        }
        out.extend_from_slice(comment);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{TestEntry, build_zip, build_zip_with_comment};
    use super::*;

    fn sample_entries() -> Vec<TestEntry<'static>> {
        vec![
            TestEntry {
                name: "BuildManifest.plist",
                data: b"<plist><dict/></plist>",
                deflate: true,
            },
            TestEntry {
                name: "141-78788-086.dmg.aea",
                data: b"stored-payload-bytes",
                deflate: false,
            },
            TestEntry {
                name: "folder/",
                data: b"",
                deflate: false,
            },
        ]
    }

    #[test]
    fn parses_stored_and_deflated_entries() {
        let zip = build_zip(&sample_entries(), false);
        let index = ZipIndex::from_bytes(&zip).unwrap();
        assert_eq!(index.len(), 3);
        assert!(!index.is_zip64());
        assert_eq!(index.archive_len(), zip.len() as u64);
        assert_eq!(index.comment_len(), 0);
        let manifest = index.get("BuildManifest.plist").unwrap();
        assert!(manifest.is_deflated());
        assert!(!manifest.is_dir);
        assert_eq!(manifest.uncompressed_size, 22);
        assert!(manifest.compressed_size < manifest.uncompressed_size);
        assert_eq!(
            manifest.crc32,
            test_support::crc32(b"<plist><dict/></plist>")
        );
        assert!(manifest.has_safe_name());
        let os = index.get("141-78788-086.dmg.aea").unwrap();
        assert!(os.is_stored());
        assert_eq!(os.compressed_size, 20);
        assert_eq!(os.uncompressed_size, 20);
        assert_eq!(
            os.local_header_offset,
            manifest.local_header_offset + 30 + 19 + manifest.compressed_size
        );
        let dir = index.get("folder/").unwrap();
        assert!(dir.is_dir);
        assert_eq!(index.total_uncompressed_size(), 22 + 20);
        assert!(index.get("missing").is_none());
        // The central directory offset/size describe a real region of the archive.
        assert_eq!(index.cd_offset() + index.cd_size(), zip.len() as u64 - 22);
    }

    #[test]
    fn parses_zip64_archives() {
        let zip = build_zip(&sample_entries(), true);
        assert_ne!(zip[0..4], [0, 0, 0, 0]);
        let index = ZipIndex::from_bytes(&zip).unwrap();
        assert!(index.is_zip64());
        assert_eq!(index.len(), 3);
        let manifest = index.get("BuildManifest.plist").unwrap();
        assert_eq!(manifest.uncompressed_size, 22);
        assert_eq!(
            manifest.compressed_size,
            test_support::deflate(b"<plist><dict/></plist>").len() as u64
        );
        let os = index.get("141-78788-086.dmg.aea").unwrap();
        assert_eq!(os.uncompressed_size, 20);
        assert_eq!(os.compressed_size, 20);
        assert_eq!(
            os.local_header_offset,
            manifest.local_header_offset + 30 + 19 + 16 + manifest.compressed_size
        );
        let manifest_offset = member_data_offset(manifest, &SliceRangeReader::new(&zip)).unwrap();
        let payload =
            &zip[manifest_offset as usize..(manifest_offset + manifest.compressed_size) as usize];
        assert_eq!(payload, test_support::deflate(b"<plist><dict/></plist>"));
    }

    #[test]
    fn handles_eocd_comment_with_fake_signature() {
        let comment = b"release notes PK\x05\x06 not an eocd";
        let zip = build_zip_with_comment(&sample_entries(), false, comment);
        let index = ZipIndex::from_bytes(&zip).unwrap();
        assert_eq!(index.len(), 3);
        assert_eq!(index.comment_len() as usize, comment.len());
    }

    #[test]
    fn reads_local_header_and_data_offset() {
        let zip = build_zip(&sample_entries(), false);
        let index = ZipIndex::from_bytes(&zip).unwrap();
        let reader = SliceRangeReader::new(&zip);
        let os = index.get("141-78788-086.dmg.aea").unwrap();
        let offset = member_data_offset(os, &reader).unwrap();
        assert_eq!(
            &zip[offset as usize..(offset + 20) as usize],
            b"stored-payload-bytes"
        );
    }

    #[test]
    fn reads_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.ipsw");
        let zip = build_zip(&sample_entries(), true);
        std::fs::write(&path, &zip).unwrap();
        let index = ZipIndex::from_file(&path).unwrap();
        assert!(index.is_zip64());
        assert_eq!(index.len(), 3);
        assert!(index.get("BuildManifest.plist").is_some());
    }

    #[test]
    fn rejects_corrupt_or_truncated_archives() {
        assert!(ZipIndex::from_bytes(&[]).is_err());
        assert!(ZipIndex::from_bytes(&[0u8; 21]).is_err());
        assert!(ZipIndex::from_bytes(&[0u8; 64]).is_err());
        let zip = build_zip(&sample_entries(), false);
        // Truncated tail: EOCD comment no longer reaches the end of the file.
        assert!(ZipIndex::from_bytes(&zip[..zip.len() - 5]).is_err());
        // Corrupt central directory signature.
        let index = ZipIndex::from_bytes(&zip).unwrap();
        let mut bad = zip.clone();
        bad[index.cd_offset() as usize] ^= 0xFF;
        let err = ZipIndex::from_bytes(&bad).unwrap_err();
        assert!(matches!(err, AcquireError::Zip(_)), "{err}");
        // Corrupt ZIP64 locator.
        let zip64 = build_zip(&sample_entries(), true);
        let mut bad = zip64.clone();
        let locator = zip64.len() - 22 - 20;
        bad[locator] ^= 0xFF;
        let err = ZipIndex::from_bytes(&bad).unwrap_err();
        assert!(matches!(err, AcquireError::Zip(_)), "{err}");
        // Bad local header signature.
        let index = ZipIndex::from_bytes(&zip).unwrap();
        let mut bad = zip.clone();
        bad[index.entries()[0].local_header_offset as usize] ^= 0xFF;
        let reader = SliceRangeReader::new(&bad);
        assert!(member_data_offset(&index.entries()[0], &reader).is_err());
    }

    #[test]
    fn rejects_zip64_sentinels_without_extra_field() {
        let zip = build_zip(&sample_entries(), true);
        let index = ZipIndex::from_bytes(&zip).unwrap();
        let mut bad = zip.clone();
        // Clear the ZIP64 extra field ID (0x0001) of the first central entry.
        let name_len = index.entries()[0].name.len();
        let extra_id_pos = index.cd_offset() as usize + 46 + name_len;
        bad[extra_id_pos] = 0x02;
        bad[extra_id_pos + 1] = 0x00;
        let err = ZipIndex::from_bytes(&bad).unwrap_err();
        assert!(err.to_string().contains("ZIP64"), "{err}");
    }

    #[test]
    fn safe_member_name_rules() {
        for good in [
            "BuildManifest.plist",
            "141-78788-086.dmg.aea",
            "folder/",
            "a/b/c.txt",
            "some file.txt",
        ] {
            assert!(is_safe_member_name(good), "{good}");
        }
        for bad in [
            "",
            "/etc/passwd",
            "../evil",
            "a/../b",
            "a/./b",
            "a//b",
            "C:\\Windows\\x",
            "a\\b",
            "C:evil",
            "nul\0byte",
            "/",
            "..",
        ] {
            assert!(!is_safe_member_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn range_reader_bounds_are_checked() {
        let data = [1u8, 2, 3, 4];
        let reader = SliceRangeReader::new(&data);
        assert_eq!(reader.read_range(1, 2).unwrap(), vec![2, 3]);
        assert!(reader.read_range(3, 2).is_err());
        assert!(reader.read_range(u64::MAX, 2).is_err());
        assert!(reader.read_range(0, MAX_SINGLE_READ + 1).is_err());
        assert!(reader.read_range(0, 0).unwrap().is_empty());
    }
}
