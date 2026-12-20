//! Random-access, read-only view of one UDIF (`blkx`) partition.
//!
//! The `udif` crate parses the `koly` trailer and the `blkx` run tables and can
//! decompress a whole partition to memory or to a writer, but it does not hand
//! out a `Read + Seek` partition view. `apfs` needs random access to 4 KiB
//! container blocks, and materialising an 11 GiB OS partition just to list
//! `/bin` is wasteful. This adapter keeps `udif`'s parsing and CRC checks and
//! decodes only the chunks a reader actually touches, with a bounded LRU cache
//! of decoded chunks.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;

use udif::{BlockType, KolyHeader, PartitionEntry};

use crate::error::{Result, UnpackError};

/// UDIF addresses everything in 512-byte sectors.
const SECTOR_SIZE: u64 = 512;
/// Upper bound on one decoded chunk, matching the `udif` crate's streaming cap.
const MAX_DECODED_CHUNK: u64 = 64 * 1024 * 1024;
/// Upper bound on the stored (compressed) bytes of one chunk, so an untrusted
/// `compressed_length` cannot make the reader allocate arbitrarily.
const MAX_STORED_CHUNK: u64 = MAX_DECODED_CHUNK + 8 * 1024 * 1024;
/// Default budget for cached decoded chunks.
pub const DEFAULT_CACHE_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
enum Codec {
    Zlib,
    Bzip2,
    Lzfse,
    Xz,
}

#[derive(Debug, Clone)]
enum ChunkKind {
    Zero,
    /// Stored bytes without compression. Read straight from the file; never
    /// cached, because a raw run can cover a very large range.
    Raw {
        file_offset: u64,
        stored_len: u64,
    },
    Compressed {
        codec: Codec,
        file_offset: u64,
        stored_len: u64,
    },
}

#[derive(Debug, Clone)]
struct Chunk {
    out_start: u64,
    out_len: u64,
    kind: ChunkKind,
}

impl Chunk {
    fn out_end(&self) -> u64 {
        self.out_start + self.out_len
    }
}

struct ChunkCache {
    entries: HashMap<usize, Arc<Vec<u8>>>,
    order: VecDeque<usize>,
    bytes: usize,
    limit: usize,
}

impl ChunkCache {
    fn new(limit: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            limit,
        }
    }

    fn get(&mut self, index: usize) -> Option<Arc<Vec<u8>>> {
        let entry = self.entries.get(&index).cloned()?;
        // Move to the back (most recently used).
        if let Some(pos) = self.order.iter().position(|&i| i == index) {
            self.order.remove(pos);
        }
        self.order.push_back(index);
        Some(entry)
    }

    fn insert(&mut self, index: usize, data: Arc<Vec<u8>>) {
        let len = data.len();
        if len > self.limit || self.entries.contains_key(&index) {
            return;
        }
        while self.bytes + len > self.limit {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.entries.remove(&oldest) {
                self.bytes -= old.len();
            }
        }
        self.bytes += len;
        self.order.push_back(index);
        self.entries.insert(index, data);
    }
}

/// `Read + Seek` over the decompressed bytes of one UDIF partition.
pub struct UdifPartitionReader {
    file: File,
    size: u64,
    chunks: Vec<Chunk>,
    pos: u64,
    cache: ChunkCache,
    compressed: Vec<u8>,
    chunks_decoded: u64,
}

impl std::fmt::Debug for UdifPartitionReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdifPartitionReader")
            .field("size", &self.size)
            .field("chunks", &self.chunks.len())
            .field("pos", &self.pos)
            .field("cache_bytes", &self.cache.bytes)
            .field("chunks_decoded", &self.chunks_decoded)
            .finish()
    }
}

/// A stored-bytes window `[file_offset, file_offset + stored_len)` inside the
/// image's data fork. `udif` applies the same bounds rule when it decodes.
fn checked_run_source(
    koly: &KolyHeader,
    run: &udif::format::BlockRun,
) -> std::result::Result<u64, String> {
    let inside = run
        .compressed_offset
        .checked_add(run.compressed_length)
        .is_some_and(|end| end <= koly.data_fork_length);
    match koly.data_fork_offset.checked_add(run.compressed_offset) {
        Some(start) if inside => Ok(start),
        _ => Err(format!(
            "block run at data-fork offset {} ({} bytes) lies outside the {}-byte data fork",
            run.compressed_offset, run.compressed_length, koly.data_fork_length
        )),
    }
}

fn build_chunks(koly: &KolyHeader, partition: &PartitionEntry) -> Result<Vec<Chunk>> {
    let partition_sectors = partition.block_map.sector_count;
    let partition_bytes = partition_sectors
        .checked_mul(SECTOR_SIZE)
        .ok_or_else(|| UnpackError::Partition("partition sector count overflows".into()))?;

    let mut chunks = Vec::new();
    for run in &partition.block_map.block_runs {
        let codec = match run.block_type {
            BlockType::Comment | BlockType::End => continue,
            BlockType::ZeroFill => {
                let start = run
                    .sector_number
                    .checked_mul(SECTOR_SIZE)
                    .ok_or_else(|| UnpackError::Partition("zero-fill offset overflows".into()))?;
                let len = run
                    .sector_count
                    .checked_mul(SECTOR_SIZE)
                    .ok_or_else(|| UnpackError::Partition("zero-fill length overflows".into()))?;
                let end = start
                    .checked_add(len)
                    .ok_or_else(|| UnpackError::Partition("zero-fill range overflows".into()))?;
                if end > partition_bytes {
                    return Err(UnpackError::Partition(format!(
                        "zero-fill run at sector {} ({} sectors) lies past the {}-sector partition",
                        run.sector_number, run.sector_count, partition_sectors
                    )));
                }
                if len > 0 {
                    chunks.push(Chunk {
                        out_start: start,
                        out_len: len,
                        kind: ChunkKind::Zero,
                    });
                }
                continue;
            }
            BlockType::Adc => {
                return Err(UnpackError::Partition(
                    "ADC-compressed UDIF chunks are not supported".into(),
                ));
            }
            BlockType::Raw | BlockType::Ignore => None,
            BlockType::Zlib => Some(Codec::Zlib),
            BlockType::Bzip2 => Some(Codec::Bzip2),
            BlockType::Lzfse => Some(Codec::Lzfse),
            BlockType::Xz => Some(Codec::Xz),
        };

        let start = run
            .sector_number
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| UnpackError::Partition("block run offset overflows".into()))?;
        let len = run
            .sector_count
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| UnpackError::Partition("block run length overflows".into()))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| UnpackError::Partition("block run range overflows".into()))?;
        if end > partition_bytes {
            return Err(UnpackError::Partition(format!(
                "block run at sector {} ({} sectors) lies past the {}-sector partition",
                run.sector_number, run.sector_count, partition_sectors
            )));
        }
        if len == 0 {
            continue;
        }

        match codec {
            None => {
                if run.compressed_length == 0 {
                    chunks.push(Chunk {
                        out_start: start,
                        out_len: len,
                        kind: ChunkKind::Zero,
                    });
                } else {
                    let file_offset =
                        checked_run_source(koly, run).map_err(UnpackError::Partition)?;
                    if run.compressed_length > len {
                        return Err(UnpackError::Partition(format!(
                            "raw block run stores {} bytes but declares only {}",
                            run.compressed_length, len
                        )));
                    }
                    chunks.push(Chunk {
                        out_start: start,
                        out_len: len,
                        kind: ChunkKind::Raw {
                            file_offset,
                            stored_len: run.compressed_length,
                        },
                    });
                }
            }
            Some(codec) => {
                if len > MAX_DECODED_CHUNK {
                    return Err(UnpackError::Partition(format!(
                        "compressed block run expands to {len} bytes, above the {MAX_DECODED_CHUNK}-byte limit"
                    )));
                }
                if run.compressed_length == 0 {
                    return Err(UnpackError::Partition(format!(
                        "compressed block run at sector {} stores no bytes",
                        run.sector_number
                    )));
                }
                if run.compressed_length > MAX_STORED_CHUNK {
                    return Err(UnpackError::Partition(format!(
                        "compressed block run stores {} bytes, above the {MAX_STORED_CHUNK}-byte limit",
                        run.compressed_length
                    )));
                }
                let file_offset = checked_run_source(koly, run).map_err(UnpackError::Partition)?;
                chunks.push(Chunk {
                    out_start: start,
                    out_len: len,
                    kind: ChunkKind::Compressed {
                        codec,
                        file_offset,
                        stored_len: run.compressed_length,
                    },
                });
            }
        }
    }

    chunks.sort_by_key(|c| c.out_start);
    for pair in chunks.windows(2) {
        if pair[0].out_end() > pair[1].out_start {
            return Err(UnpackError::Partition(format!(
                "block runs overlap ({}..{} and {}..{})",
                pair[0].out_start,
                pair[0].out_end(),
                pair[1].out_start,
                pair[1].out_end()
            )));
        }
    }
    Ok(chunks)
}

fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..])? {
            0 => break,
            n => total += n,
        }
    }
    Ok(total)
}

fn invalid_data(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Decode exactly `out.len()` bytes from `reader` and reject a stream that
/// yields fewer bytes (truncated) or more (a decode bomb).
fn decode_exact<R: Read>(mut reader: R, out: &mut [u8], label: &str) -> io::Result<()> {
    let got = read_full(&mut reader, out)?;
    if got != out.len() {
        return Err(invalid_data(format!(
            "{label} decoded {got} bytes, expected {}",
            out.len()
        )));
    }
    let mut extra = [0u8; 1];
    if read_full(&mut reader, &mut extra)? != 0 {
        return Err(invalid_data(format!(
            "{label} decoded more than the expected {} bytes",
            out.len()
        )));
    }
    Ok(())
}

impl UdifPartitionReader {
    /// Open a partition. `cache_bytes` bounds the decoded-chunk cache; 0
    /// disables caching.
    pub fn open(
        path: &Path,
        koly: &KolyHeader,
        partition: &PartitionEntry,
        cache_bytes: usize,
    ) -> Result<Self> {
        let size = partition
            .block_map
            .sector_count
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| UnpackError::Partition("partition sector count overflows".into()))?;
        if size == 0 {
            return Err(UnpackError::Partition(format!(
                "partition {} ({}) is empty",
                partition.id, partition.name
            )));
        }
        let chunks = build_chunks(koly, partition)?;
        let file = File::open(path)?;
        Ok(Self {
            file,
            size,
            chunks,
            pos: 0,
            cache: ChunkCache::new(cache_bytes),
            compressed: Vec::new(),
            chunks_decoded: 0,
        })
    }

    /// Partition size in bytes.
    pub fn len(&self) -> u64 {
        self.size
    }

    /// Always `false`: a partition opened through `open` has a non-zero size.
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Number of chunks decoded so far (cache misses).
    pub fn chunks_decoded(&self) -> u64 {
        self.chunks_decoded
    }

    /// Number of runs in the partition's block map.
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    fn decoded_chunk(&mut self, index: usize) -> io::Result<Arc<Vec<u8>>> {
        if let Some(hit) = self.cache.get(index) {
            return Ok(hit);
        }
        let chunk = self.chunks[index].clone();
        let (codec, file_offset, stored_len) = match chunk.kind {
            ChunkKind::Compressed {
                codec,
                file_offset,
                stored_len,
            } => (codec, file_offset, stored_len),
            _ => {
                return Err(invalid_data(
                    "internal error: only compressed chunks are cached".into(),
                ));
            }
        };
        let stored_len = usize::try_from(stored_len)
            .map_err(|_| invalid_data("compressed chunk length does not fit memory".into()))?;
        let out_len = usize::try_from(chunk.out_len)
            .map_err(|_| invalid_data("decoded chunk length does not fit memory".into()))?;

        self.compressed.resize(stored_len, 0);
        self.file.seek(SeekFrom::Start(file_offset))?;
        self.file.read_exact(&mut self.compressed[..stored_len])?;
        self.chunks_decoded += 1;

        let mut out = vec![0u8; out_len];
        let compressed = &self.compressed[..stored_len];
        match codec {
            Codec::Zlib => {
                decode_exact(flate2::read::ZlibDecoder::new(compressed), &mut out, "zlib")?
            }
            Codec::Bzip2 => {
                decode_exact(bzip2::read::BzDecoder::new(compressed), &mut out, "bzip2")?
            }
            Codec::Lzfse => {
                thread_local! {
                    // The ring decoder owns sizeable buffers; reuse one per thread.
                    static DECODER: RefCell<lzfse_rust::LzfseRingDecoder> =
                        RefCell::new(lzfse_rust::LzfseRingDecoder::default());
                }
                DECODER.with_borrow_mut(|decoder| {
                    let mut reader = decoder.reader_bytes(compressed);
                    decode_exact(&mut reader, &mut out, "lzfse")
                })?;
            }
            Codec::Xz => {
                decode_exact(lzma_rust2::XzReader::new(compressed, false), &mut out, "xz")?
            }
        }

        let decoded = Arc::new(out);
        self.cache.insert(index, Arc::clone(&decoded));
        Ok(decoded)
    }

    fn fill_from_chunk(
        &mut self,
        index: usize,
        offset_in_chunk: usize,
        buf: &mut [u8],
    ) -> io::Result<()> {
        let chunk = self.chunks[index].clone();
        match chunk.kind {
            ChunkKind::Zero => {
                buf.fill(0);
                Ok(())
            }
            ChunkKind::Raw {
                file_offset,
                stored_len,
            } => {
                let stored_len = usize::try_from(stored_len).unwrap_or(usize::MAX);
                let start = offset_in_chunk;
                let end = start + buf.len();
                let data_end = end.min(stored_len);
                if data_end > start {
                    let n = data_end - start;
                    self.file
                        .seek(SeekFrom::Start(file_offset + start as u64))?;
                    self.file.read_exact(&mut buf[..n])?;
                }
                if data_end < end {
                    buf[data_end - start..].fill(0);
                }
                Ok(())
            }
            ChunkKind::Compressed { .. } => {
                let decoded = self.decoded_chunk(index)?;
                let end = offset_in_chunk + buf.len();
                if end > decoded.len() {
                    return Err(invalid_data(format!(
                        "chunk read {offset_in_chunk}..{end} exceeds decoded length {}",
                        decoded.len()
                    )));
                }
                buf.copy_from_slice(&decoded[offset_in_chunk..end]);
                Ok(())
            }
        }
    }
}

impl Read for UdifPartitionReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.size {
            return Ok(0);
        }
        let remaining = (self.size - self.pos).min(buf.len() as u64) as usize;
        let mut written = 0;
        while written < remaining {
            let cur = self.pos;
            // First chunk whose end is past the current position.
            let index = self.chunks.partition_point(|c| c.out_end() <= cur);
            match self.chunks.get(index) {
                Some(chunk) if chunk.out_start <= cur => {
                    let offset_in_chunk = (cur - chunk.out_start) as usize;
                    let available = (chunk.out_len - (cur - chunk.out_start)) as usize;
                    let n = available.min(remaining - written);
                    self.fill_from_chunk(index, offset_in_chunk, &mut buf[written..written + n])?;
                    written += n;
                    self.pos += n as u64;
                }
                _ => {
                    // A hole between runs reads as zeros, as `udif` does.
                    let next_start = self
                        .chunks
                        .get(index)
                        .map_or(self.size, |c| c.out_start)
                        .min(self.pos + (remaining - written) as u64);
                    let gap = (next_start - cur) as usize;
                    buf[written..written + gap].fill(0);
                    written += gap;
                    self.pos += gap as u64;
                }
            }
        }
        Ok(written)
    }
}

impl Seek for UdifPartitionReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let new_pos = match style {
            SeekFrom::Start(pos) => Some(pos),
            SeekFrom::End(delta) => self.size.checked_add_signed(delta),
            SeekFrom::Current(delta) => self.pos.checked_add_signed(delta),
        };
        match new_pos {
            Some(pos) if pos <= self.size => {
                self.pos = pos;
                Ok(pos)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek outside the partition",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use udif::{CompressionMethod, DmgBuilder};

    /// Build a synthetic APFS-looking partition payload (real `NXSB` magic at
    /// byte 32 so image probing accepts it) with deterministic non-trivial data.
    fn payload(len: usize) -> Vec<u8> {
        let mut data = vec![0u8; len];
        data[32..36].copy_from_slice(b"NXSB");
        let mut state = 0x1234_5678_9abc_def0u64;
        for (i, b) in data.iter_mut().enumerate() {
            // Leave a sparse-looking hole to exercise zero runs/gaps.
            if (1 << 20..(1 << 20) + 4096).contains(&i) {
                *b = 0;
                continue;
            }
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        data
    }

    fn run_reader(reader: &mut UdifPartitionReader, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        reader.read_exact(&mut out).unwrap();
        out
    }

    #[test]
    fn reads_all_builtin_compression_methods_randomly() {
        let len = 3 * 1024 * 1024 + 4096 + 77;
        let data = payload(len);
        let dir = tempfile::tempdir().unwrap();
        // UDIF sizes partitions in 512-byte sectors; the builder pads the last
        // sector with zeros, so the partition is a little longer than `data`.
        let padded_len = len.div_ceil(512) * 512;
        let mut padded = data.clone();
        padded.resize(padded_len, 0);

        for (method, label) in [
            (CompressionMethod::Raw, "raw"),
            (CompressionMethod::Zlib, "zlib"),
            (CompressionMethod::Bzip2, "bzip2"),
            (CompressionMethod::Lzfse, "lzfse"),
        ] {
            let path = dir.path().join(format!("{label}.dmg"));
            DmgBuilder::new()
                .compression(method)
                .chunk_size(256 * 1024)
                .add_partition("Test (Apple_APFS : 3)", data.clone())
                .build(&path)
                .unwrap_or_else(|e| panic!("{label}: {e}"));

            let dmg_path = path.to_str().unwrap().to_string();
            let reader = udif::DmgReader::new(io::BufReader::new(File::open(&dmg_path).unwrap()))
                .unwrap_or_else(|e| panic!("{label}: {e}"));
            let koly = reader.koly().clone();
            let partition = reader.partitions()[0].clone();
            let mut part = UdifPartitionReader::open(&path, &koly, &partition, 8 * 1024 * 1024)
                .unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(part.len(), padded_len as u64, "{label}");

            // Sequential read.
            let actual = run_reader(&mut part, padded_len);
            assert_eq!(actual, padded, "{label}: sequential");

            // SeekFrom::End and seek back.
            let tail_len = 5000;
            assert_eq!(
                part.seek(SeekFrom::End(-(tail_len as i64))).unwrap(),
                padded_len as u64 - tail_len as u64,
                "{label}"
            );
            let mut tail = vec![0u8; tail_len];
            part.read_exact(&mut tail).unwrap();
            assert_eq!(tail, &padded[padded_len - tail_len..], "{label}: tail");

            // Random small reads across chunk boundaries.
            let mut state = 7u64;
            for _ in 0..200 {
                state = state
                    .wrapping_mul(2862933555777941757)
                    .wrapping_add(3037000493);
                let pos = (state % len as u64) as usize;
                let n = ((state >> 32) as usize % 9000).min(len - pos);
                part.seek(SeekFrom::Start(pos as u64)).unwrap();
                let mut buf = vec![0u8; n];
                part.read_exact(&mut buf).unwrap();
                assert_eq!(buf, &data[pos..pos + n], "{label}: random {pos}+{n}");
            }

            // Read at EOF returns 0 and short reads at the end are short.
            part.seek(SeekFrom::Start(padded_len as u64)).unwrap();
            let mut one = [0u8; 1];
            assert_eq!(part.read(&mut one).unwrap(), 0, "{label}");
            part.seek(SeekFrom::Start(padded_len as u64 - 3)).unwrap();
            let mut ten = [0u8; 10];
            assert_eq!(part.read(&mut ten).unwrap(), 3, "{label}");
            assert_eq!(&ten[..3], &padded[padded_len - 3..], "{label}");

            // Seeking outside the partition is an error.
            assert!(
                part.seek(SeekFrom::Start(padded_len as u64 + 1)).is_err(),
                "{label}"
            );
            assert!(part.seek(SeekFrom::End(1)).is_err(), "{label}");
            assert!(
                part.seek(SeekFrom::Current(-(padded_len as i64) - 1))
                    .is_err(),
                "{label}"
            );
        }
    }

    #[test]
    fn zero_and_short_payloads_read_back_correctly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zeros.dmg");
        // Mostly-zero data compresses to ZeroFill or tiny chunks.
        let mut data = vec![0u8; 512 * 1024];
        data[32..36].copy_from_slice(b"NXSB");
        data[100_000..100_010].copy_from_slice(b"0123456789");
        DmgBuilder::new()
            .compression(CompressionMethod::Zlib)
            .chunk_size(64 * 1024)
            .add_partition("Zeros (Apple_APFS : 3)", data.clone())
            .build(&path)
            .unwrap();
        let dmg_path = path.to_str().unwrap().to_string();
        let reader =
            udif::DmgReader::new(io::BufReader::new(File::open(&dmg_path).unwrap())).unwrap();
        let mut part =
            UdifPartitionReader::open(&path, reader.koly(), &reader.partitions()[0], 0).unwrap();
        let actual = run_reader(&mut part, data.len());
        assert_eq!(actual, data);
    }

    #[test]
    fn decode_exact_rejects_short_and_long_streams() {
        let mut out = [0u8; 4];
        let mut short = Cursor::new(vec![1u8, 2, 3]);
        assert!(decode_exact(&mut short, &mut out, "test").is_err());
        let mut long = Cursor::new(vec![1u8, 2, 3, 4, 5]);
        assert!(decode_exact(&mut long, &mut out, "test").is_err());
        let mut exact = Cursor::new(vec![1u8, 2, 3, 4]);
        decode_exact(&mut exact, &mut out, "test").unwrap();
        assert_eq!(out, [1, 2, 3, 4]);
        // Silence unused-import warning for Write in some cfg combinations.
        let mut sink = Vec::new();
        sink.write_all(&out).unwrap();
    }
}
