//! Disk image entry points: detect the container format, expose the APFS
//! container inside it, and open volumes.
//!
//! Two formats are accepted:
//!
//! * **UDIF** (`.dmg`): a `koly` trailer, a plist of `blkx` block maps, and
//!   compressed chunks in the data fork. The APFS partition is whichever
//!   partition carries an `NXSB` container superblock at its start.
//! * **Raw APFS container**: a plain partition image whose block 0 is an
//!   APFS container superblock. The macOS AppOS cryptex (`141-78526-089.dmg`)
//!   is this form even though its name ends in `.dmg`.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use apfs::{ApfsVolume, XattrEntry};
use udif::{BlockType, DmgReader, DmgReaderOptions, KolyHeader, PartitionEntry};

use crate::error::{Result, UnpackError};
use crate::extract::{ExtractContext, ExtractError, ExtractOptions, Extraction, extract_entries};
use crate::udif_reader::{DEFAULT_CACHE_BYTES, UdifPartitionReader};
use crate::volume::{
    VolumeSummary, WalkOutcome, format_uuid, normalize_prefix, role_name, select_volume,
    walk_volume,
};

/// Bytes per UDIF sector.
const SECTOR_SIZE: u64 = 512;
/// UDIF `koly` trailer length.
const KOLY_SIZE: u64 = 512;
/// APFS container superblock block: object header (32 bytes) then `NXSB`.
const NXSB_MAGIC_OFFSET: u64 = 32;
const NXSB_MAGIC: &[u8; 4] = b"NXSB";
/// Cache budget used while probing candidate partitions for `NXSB`.
const PROBE_CACHE_BYTES: usize = 8 * 1024 * 1024;

/// Storage format of the image file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    /// Apple UDIF disk image (`koly` trailer, `blkx` block maps).
    Udif,
    /// A plain APFS container image without a UDIF wrapper.
    RawApfs,
}

impl std::fmt::Display for ImageFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImageFormat::Udif => f.write_str("UDIF"),
            ImageFormat::RawApfs => f.write_str("raw APFS container"),
        }
    }
}

/// Options for [`DiskImage::open_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenOptions {
    /// Verify UDIF CRC-32 checksums (data fork and master checksum) when
    /// opening. Reading the whole data fork for the CRC takes a few seconds on
    /// a multi-gigabyte image; disable to open quickly without that check.
    /// Has no effect on raw APFS images.
    pub verify_checksums: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            verify_checksums: true,
        }
    }
}

/// One UDIF partition (a `blkx` block map).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionSummary {
    pub id: i32,
    pub name: String,
    /// First sector in the reassembled disk image.
    pub first_sector: u64,
    pub sectors: u64,
    /// Uncompressed size in bytes.
    pub size: u64,
    /// Sum of the stored chunk lengths.
    pub compressed_size: u64,
    /// Number of runs in the block map.
    pub chunks: usize,
    /// Count of runs by block type, e.g. `("Zlib", 1234)`.
    pub block_types: Vec<(String, usize)>,
    /// True for the partition the reader selected as the APFS container.
    pub is_apfs: bool,
}

/// UDIF-level information about an opened image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmgInfo {
    pub version: u32,
    /// Sectors in the reassembled disk image.
    pub sector_count: u64,
    pub data_fork_length: u64,
    /// True when the CRC-32 checks were enabled for this open.
    pub checksums_verified: bool,
    pub partitions: Vec<PartitionSummary>,
    pub apfs_partition_id: i32,
    pub apfs_partition_name: String,
}

fn block_type_name(block_type: BlockType) -> &'static str {
    match block_type {
        BlockType::ZeroFill => "ZeroFill",
        BlockType::Raw => "Raw",
        BlockType::Ignore => "Ignore",
        BlockType::Adc => "Adc",
        BlockType::Zlib => "Zlib",
        BlockType::Bzip2 => "Bzip2",
        BlockType::Lzfse => "Lzfse",
        BlockType::Xz => "Xz",
        BlockType::Comment => "Comment",
        BlockType::End => "End",
    }
}

fn partition_summary(partition: &PartitionEntry, is_apfs: bool) -> PartitionSummary {
    let mut counts: Vec<(&'static str, usize)> = Vec::new();
    for run in &partition.block_map.block_runs {
        let name = block_type_name(run.block_type);
        match counts.iter_mut().find(|(existing, _)| *existing == name) {
            Some((_, count)) => *count += 1,
            None => counts.push((name, 1)),
        }
    }
    PartitionSummary {
        id: partition.id,
        name: partition.name.clone(),
        first_sector: partition.block_map.first_sector,
        sectors: partition.block_map.sector_count,
        size: partition.block_map.sector_count.saturating_mul(SECTOR_SIZE),
        compressed_size: partition.block_map.compressed_size(),
        chunks: partition.block_map.block_runs.len(),
        block_types: counts
            .into_iter()
            .map(|(name, count)| (name.to_string(), count))
            .collect(),
        is_apfs,
    }
}

/// An opened image file, either UDIF or raw APFS container.
#[derive(Debug)]
pub struct DiskImage {
    path: PathBuf,
    len: u64,
    format: ImageFormat,
    dmg: Option<DmgInfo>,
    koly: Option<KolyHeader>,
    apfs_partition: Option<PartitionEntry>,
    cache_bytes: usize,
}

impl DiskImage {
    /// Open an image with UDIF checksum verification enabled.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_options(path, OpenOptions::default())
    }

    /// Open an image, choosing whether to verify UDIF CRC-32 checksums.
    pub fn open_with_options(path: impl AsRef<Path>, options: OpenOptions) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut file = File::open(&path)?;
        let len = file.metadata()?.len();
        if len < KOLY_SIZE {
            return Err(UnpackError::UnsupportedImage(format!(
                "{} is only {len} bytes; not a disk image",
                path.display()
            )));
        }

        let mut trailer_magic = [0u8; 4];
        file.seek(SeekFrom::End(-(KOLY_SIZE as i64)))?;
        file.read_exact(&mut trailer_magic)?;

        if &trailer_magic == b"koly" {
            drop(file);
            return Self::open_udif(path, len, options);
        }

        let mut magic = [0u8; 4];
        if len >= NXSB_MAGIC_OFFSET + 4 {
            file.seek(SeekFrom::Start(NXSB_MAGIC_OFFSET))?;
            file.read_exact(&mut magic)?;
        }
        if &magic == NXSB_MAGIC {
            return Ok(Self {
                path,
                len,
                format: ImageFormat::RawApfs,
                dmg: None,
                koly: None,
                apfs_partition: None,
                cache_bytes: DEFAULT_CACHE_BYTES,
            });
        }

        Err(UnpackError::UnsupportedImage(format!(
            "{} is neither a UDIF disk image (no 'koly' trailer in the last 512 bytes) \
             nor a raw APFS container (no 'NXSB' at offset {NXSB_MAGIC_OFFSET})",
            path.display()
        )))
    }

    fn open_udif(path: PathBuf, len: u64, options: OpenOptions) -> Result<Self> {
        // `udif` parses the koly trailer, the blkx plist and optionally checks
        // the CRC-32 of the data fork and the master checksum.
        let reader = DmgReader::with_options(
            BufReader::new(File::open(&path)?),
            DmgReaderOptions {
                verify_checksums: options.verify_checksums,
                ..Default::default()
            },
        )?;
        let koly = reader.koly().clone();
        let partitions = reader.partitions().to_vec();
        drop(reader);

        // Probe partitions for an APFS container: Apple_APFS-named partitions
        // first (largest first), then any other partition large enough to hold
        // a superblock.
        let mut order: Vec<usize> = (0..partitions.len()).collect();
        order.sort_by_key(|&index| {
            let partition = &partitions[index];
            let named_apfs = !partition.name.contains("Apple_APFS");
            let sectors = std::cmp::Reverse(partition.block_map.sector_count);
            (named_apfs, sectors)
        });

        let mut selected: Option<PartitionEntry> = None;
        for index in order {
            let partition = &partitions[index];
            if partition.block_map.sector_count.saturating_mul(SECTOR_SIZE) < 4096 {
                continue;
            }
            let Ok(mut probe) =
                UdifPartitionReader::open(&path, &koly, partition, PROBE_CACHE_BYTES)
            else {
                continue;
            };
            let mut magic = [0u8; 4];
            if probe.seek(SeekFrom::Start(NXSB_MAGIC_OFFSET)).is_ok()
                && probe.read_exact(&mut magic).is_ok()
                && &magic == NXSB_MAGIC
            {
                selected = Some(partition.clone());
                break;
            }
        }

        let Some(apfs_partition) = selected else {
            return Err(UnpackError::NoApfsPartition(path.display().to_string()));
        };

        let summaries: Vec<PartitionSummary> = partitions
            .iter()
            .map(|p| partition_summary(p, p.id == apfs_partition.id))
            .collect();
        let dmg = DmgInfo {
            version: koly.version,
            sector_count: koly.sector_count,
            data_fork_length: koly.data_fork_length,
            checksums_verified: options.verify_checksums,
            partitions: summaries,
            apfs_partition_id: apfs_partition.id,
            apfs_partition_name: apfs_partition.name.clone(),
        };

        Ok(Self {
            path,
            len,
            format: ImageFormat::Udif,
            dmg: Some(dmg),
            koly: Some(koly),
            apfs_partition: Some(apfs_partition),
            cache_bytes: DEFAULT_CACHE_BYTES,
        })
    }

    /// Path of the image file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Size of the image file in bytes.
    pub fn file_len(&self) -> u64 {
        self.len
    }

    /// Detected container format.
    pub fn format(&self) -> ImageFormat {
        self.format
    }

    /// UDIF details, or `None` for a raw APFS container.
    pub fn dmg_info(&self) -> Option<&DmgInfo> {
        self.dmg.as_ref()
    }

    /// Override the decoded-chunk cache budget for subsequent readers
    /// (default 128 MiB; 0 disables the cache).
    pub fn set_cache_bytes(&mut self, bytes: usize) {
        self.cache_bytes = bytes;
    }

    /// Create a fresh reader over the APFS container bytes.
    pub fn apfs_reader(&self) -> Result<ApfsReader> {
        match self.format {
            ImageFormat::RawApfs => Ok(ApfsReader::Raw(BufReader::with_capacity(
                1024 * 1024,
                File::open(&self.path)?,
            ))),
            ImageFormat::Udif => {
                let koly = self.koly.as_ref().ok_or_else(|| {
                    UnpackError::UnsupportedImage("UDIF layout missing koly header".into())
                })?;
                let partition = self.apfs_partition.as_ref().ok_or_else(|| {
                    UnpackError::UnsupportedImage("UDIF layout missing APFS partition".into())
                })?;
                Ok(ApfsReader::Udif(UdifPartitionReader::open(
                    &self.path,
                    koly,
                    partition,
                    self.cache_bytes,
                )?))
            }
        }
    }

    /// List every volume of the APFS container. Each volume is opened briefly
    /// to read its file/directory/symlink counts and to confirm the catalog is
    /// readable; failures are recorded per volume instead of aborting.
    pub fn volumes(&self) -> Result<Vec<VolumeSummary>> {
        let mut reader = self.apfs_reader()?;
        let entries = ApfsVolume::volumes(&mut reader)?;
        let mut summaries = Vec::with_capacity(entries.len());
        for entry in entries {
            let summary = match entry.details {
                Ok(details) => {
                    let mut summary = VolumeSummary {
                        index: entry.index,
                        oid: entry.oid,
                        name: details.name,
                        role: details.role,
                        role_name: role_name(details.role).to_string(),
                        encrypted: details.encrypted,
                        sealed: details.sealed,
                        uuid: format_uuid(&details.uuid),
                        volume_group_uuid: format_uuid(&details.volume_group_id),
                        block_size: None,
                        num_files: None,
                        num_directories: None,
                        num_symlinks: None,
                        details_error: None,
                        open_error: None,
                    };
                    match self.apfs_reader().and_then(|r| {
                        ApfsVolume::open_volume(r, entry.index).map_err(UnpackError::Apfs)
                    }) {
                        Ok(volume) => {
                            let info = volume.volume_info();
                            summary.block_size = Some(info.block_size);
                            summary.num_files = Some(info.num_files);
                            summary.num_directories = Some(info.num_directories);
                            summary.num_symlinks = Some(info.num_symlinks);
                        }
                        Err(err) => summary.open_error = Some(err.to_string()),
                    }
                    summary
                }
                Err(err) => VolumeSummary {
                    index: entry.index,
                    oid: entry.oid,
                    name: String::new(),
                    role: 0,
                    role_name: "unknown".to_string(),
                    encrypted: false,
                    sealed: false,
                    uuid: String::new(),
                    volume_group_uuid: String::new(),
                    block_size: None,
                    num_files: None,
                    num_directories: None,
                    num_symlinks: None,
                    details_error: Some(err.to_string()),
                    open_error: None,
                },
            };
            summaries.push(summary);
        }
        Ok(summaries)
    }

    /// Open the volume chosen by `selector` (see [`select_volume`]); `None`
    /// picks the system volume when there is a readable one.
    pub fn open_volume(&self, selector: Option<&str>) -> Result<Volume> {
        let summaries = self.volumes()?;
        let position = select_volume(&summaries, selector)?;
        let summary = summaries[position].clone();
        if let Some(err) = &summary.details_error {
            return Err(UnpackError::VolumeOpen {
                index: summary.index,
                message: format!("volume superblock unreadable: {err}"),
            });
        }
        let reader = self.apfs_reader()?;
        let inner = ApfsVolume::open_volume(reader, summary.index).map_err(|err| {
            UnpackError::VolumeOpen {
                index: summary.index,
                message: err.to_string(),
            }
        })?;
        let info = inner.volume_info().clone();
        Ok(Volume {
            inner,
            summary,
            info,
        })
    }
}

/// Reader over the APFS container bytes of an image.
pub enum ApfsReader {
    Raw(BufReader<File>),
    Udif(UdifPartitionReader),
}

impl Read for ApfsReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            ApfsReader::Raw(reader) => reader.read(buf),
            ApfsReader::Udif(reader) => reader.read(buf),
        }
    }
}

impl Seek for ApfsReader {
    fn seek(&mut self, style: SeekFrom) -> std::io::Result<u64> {
        match self {
            ApfsReader::Raw(reader) => reader.seek(style),
            ApfsReader::Udif(reader) => reader.seek(style),
        }
    }
}

/// An opened APFS volume, ready to list or extract.
pub struct Volume {
    pub(crate) inner: ApfsVolume<ApfsReader>,
    summary: VolumeSummary,
    info: apfs::VolumeInfo,
}

impl Volume {
    /// Summary captured when the volume was opened.
    pub fn summary(&self) -> &VolumeSummary {
        &self.summary
    }

    /// Live counts from `apfs::VolumeInfo`.
    pub fn info(&self) -> &apfs::VolumeInfo {
        &self.info
    }

    pub fn name(&self) -> &str {
        &self.summary.name
    }

    pub fn role_name(&self) -> &str {
        &self.summary.role_name
    }

    pub fn role(&self) -> u16 {
        self.summary.role
    }

    /// Walk entries under `prefix` (`""` or `/` for everything).
    pub fn walk(&mut self, prefix: &str, limit: Option<usize>) -> Result<WalkOutcome> {
        walk_volume(&mut self.inner, prefix, limit)
    }

    /// Extract entries selected by `opts` into `out_dir`, writing the manifest
    /// at the root of `out_dir`. Directory traversal errors are appended to
    /// the returned [`Extraction::errors`].
    pub fn extract(&mut self, opts: &ExtractOptions, out_dir: &Path) -> Result<Extraction> {
        let prefix = normalize_prefix(&opts.prefix)?;
        let walk = self.walk(&prefix, None)?;
        let context = ExtractContext {
            volume: self.summary.name.clone(),
            role_name: self.summary.role_name.clone(),
            role_code: self.summary.role,
        };
        let mut extraction =
            extract_entries(&mut self.inner, &walk.entries, &context, opts, out_dir)?;
        if !walk.errors.is_empty() {
            let count = walk.errors.len() as u64;
            extraction.stats.errors += count;
            extraction.stats.walk_errors += count;
            for error in walk.errors {
                extraction.errors.push(ExtractError {
                    path: error.path,
                    message: error.message,
                });
            }
        }
        Ok(extraction)
    }

    /// Read a whole file into memory (bounded by the `apfs` crate's 4 GiB
    /// in-memory limit).
    pub fn read_file(&mut self, path: &str) -> apfs::Result<Vec<u8>> {
        self.inner.read_file(path)
    }

    /// Metadata for one path.
    pub fn stat(&mut self, path: &str) -> apfs::Result<apfs::FileStat> {
        self.inner.stat(path)
    }

    /// List extended attributes of one path.
    pub fn list_xattrs(&mut self, path: &str) -> apfs::Result<Vec<XattrEntry>> {
        self.inner.list_xattrs(path)
    }

    /// Read one extended attribute (data-stream values on sealed volumes are
    /// refused by the `apfs` crate as unverifiable).
    pub fn get_xattr(&mut self, path: &str, name: &str) -> apfs::Result<Option<Vec<u8>>> {
        self.inner.get_xattr(path, name)
    }

    /// Direct access to the underlying APFS volume.
    pub fn inner_mut(&mut self) -> &mut ApfsVolume<ApfsReader> {
        &mut self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_file(path: &Path, bytes: &[u8]) {
        let mut file = File::create(path).unwrap();
        file.write_all(bytes).unwrap();
    }

    #[test]
    fn rejects_files_that_are_not_images() {
        let dir = tempfile::tempdir().unwrap();
        let tiny = dir.path().join("tiny");
        write_file(&tiny, b"koly");
        assert!(matches!(
            DiskImage::open(&tiny),
            Err(UnpackError::UnsupportedImage(_))
        ));

        let junk = dir.path().join("junk.bin");
        let mut bytes = vec![0u8; 4096];
        bytes[32..36].copy_from_slice(b"NXSA");
        write_file(&junk, &bytes);
        let err = DiskImage::open(&junk).unwrap_err().to_string();
        assert!(err.contains("neither a UDIF"), "{err}");

        assert!(DiskImage::open(dir.path().join("missing")).is_err());
    }

    #[test]
    fn detects_raw_apfs_container() {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("raw.dmg");
        let mut bytes = vec![0u8; 8192];
        bytes[32..36].copy_from_slice(b"NXSB");
        write_file(&raw, &bytes);
        let image = DiskImage::open(&raw).unwrap();
        assert_eq!(image.format(), ImageFormat::RawApfs);
        assert!(image.dmg_info().is_none());
        assert_eq!(image.file_len(), 8192);
        // Not a valid APFS container beyond the magic, so volume listing fails
        // with an APFS error rather than an image-format error.
        assert!(matches!(image.volumes(), Err(UnpackError::Apfs(_))));
    }

    #[test]
    fn detects_udif_and_its_apfs_partition() {
        use udif::{CompressionMethod, DmgBuilder};
        let dir = tempfile::tempdir().unwrap();
        let dmg = dir.path().join("test.dmg");
        // Partition 0: small non-APFS partition. Partition 1: APFS-looking.
        let mut boot = vec![0u8; 8192];
        boot[510..512].copy_from_slice(&[0x55, 0xaa]);
        let mut apfs = vec![0u8; 512 * 1024];
        apfs[32..36].copy_from_slice(b"NXSB");
        DmgBuilder::new()
            .compression(CompressionMethod::Zlib)
            .add_partition("Protective MBR (MBR : 0)", boot)
            .add_partition("Test APFS (Apple_APFS : 3)", apfs)
            .build(&dmg)
            .unwrap();

        let image = DiskImage::open(&dmg).unwrap();
        assert_eq!(image.format(), ImageFormat::Udif);
        let info = image.dmg_info().unwrap();
        assert!(info.checksums_verified);
        assert_eq!(info.partitions.len(), 2);
        assert_eq!(info.partitions[0].id, 0);
        assert!(info.partitions[0].chunks >= 1);
        assert!(
            info.partitions[0]
                .block_types
                .contains(&("Zlib".to_string(), 1))
        );
        assert_eq!(info.partitions[1].id, 1);
        assert!(info.partitions[1].is_apfs);
        assert!(!info.partitions[0].is_apfs);
        assert_eq!(info.apfs_partition_id, 1);
        assert_eq!(info.apfs_partition_name, "Test APFS (Apple_APFS : 3)");
        // The large partition has several chunks; the second run type is Zlib.
        assert!(info.partitions[1].chunks >= 2);
        assert!(
            info.partitions[1]
                .block_types
                .iter()
                .any(|(name, count)| name == "Zlib" && *count >= 1)
        );

        // The APFS reader starts with the synthetic superblock magic.
        let mut reader = image.apfs_reader().unwrap();
        reader.seek(SeekFrom::Start(32)).unwrap();
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic).unwrap();
        assert_eq!(&magic, b"NXSB");

        // A UDIF without an APFS-looking partition is reported clearly.
        let other = dir.path().join("no-apfs.dmg");
        DmgBuilder::new()
            .compression(CompressionMethod::Raw)
            .add_partition("Data (Apple_HFS : 1)", vec![0u8; 8192])
            .build(&other)
            .unwrap();
        assert!(matches!(
            DiskImage::open(&other),
            Err(UnpackError::NoApfsPartition(_))
        ));

        // Skipping verification still opens and reads.
        let image = DiskImage::open_with_options(
            &dmg,
            OpenOptions {
                verify_checksums: false,
            },
        )
        .unwrap();
        assert!(!image.dmg_info().unwrap().checksums_verified);
    }

    #[test]
    fn udif_checksum_verification_is_on_by_default() {
        use udif::{CompressionMethod, DmgBuilder};
        let dir = tempfile::tempdir().unwrap();
        let dmg = dir.path().join("corrupt.dmg");
        let mut apfs = vec![0u8; 64 * 1024];
        apfs[32..36].copy_from_slice(b"NXSB");
        DmgBuilder::new()
            .compression(CompressionMethod::Raw)
            .add_partition("Test APFS (Apple_APFS : 3)", apfs)
            .build(&dmg)
            .unwrap();
        // Flip one payload byte (not the synthetic NXSB magic at offset 32)
        // inside the data fork, located through the koly header.
        let layout = udif::DmgReader::new(BufReader::new(File::open(&dmg).unwrap())).unwrap();
        let data_fork_offset = layout.koly().data_fork_offset;
        drop(layout);
        let mut bytes = std::fs::read(&dmg).unwrap();
        let corrupt_at = (data_fork_offset + 40) as usize;
        bytes[corrupt_at] ^= 0xff;
        write_file(&dmg, &bytes);

        // With verification on (default), the data-fork CRC mismatch is fatal.
        let err = DiskImage::open(&dmg).unwrap_err();
        assert!(matches!(err, UnpackError::Udif(_)), "{err}");

        // With verification off the image opens and the NXSB magic is still
        // seen, so the failure moves to APFS parsing as expected.
        let image = DiskImage::open_with_options(
            &dmg,
            OpenOptions {
                verify_checksums: false,
            },
        )
        .unwrap();
        assert!(matches!(image.volumes(), Err(UnpackError::Apfs(_))));
    }
}
