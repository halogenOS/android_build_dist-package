// SPDX-License-Identifier: GPL-3.0-only

//! APKs written for tests: zip archives with signature files and an APK signing block whose
//! signatures are SHA-256 digests of a key and the signed bytes, which every Android version
//! rejects.

use std::fmt::Debug;
use std::io::Write;
use std::num::NonZeroUsize;

use flate2::write::DeflateEncoder;
use flate2::{Compression, Crc};
use sha256::Sha256Digest;

const LOCAL_HEADER_SIGNATURE: [u8; 4] = *b"PK\x03\x04";

const ZIP_VERSION: u16 = 20;

const DESCRIPTOR_FLAG: u16 = 0x0008;

const DESCRIPTOR_SIGNATURE: [u8; 4] = *b"PK\x07\x08";

const DOS_TIME: u16 = 0;
const DOS_DATE: u16 = 0x0021;

const EMPTY_EXTRA_LEN: u16 = 0;
const EMPTY_COMMENT_LEN: u16 = 0;
const ONLY_DISK_NUMBER: u16 = 0;
const NO_INTERNAL_ATTRIBUTES: u16 = 0;
const NO_EXTERNAL_ATTRIBUTES: u32 = 0;

/// The length of a local file header without its name and extra field, in bytes.
pub const LOCAL_HEADER_LEN: usize = 30;

const BLOCK_ALIGNMENT: usize = 4096;

const BLOCK_FRAME_LEN: usize = 32;

const BLOCK_SIZE_FIELD_LEN: usize = 8;

const PAIR_FRAME_LEN: usize = 12;

const BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

const PADDING_PAIR_ID: u32 = 0x4272_6577;

const PAYLOAD_NAMES: [&str; 3] = ["classes.dex", "resources.arsc", "AndroidManifest.xml"];

const SAMPLE_LEN: usize = 32;

/// How an entry is stored in the archive.
#[derive(Clone, Copy, Debug)]
pub enum Storage {
    /// Without compression.
    Stored,
    /// Compressed with deflate.
    Deflated,
}

impl Storage {
    const fn method(self) -> u16 {
        match self {
            Self::Stored => 0,
            Self::Deflated => 8,
        }
    }
}

/// An entry of a written APK.
pub struct Payload<'a> {
    /// The name of the entry.
    pub name: &'a str,
    /// The bytes of the entry before compression.
    pub data: &'a [u8],
    /// How the entry is stored.
    pub storage: Storage,
    /// Whether the lengths and CRC-32 of the entry follow its data in a data descriptor.
    pub descriptor: bool,
    /// The alignment of the data of the entry in bytes, met by padding in its extra field.
    pub aligned_to: Option<NonZeroUsize>,
}

impl<'a> Payload<'a> {
    /// An entry with `data`, stored without compression, alignment or data descriptor.
    #[must_use]
    pub fn stored(name: &'a str, data: &'a [u8]) -> Self {
        Self {
            name,
            data,
            storage: Storage::Stored,
            descriptor: false,
            aligned_to: None,
        }
    }
}

/// An APK signature scheme whose pair is in the signing block.
#[derive(Clone, Copy, Debug)]
pub enum Scheme {
    /// The APK signature scheme v2.
    V2,
    /// The APK signature scheme v3.
    V3,
}

impl Scheme {
    const fn pair_id(self) -> u32 {
        match self {
            Self::V2 => 0x7109_871a,
            Self::V3 => 0xf053_68c0,
        }
    }
}

/// The APK signing block of a written APK.
pub struct SigningBlock<'a> {
    /// The schemes whose pairs are in the block.
    pub schemes: &'a [Scheme],
    /// The length of the block in bytes, filled up by a padding pair.
    pub len: usize,
}

/// How a written APK is signed.
pub struct Signing<'a> {
    /// The stand-in key of which the signatures are digests.
    pub key: &'a [u8],
    /// The signers whose JAR signature files are in the APK, or `None` for an APK without them.
    pub signers: Option<&'a [&'a str]>,
    /// The APK signing block, or `None` for an APK without one.
    pub block: Option<SigningBlock<'a>>,
}

/// An APK of `payload`, the signature files and signing block of `signing`, then the entries of
/// `trailing`, which a signer does not write.
#[must_use]
pub fn signed_apk(
    payload: &[Payload<'_>],
    signing: &Signing<'_>,
    trailing: &[Payload<'_>],
) -> Vec<u8> {
    let mut apk = Vec::new();
    let mut records: Vec<Record> = payload
        .iter()
        .map(|entry| write_record(&mut apk, entry))
        .collect();
    let payload_digest = Sha256Digest::of(&apk);
    let files = signing
        .signers
        .map(|signers| signature_files(payload, signing.key, signers))
        .unwrap_or_default();
    for file in files {
        let entry = Payload {
            descriptor: true,
            ..Payload::stored(&file.name, &file.data)
        };
        records.push(write_record(&mut apk, &entry));
    }
    records.extend(trailing.iter().map(|entry| write_record(&mut apk, entry)));
    if let Some(block) = &signing.block {
        apk.resize(apk.len().next_multiple_of(BLOCK_ALIGNMENT), 0);
        write_signing_block(&mut apk, signing.key, block, payload_digest);
    }
    let directory_start = apk.len();
    for record in &records {
        write_directory_header(&mut apk, record);
    }
    write_end_record(&mut apk, records.len(), directory_start);
    apk
}

/// `len` bytes that repeat every 251 bytes, shifted by `seed`.
#[must_use]
pub fn noise(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| (index * 131 % 251).to_le_bytes()[0].wrapping_add(seed))
        .collect()
}

/// The data of the three entries of [`stored_payload`].
#[must_use]
pub fn payload_data() -> Vec<Vec<u8>> {
    (1..)
        .take(PAYLOAD_NAMES.len())
        .map(|seed| noise(seed, 1000 * usize::from(seed)))
        .collect()
}

/// The entries `classes.dex`, `resources.arsc` and `AndroidManifest.xml` with `data`, stored
/// without compression.
#[must_use]
pub fn stored_payload(data: &[Vec<u8>]) -> Vec<Payload<'_>> {
    PAYLOAD_NAMES
        .iter()
        .zip(data)
        .map(|(name, entry_data)| Payload::stored(name, entry_data))
        .collect()
}

/// The first, middle and last 32 bytes of `data`.
#[must_use]
pub fn samples_of(data: &[u8]) -> [&[u8]; 3] {
    let middle = (data.len() - SAMPLE_LEN) / 2;
    [
        &data[..SAMPLE_LEN],
        &data[middle..][..SAMPLE_LEN],
        &data[data.len() - SAMPLE_LEN..],
    ]
}

/// Where `needle` first starts in `haystack`.
#[must_use]
pub fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The offset of the local record of the signature file for `signer` in `apk`.
///
/// # Panics
///
/// Panics when `apk` does not have the file `META-INF/<signer>.SF`.
#[must_use]
pub fn first_signature_file_at(apk: &[u8], signer: &str) -> usize {
    let name = format!("META-INF/{signer}.SF");
    find_bytes(apk, name.as_bytes()).expect("the file has the signature file") - LOCAL_HEADER_LEN
}

/// Sets the local header offset in the last central directory header of `name` in `apk` to
/// `offset`.
///
/// # Panics
///
/// Panics when `name` does not occur in `apk`.
pub fn set_local_header_offset(apk: &mut [u8], name: &str, offset: u32) {
    let name_at = apk
        .windows(name.len())
        .rposition(|window| window == name.as_bytes())
        .expect("the central directory has a header for the entry");
    apk[name_at - 4..name_at].copy_from_slice(&offset.to_le_bytes());
}

struct SignatureFile {
    name: String,
    data: Vec<u8>,
}

fn signature_files(payload: &[Payload<'_>], key: &[u8], signers: &[&str]) -> Vec<SignatureFile> {
    let manifest = manifest_of(payload);
    let signature_text = format!(
        "Signature-Version: 1.0\r\nCreated-By: 1.0 (Android SignApk)\r\nSHA-256-Digest-Manifest: {}\r\n\r\n",
        Sha256Digest::of(&manifest)
    )
    .into_bytes();
    let mut files = Vec::new();
    for signer in signers {
        files.push(SignatureFile {
            name: format!("META-INF/{signer}.SF"),
            data: signature_text.clone(),
        });
        files.push(SignatureFile {
            name: format!("META-INF/{signer}.RSA"),
            data: stand_in_signature(key, &signature_text),
        });
    }
    files.push(SignatureFile {
        name: "META-INF/MANIFEST.MF".to_owned(),
        data: manifest,
    });
    files
}

fn manifest_of(payload: &[Payload<'_>]) -> Vec<u8> {
    let mut manifest =
        b"Manifest-Version: 1.0\r\nCreated-By: 11.0.4 (Oracle Corporation)\r\n\r\n".to_vec();
    for entry in payload.iter().filter(|entry| !entry.name.ends_with('/')) {
        write!(
            manifest,
            "Name: {}\r\nSHA-256-Digest: {}\r\n\r\n",
            entry.name,
            Sha256Digest::of(entry.data)
        )
        .expect("the manifest is written to memory");
    }
    manifest
}

fn stand_in_signature(key: &[u8], text: &[u8]) -> Vec<u8> {
    Sha256Digest::of(&[key, text].concat()).as_bytes().to_vec()
}

#[derive(Default)]
struct Counts {
    crc32: u32,
    compressed_len: usize,
    len: usize,
}

impl Counts {
    fn put(&self, apk: &mut Vec<u8>) {
        put_u32(apk, self.crc32);
        put_u32(apk, self.compressed_len);
        put_u32(apk, self.len);
    }
}

struct Record {
    name: String,
    flags: u16,
    method: u16,
    counts: Counts,
    offset: usize,
}

fn write_record(apk: &mut Vec<u8>, entry: &Payload<'_>) -> Record {
    let data = match entry.storage {
        Storage::Stored => entry.data.to_vec(),
        Storage::Deflated => deflated(entry.data),
    };
    let mut crc = Crc::new();
    crc.update(entry.data);
    let record = Record {
        name: entry.name.to_owned(),
        flags: if entry.descriptor { DESCRIPTOR_FLAG } else { 0 },
        method: entry.storage.method(),
        counts: Counts {
            crc32: crc.sum(),
            compressed_len: data.len(),
            len: entry.data.len(),
        },
        offset: apk.len(),
    };
    let name_end = record.offset + LOCAL_HEADER_LEN + entry.name.len();
    let extra_len = entry.aligned_to.map_or(0, |alignment| {
        name_end.next_multiple_of(alignment.get()) - name_end
    });
    apk.extend_from_slice(&LOCAL_HEADER_SIGNATURE);
    put_u16(apk, ZIP_VERSION);
    put_u16(apk, record.flags);
    put_u16(apk, record.method);
    put_u16(apk, DOS_TIME);
    put_u16(apk, DOS_DATE);
    if entry.descriptor {
        Counts::default().put(apk);
    } else {
        record.counts.put(apk);
    }
    put_u16(apk, entry.name.len());
    put_u16(apk, extra_len);
    apk.extend_from_slice(entry.name.as_bytes());
    put_zeros(apk, extra_len);
    apk.extend_from_slice(&data);
    if entry.descriptor {
        apk.extend_from_slice(&DESCRIPTOR_SIGNATURE);
        record.counts.put(apk);
    }
    record
}

fn deflated(data: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(data)
        .expect("the data is deflated in memory");
    encoder.finish().expect("the deflate stream finishes")
}

fn write_signing_block(
    apk: &mut Vec<u8>,
    key: &[u8],
    block: &SigningBlock<'_>,
    payload_digest: Sha256Digest,
) {
    let mut pairs = Vec::new();
    for scheme in block.schemes {
        let id = scheme.pair_id();
        let signed = [id.to_le_bytes().as_slice(), payload_digest.as_bytes()].concat();
        put_pair(&mut pairs, id, &stand_in_signature(key, &signed));
    }
    let padding_len = block
        .len
        .checked_sub(BLOCK_FRAME_LEN + pairs.len() + PAIR_FRAME_LEN)
        .expect("the block is long enough for its pairs and the padding pair");
    put_pair(&mut pairs, PADDING_PAIR_ID, &vec![0; padding_len]);
    let size = pairs.len() + BLOCK_FRAME_LEN - BLOCK_SIZE_FIELD_LEN;
    put_u64(apk, size);
    apk.extend_from_slice(&pairs);
    put_u64(apk, size);
    apk.extend_from_slice(BLOCK_MAGIC);
}

fn put_pair(pairs: &mut Vec<u8>, id: u32, value: &[u8]) {
    put_u64(pairs, value.len() + 4);
    put_u32(pairs, id);
    pairs.extend_from_slice(value);
}

fn write_directory_header(apk: &mut Vec<u8>, record: &Record) {
    apk.extend_from_slice(b"PK\x01\x02");
    put_u16(apk, ZIP_VERSION);
    put_u16(apk, ZIP_VERSION);
    put_u16(apk, record.flags);
    put_u16(apk, record.method);
    put_u16(apk, DOS_TIME);
    put_u16(apk, DOS_DATE);
    record.counts.put(apk);
    put_u16(apk, record.name.len());
    put_u16(apk, EMPTY_EXTRA_LEN);
    put_u16(apk, EMPTY_COMMENT_LEN);
    put_u16(apk, ONLY_DISK_NUMBER);
    put_u16(apk, NO_INTERNAL_ATTRIBUTES);
    put_u32(apk, NO_EXTERNAL_ATTRIBUTES);
    put_u32(apk, record.offset);
    apk.extend_from_slice(record.name.as_bytes());
}

fn write_end_record(apk: &mut Vec<u8>, entries: usize, directory_start: usize) {
    let directory_len = apk.len() - directory_start;
    apk.extend_from_slice(b"PK\x05\x06");
    put_u16(apk, ONLY_DISK_NUMBER);
    put_u16(apk, ONLY_DISK_NUMBER);
    put_u16(apk, entries);
    put_u16(apk, entries);
    put_u32(apk, directory_len);
    put_u32(apk, directory_start);
    put_u16(apk, EMPTY_COMMENT_LEN);
}

fn put_zeros(out: &mut Vec<u8>, count: usize) {
    out.resize(out.len() + count, 0);
}

fn put_u16(out: &mut Vec<u8>, value: impl TryInto<u16, Error: Debug>) {
    let value = value.try_into().expect("the value fits two bytes");
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: impl TryInto<u32, Error: Debug>) {
    let value = value.try_into().expect("the value fits four bytes");
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: impl TryInto<u64, Error: Debug>) {
    let value = value.try_into().expect("the value fits eight bytes");
    out.extend_from_slice(&value.to_le_bytes());
}
