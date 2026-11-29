//! Integration tests for the GPK v1 pack container.

use glacierfs::keys::Keyring;
use glacierfs::model::{CompressionAlgorithm, FileMetadata};
use glacierfs::pack::{
    DEFAULT_FRAME_SIZE, GPK_FOOTER_LEN, GPK_HEADER_LEN, GPK_RECORD_HEADER_LEN, PackBuildInput,
    PackIndex, PackRecord, build_pack, decode_record_bytes, extract_record, read_index, scan_index,
    verify_pack,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use uuid::Uuid;

const RECORD_FRAME_COUNT_OFFSET: usize = 132;
const FOOTER_INDEX_OFFSET_OFFSET: usize = 16;
const FOOTER_INDEX_LENGTH_OFFSET: usize = 24;
const FOOTER_PACK_CHECKSUM_OFFSET: usize = 112;

fn metadata() -> FileMetadata {
    FileMetadata {
        mode: 0o644,
        uid: 0,
        gid: 0,
        modified_unix: 0,
        modified_nanos: 0,
        created_unix: None,
        symlink_target: None,
        extended_attributes: Vec::new(),
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn make_input(dir: &Path, name: &str, data: &[u8]) -> PackBuildInput {
    let path = dir.join(name);
    fs::write(&path, data).unwrap();
    PackBuildInput {
        source_path: path,
        content_id: Uuid::new_v4(),
        plaintext_sha256: sha256(data),
        original_size: data.len() as u64,
        metadata: metadata(),
        xl_part: None,
    }
}

/// Deterministic high-entropy bytes that do not compress.
fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn keyring(vault: Uuid, seed: u8) -> Keyring {
    Keyring::from_master(vault, [seed; 32])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn index_offset(bytes: &[u8]) -> u64 {
    read_u64(
        bytes,
        bytes.len() - GPK_FOOTER_LEN + FOOTER_INDEX_OFFSET_OFFSET,
    )
}

fn index_length(bytes: &[u8]) -> u64 {
    read_u64(
        bytes,
        bytes.len() - GPK_FOOTER_LEN + FOOTER_INDEX_LENGTH_OFFSET,
    )
}

fn footer_pack_checksum(bytes: &[u8]) -> [u8; 32] {
    let start = bytes.len() - GPK_FOOTER_LEN + FOOTER_PACK_CHECKSUM_OFFSET;
    bytes[start..start + 32].try_into().unwrap()
}

fn recompute_body_checksum(bytes: &[u8]) -> [u8; 32] {
    sha256(&bytes[..bytes.len() - GPK_FOOTER_LEN])
}

fn build(
    dir: &Path,
    keys: &Keyring,
    inputs: &[PackBuildInput],
    level: i32,
    frame: usize,
) -> (PathBuf, glacierfs::pack::BuiltPack) {
    let path = dir.join(format!("{}.gpk", Uuid::new_v4()));
    let built = build_pack(&path, inputs, keys, level, frame).expect("pack build should succeed");
    (path, built)
}

fn extract_to(
    dest: &Path,
    keys: &Keyring,
    pack: &Path,
    index: &PackIndex,
    position: usize,
) -> PathBuf {
    let out = dest.join(format!("out-{position}"));
    let record = index.records[position].clone();
    extract_record(pack, keys, &record, &out).expect("extraction should succeed");
    out
}

#[test]
fn empty_file_round_trips_with_a_single_zero_length_frame() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 7);
    let input = make_input(dir.path(), "empty.bin", b"");

    let (pack, built) = build(
        dir.path(),
        &keys,
        std::slice::from_ref(&input),
        3,
        DEFAULT_FRAME_SIZE,
    );

    let record = built.index.records.first().unwrap().clone();
    assert_eq!(record.original_size, 0);
    assert_eq!(record.compressed_size, 0);
    assert_eq!(record.compression_algorithm, CompressionAlgorithm::None);

    let raw = fs::read(&pack).unwrap();
    let header_base = record.record_offset as usize;
    let frame_count = read_u32(&raw, header_base + RECORD_FRAME_COUNT_OFFSET);
    assert_eq!(
        frame_count, 1,
        "empty record must carry exactly one authenticated frame"
    );
    let encrypted_len = read_u64(&raw, header_base + 112);
    let metadata_len = read_u64(&raw, header_base + 120);
    assert_eq!(
        encrypted_len, 16,
        "one zero-length frame is a bare authentication tag"
    );
    assert_eq!(
        record.record_length,
        GPK_RECORD_HEADER_LEN as u64 + metadata_len + encrypted_len
    );

    let index = read_index(&pack, &keys).unwrap();
    assert_eq!(index, built.index);
    assert_eq!(scan_index(&pack).unwrap(), index);
    assert_eq!(verify_pack(&pack, &keys).unwrap(), index);

    let decoded = decode_record_bytes(&pack, &keys, &record).unwrap();
    assert!(decoded.is_empty());

    let out = extract_to(dir.path(), &keys, &pack, &index, 0);
    assert!(out.exists());
    assert_eq!(fs::metadata(&out).unwrap().len(), 0);
}

#[test]
fn compressible_file_selects_zstd_and_round_trips() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 11);
    let data = vec![0x41_u8; 600_000];
    let input = make_input(dir.path(), "repeat.bin", &data);

    let (pack, built) = build(dir.path(), &keys, &[input], 5, DEFAULT_FRAME_SIZE);
    let record = &built.index.records[0];
    assert_eq!(record.compression_algorithm, CompressionAlgorithm::Zstd);
    assert!(record.compressed_size < record.original_size);

    let index = verify_pack(&pack, &keys).unwrap();
    assert_eq!(verify_pack(&pack, &keys).unwrap(), index);
    let decoded = decode_record_bytes(&pack, &keys, &index.records[0]).unwrap();
    assert_eq!(&decoded[..], &data[..]);
    let out = extract_to(dir.path(), &keys, &pack, &index, 0);
    assert_eq!(fs::read(&out).unwrap(), data);
}

#[test]
fn incompressible_file_is_stored_raw() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 13);
    let data = pseudo_random(250_000, 0x1234_5678_9abc_def0);
    let input = make_input(dir.path(), "random.bin", &data);

    let (pack, built) = build(dir.path(), &keys, &[input], 5, DEFAULT_FRAME_SIZE);
    let record = &built.index.records[0];
    assert_eq!(record.compression_algorithm, CompressionAlgorithm::None);
    assert_eq!(record.compressed_size, record.original_size);

    let index = verify_pack(&pack, &keys).unwrap();
    let decoded = decode_record_bytes(&pack, &keys, &index.records[0]).unwrap();
    assert_eq!(&decoded[..], &data[..]);
}

#[test]
fn multiframe_file_round_trips_and_reports_multiple_frames() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 17);
    let frame_size = 4096_usize;
    let len = 4 * frame_size + 1234;
    let data = pseudo_random(len, 0xdead_beef_cafe_babe);
    let input = make_input(dir.path(), "frames.bin", &data);

    let (pack, built) = build(dir.path(), &keys, &[input], 0, frame_size);
    let record = built.index.records[0].clone();
    assert_eq!(record.compressed_size as usize, len);
    let expected_frames = u32::try_from(len.div_ceil(frame_size)).unwrap();
    assert_eq!(expected_frames, 5);

    let raw = fs::read(&pack).unwrap();
    let frames = read_u32(
        &raw,
        record.record_offset as usize + RECORD_FRAME_COUNT_OFFSET,
    );
    assert_eq!(frames, expected_frames);

    let index = verify_pack(&pack, &keys).unwrap();
    let out = extract_to(dir.path(), &keys, &pack, &index, 0);
    assert_eq!(fs::read(&out).unwrap(), data);
}

#[test]
fn multiple_records_live_in_one_pack() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 19);
    let payloads: Vec<Vec<u8>> = vec![
        b"first".to_vec(),
        vec![0x00_u8; 100_000],
        pseudo_random(7_000, 99),
    ];
    let inputs: Vec<PackBuildInput> = payloads
        .iter()
        .enumerate()
        .map(|(i, data)| make_input(dir.path(), &format!("file-{i}.bin"), data))
        .collect();

    let (pack, built) = build(dir.path(), &keys, &inputs, 3, 2048);
    assert_eq!(built.index.records.len(), 3);
    let index = verify_pack(&pack, &keys).unwrap();
    assert_eq!(scan_index(&pack).unwrap(), index);

    for (position, expected) in payloads.iter().enumerate() {
        let decoded = decode_record_bytes(&pack, &keys, &index.records[position]).unwrap();
        assert_eq!(&decoded[..], &expected[..]);
        let out = extract_to(dir.path(), &keys, &pack, &index, position);
        assert_eq!(&fs::read(&out).unwrap(), expected);
    }
}

#[test]
fn wrong_key_is_rejected() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let owner = keyring(vault, 1);
    let attacker = keyring(vault, 2);
    let data = b"top secret payload".to_vec();
    let input = make_input(dir.path(), "secret.bin", &data);
    let (pack, built) = build(dir.path(), &owner, &[input], 3, DEFAULT_FRAME_SIZE);

    assert!(read_index(&pack, &attacker).is_err());
    assert!(verify_pack(&pack, &attacker).is_err());
    assert!(decode_record_bytes(&pack, &attacker, &built.index.records[0]).is_err());
    let dest = dir.path().join("leak.bin");
    assert!(extract_record(&pack, &attacker, &built.index.records[0], &dest).is_err());
    assert!(!dest.exists());

    verify_pack(&pack, &owner).unwrap();
}

#[test]
fn record_corruption_is_detected() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 23);
    let data = pseudo_random(80_000, 5);
    let input = make_input(dir.path(), "corrupt.bin", &data);
    let (pack, built) = build(dir.path(), &keys, &[input], 3, 4096);

    let mut raw = fs::read(&pack).unwrap();
    let record = &built.index.records[0];
    let target = record.record_offset as usize + GPK_RECORD_HEADER_LEN + 8;
    raw[target] ^= 0xff;
    fs::write(&pack, &raw).unwrap();

    assert!(verify_pack(&pack, &keys).is_err());
    assert!(decode_record_bytes(&pack, &keys, record).is_err());
    let dest = dir.path().join("corrupt-out.bin");
    assert!(extract_record(&pack, &keys, record, &dest).is_err());
    assert!(!dest.exists());
}

#[test]
fn header_corruption_is_detected() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 29);
    let input = make_input(dir.path(), "header.bin", b"payload bytes here");
    let (pack, _) = build(dir.path(), &keys, &[input], 3, DEFAULT_FRAME_SIZE);

    let mut raw = fs::read(&pack).unwrap();
    raw[10] ^= 0x01;
    fs::write(&pack, &raw).unwrap();

    assert!(read_index(&pack, &keys).is_err());
    assert!(scan_index(&pack).is_err());
    assert!(verify_pack(&pack, &keys).is_err());
}

#[test]
fn truncation_is_detected() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 31);
    let input = make_input(dir.path(), "truncate.bin", &pseudo_random(50_000, 77));
    let (pack, _) = build(dir.path(), &keys, &[input], 3, 8192);

    let raw = fs::read(&pack).unwrap();
    fs::write(&pack, &raw[..raw.len() - 100]).unwrap();

    assert!(read_index(&pack, &keys).is_err());
    assert!(verify_pack(&pack, &keys).is_err());

    let twice = fs::read(&pack).unwrap();
    fs::write(&pack, &twice[..GPK_HEADER_LEN + 10]).unwrap();
    assert!(scan_index(&pack).is_err());
}

#[test]
fn metadata_compression_and_page_size_options_are_measured_and_readable() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 36);
    let make_inputs = || {
        (0..32)
            .map(|index| make_input(dir.path(), &format!("meta-{index}.bin"), &vec![7_u8; 4096]))
            .collect::<Vec<_>>()
    };
    let (compressed_path, compressed) = build(dir.path(), &keys, &make_inputs(), 3, 4096);
    assert!(compressed.binary_index_compressed);
    assert!(compressed.binary_index_bytes > 0);
    assert!(compressed.database_bytes > 0);
    let raw_path = dir.path().join("raw-index.gpk");
    let raw = glacierfs::pack::build_pack_with_dictionary_and_spools(
        &raw_path,
        &make_inputs(),
        &keys,
        3,
        4096,
        false,
        &std::collections::BTreeMap::new(),
        None,
        1,
        glacierfs::pack::PackMetadataOptions {
            compress_binary_index: false,
            sqlite_page_size: 1024,
        },
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    assert!(!raw.binary_index_compressed);
    assert!(compressed.binary_index_bytes < raw.binary_index_bytes);
    assert_eq!(
        verify_pack(&compressed_path, &keys).unwrap(),
        compressed.index
    );
    assert_eq!(verify_pack(&raw_path, &keys).unwrap(), raw.index);
}

#[test]
fn ordinary_index_bincode_remains_legacy_compatible() {
    #[derive(serde::Serialize)]
    struct LegacyIndex {
        pack_id: Uuid,
        vault_id: Uuid,
        created_unix: i64,
        records: Vec<PackRecord>,
        total_plaintext_bytes: u64,
        total_compressed_bytes: u64,
        total_encrypted_bytes: u64,
        pack_checksum: [u8; 32],
    }

    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 35);
    let input = make_input(dir.path(), "legacy.bin", b"legacy");
    let (_, built) = build(dir.path(), &keys, &[input], 3, 4096);
    let legacy = LegacyIndex {
        pack_id: built.index.pack_id,
        vault_id: built.index.vault_id,
        created_unix: built.index.created_unix,
        records: built.index.records.clone(),
        total_plaintext_bytes: built.index.total_plaintext_bytes,
        total_compressed_bytes: built.index.total_compressed_bytes,
        total_encrypted_bytes: built.index.total_encrypted_bytes,
        pack_checksum: built.index.pack_checksum,
    };
    let old_bytes = bincode::serde::encode_to_vec(&legacy, bincode::config::standard()).unwrap();
    let new_bytes =
        bincode::serde::encode_to_vec(&built.index, bincode::config::standard()).unwrap();
    assert!(new_bytes.len() > old_bytes.len());
    let (decoded, _): (PackIndex, usize) =
        bincode::serde::decode_from_slice(&old_bytes, bincode::config::standard()).unwrap();
    assert_eq!(decoded, built.index);
    assert!(decoded.xl_manifest.is_none());
}

#[test]
fn xl_manifest_bincode_round_trip_isolated() {
    let manifest = glacierfs::pack::XlPackManifest {
        series_id: Uuid::new_v4(),
        whole_file_sha256: [7; 32],
        whole_file_size: 42,
        part: glacierfs::pack::XlPart {
            part_index: 0,
            part_count: 1,
        },
        part_offset: 0,
        part_plaintext_sha256: [8; 32],
        required_packs: Vec::new(),
    };
    let bytes =
        bincode::serde::encode_to_vec(Some(manifest.clone()), bincode::config::standard()).unwrap();
    let (decoded, _): (Option<glacierfs::pack::XlPackManifest>, usize) =
        bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
    assert_eq!(decoded, Some(manifest));
}

#[test]
fn xl_index_bincode_round_trip_isolated() {
    let manifest = glacierfs::pack::XlPackManifest {
        series_id: Uuid::new_v4(),
        whole_file_sha256: [7; 32],
        whole_file_size: 42,
        part: glacierfs::pack::XlPart {
            part_index: 0,
            part_count: 1,
        },
        part_offset: 0,
        part_plaintext_sha256: [8; 32],
        required_packs: Vec::new(),
    };
    let index = PackIndex {
        pack_id: Uuid::new_v4(),
        vault_id: Uuid::new_v4(),
        created_unix: 1,
        records: Vec::new(),
        total_plaintext_bytes: 0,
        total_compressed_bytes: 0,
        total_encrypted_bytes: 0,
        pack_checksum: [9; 32],
        xl_manifest: Some(manifest),
    };
    let bytes = bincode::serde::encode_to_vec(&index, bincode::config::standard()).unwrap();
    let (decoded, _): (PackIndex, usize) =
        bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
    assert_eq!(decoded, index);
}

#[test]
fn index_loss_still_allows_sequential_reconstruction() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 37);
    let payloads = [
        b"alpha".to_vec(),
        pseudo_random(30_000, 3),
        vec![9_u8; 40_000],
    ];
    let inputs: Vec<PackBuildInput> = payloads
        .iter()
        .enumerate()
        .map(|(i, data)| make_input(dir.path(), &format!("idx-{i}.bin"), data))
        .collect();
    let (pack, built) = build(dir.path(), &keys, &inputs, 3, 4096);

    let baseline = read_index(&pack, &keys).unwrap();
    assert_eq!(baseline, built.index);
    assert_eq!(scan_index(&pack).unwrap(), baseline);

    let mut raw = fs::read(&pack).unwrap();
    let (start, len) = (index_offset(&raw), index_length(&raw));
    assert!(len > 0);
    for byte in &mut raw[start as usize..(start + len) as usize] {
        *byte = 0;
    }
    fs::write(&pack, &raw).unwrap();

    // The embedded index is destroyed, so authenticated reads and full
    // verification fail...
    assert!(read_index(&pack, &keys).is_err());
    assert!(verify_pack(&pack, &keys).is_err());
    // ...but a sequential scan reconstructs the index without the database.
    let recovered = scan_index(&pack).unwrap();
    assert_eq!(recovered.records, baseline.records);
    assert_eq!(recovered, baseline);

    // Recovered records are still individually readable and extractable.
    let out = extract_to(dir.path(), &keys, &pack, &recovered, 1);
    assert_eq!(fs::read(&out).unwrap(), payloads[1]);
}

#[test]
fn footer_pack_checksum_covers_the_whole_body() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 41);
    let input = make_input(dir.path(), "checksum.bin", &pseudo_random(20_000, 123));
    let (pack, _) = build(dir.path(), &keys, &[input], 3, 4096);

    let raw = fs::read(&pack).unwrap();
    let stored = footer_pack_checksum(&raw);
    assert_eq!(stored, recompute_body_checksum(&raw));
    verify_pack(&pack, &keys).unwrap();

    // Flip a byte in the record region; the authoritative footer checksum no
    // longer matches the recomputed body.
    let mut tampered = raw.clone();
    let last_record_byte = (index_offset(&raw) - 1) as usize;
    tampered[last_record_byte] ^= 0x80;
    assert_ne!(stored, recompute_body_checksum(&tampered));
    fs::write(&pack, &tampered).unwrap();
    assert!(verify_pack(&pack, &keys).is_err());
}

#[test]
fn footer_corruption_is_detected() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 43);
    let input = make_input(dir.path(), "footer.bin", b"footer integrity");
    let (pack, _) = build(dir.path(), &keys, &[input], 3, DEFAULT_FRAME_SIZE);

    let mut raw = fs::read(&pack).unwrap();
    let footer_start = raw.len() - GPK_FOOTER_LEN;
    raw[footer_start + FOOTER_INDEX_OFFSET_OFFSET] ^= 0xff;
    fs::write(&pack, &raw).unwrap();

    assert!(read_index(&pack, &keys).is_err());
    assert!(verify_pack(&pack, &keys).is_err());
    // A scan trusts only the fixed header, so it still reconstructs the index.
    assert!(scan_index(&pack).is_ok());
}

#[test]
fn extraction_refuses_to_overwrite() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 47);
    let data = b"no clobber".to_vec();
    let input = make_input(dir.path(), "nc.bin", &data);
    let (pack, built) = build(dir.path(), &keys, &[input], 3, DEFAULT_FRAME_SIZE);
    let index = read_index(&pack, &keys).unwrap();

    let dest = dir.path().join("existing.bin");
    fs::write(&dest, b"pre-existing").unwrap();
    let error = extract_record(&pack, &keys, &index.records[0], &dest).unwrap_err();
    assert!(
        matches!(error, glacierfs::Error::UnsafeOperation(_)),
        "unexpected error: {error:?}"
    );
    assert_eq!(fs::read(&dest).unwrap(), b"pre-existing");
    assert_eq!(built.index.records[0].original_size, data.len() as u64);
}

#[test]
fn source_that_does_not_match_its_declared_digest_is_rejected() {
    let dir = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 53);
    let mut input = make_input(dir.path(), "mismatch.bin", b"actual contents");
    input.plaintext_sha256 = [0_u8; 32];
    let path = dir.path().join("rejected.gpk");
    let error = build_pack(&path, &[input], &keys, 3, DEFAULT_FRAME_SIZE).unwrap_err();
    assert!(
        matches!(error, glacierfs::Error::Integrity(_)),
        "unexpected error: {error:?}"
    );
    assert!(!path.exists());
}
