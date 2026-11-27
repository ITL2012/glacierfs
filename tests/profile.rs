use glacierpack::profile::{SMALL_FILE_THRESHOLD_BYTES, WorkloadProfile, profile_path};
use std::fs;
use tempfile::TempDir;

#[test]
fn profiler_measures_duplicates_directories_and_histograms() {
    let root = TempDir::new().unwrap();
    fs::create_dir_all(root.path().join("a/nested")).unwrap();
    fs::create_dir_all(root.path().join("b")).unwrap();
    fs::write(root.path().join("a/first"), b"same").unwrap();
    fs::write(root.path().join("a/nested/second"), b"same").unwrap();
    fs::write(root.path().join("b/other"), vec![0_u8; 100_000]).unwrap();
    fs::write(root.path().join("empty"), []).unwrap();
    let profile = profile_path(root.path()).unwrap();
    assert_eq!(profile.file_count, 4);
    assert_eq!(profile.unique_file_count, 3);
    assert_eq!(profile.duplicate_file_count, 1);
    assert_eq!(profile.duplicate_bytes, 4);
    assert!((profile.duplicate_ratio() - 4.0 / 100_008.0).abs() < f64::EPSILON);
    assert_eq!(profile.total_bytes, 100_008);
    assert_eq!(profile.unique_bytes, 100_004);
    assert_eq!(profile.largest_file_size, 100_000);
    assert_eq!(profile.median_file_size, 4.0);
    assert_eq!(profile.small_file_threshold, SMALL_FILE_THRESHOLD_BYTES);
    assert_eq!(profile.duplicate_groups.len(), 1);
    assert_eq!(profile.duplicate_groups[0].file_count, 2);
    assert!(profile.files.iter().all(|file| {
        !file.path.is_absolute()
            && !file
                .path
                .to_string_lossy()
                .starts_with(root.path().to_str().unwrap())
    }));
    let a = profile
        .directories
        .iter()
        .find(|directory| directory.path.to_string_lossy() == "a")
        .unwrap();
    assert_eq!(a.file_count, 2);
    assert_eq!(a.direct_file_count, 1);
    assert_eq!(a.total_bytes, 8);
    let root_totals = profile
        .directories
        .iter()
        .find(|directory| directory.path.as_os_str().is_empty())
        .unwrap();
    assert_eq!(root_totals.file_count, 4);
    assert_eq!(root_totals.total_bytes, 100_008);
}

#[test]
fn profiler_is_deterministic_and_supports_a_single_file() {
    let root = TempDir::new().unwrap();
    fs::create_dir_all(root.path().join("z")).unwrap();
    fs::create_dir_all(root.path().join("a")).unwrap();
    fs::write(root.path().join("z/last"), b"z").unwrap();
    fs::write(root.path().join("a/first"), b"a").unwrap();
    let first = profile_path(root.path()).unwrap();
    let second = profile_path(root.path()).unwrap();
    assert_eq!(first.files, second.files);
    assert_eq!(first.file_sizes, second.file_sizes);
    let single = profile_path(&root.path().join("z/last")).unwrap();
    assert_eq!(single.file_count, 1);
    assert_eq!(single.files[0].path.to_string_lossy(), "last");
}

#[cfg(unix)]
#[test]
fn profiler_does_not_follow_symlinks() {
    let root = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("secret"), b"not part of the workload").unwrap();
    fs::write(root.path().join("regular"), b"included").unwrap();
    std::os::unix::fs::symlink(outside.path().join("secret"), root.path().join("link")).unwrap();
    std::os::unix::fs::symlink(outside.path(), root.path().join("directory-link")).unwrap();
    let profile = profile_path(root.path()).unwrap();
    assert_eq!(profile.file_count, 1);
    assert_eq!(profile.files[0].path.to_string_lossy(), "regular");
}

#[test]
fn synthetic_profiles_use_unique_sizes_for_packing() {
    let profile = WorkloadProfile::from_unique_file_sizes(vec![0, 1, 10, 100]);
    assert_eq!(profile.total_bytes, 111);
    assert_eq!(profile.unique_bytes, 111);
    assert_eq!(profile.packing_file_sizes(), &[0, 1, 10, 100]);
    assert_eq!(profile.median_file_size, 5.5);
    assert_eq!(profile.average_file_size, 27.75);
}
