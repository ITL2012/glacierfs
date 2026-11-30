use glacierfs::journal::{ActionJournal, JournalStorage};
use glacierfs::model::StorageClass;
use glacierfs::storage::{LocalStorage, ObjectRef, ObjectStorage, PutOptions, op};
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

fn events(path: &std::path::Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[tokio::test]
async fn journal_records_multipart_failures_and_suppressed_deletes() {
    let root = TempDir::new().unwrap();
    let journal_path = root.path().join("journal.jsonl");
    let journal = ActionJournal::create(&journal_path).unwrap();
    let local = LocalStorage::open(root.path().join("objects")).unwrap();
    let storage = JournalStorage::new(local, journal);
    let source = root.path().join("private-name.bin");
    let payload = vec![7_u8; 5 * 1024 * 1024 + 137];
    fs::write(&source, &payload).unwrap();
    let object = ObjectRef::new("archive", "packs/00000000-0000-0000-0000-000000000001.gcp");
    let options = PutOptions::immutable(StorageClass::GlacierDeepArchive, Default::default())
        .with_multipart(1024, 5 * 1024 * 1024);
    storage.put_file(&object, &source, &options).await.unwrap();
    storage
        .put_bytes(
            &ObjectRef::new(
                "metadata",
                "capsules/00000000-0000-0000-0000-000000000002.gpc",
            ),
            b"opaque-metadata",
            &PutOptions::new(),
        )
        .await
        .unwrap();
    let range_dest = root.path().join("range-destination");
    storage
        .get_range(&object, 11, 137, &range_dest)
        .await
        .unwrap();
    assert_eq!(fs::read(range_dest).unwrap(), payload[11..148]);

    storage.delete(&object, None).await.unwrap();
    storage.head(&object).await.unwrap();
    storage
        .put_annotation(&object, "private-annotation-payload")
        .await
        .unwrap();

    let raw = fs::read_to_string(&journal_path).unwrap();
    assert!(!raw.contains("private-name.bin"));
    assert!(!raw.contains("range-destination"));
    assert!(!raw.contains("private-annotation-payload"));
    let events = events(&journal_path);
    assert!(events.len() > 10);
    for (index, event) in events.iter().enumerate() {
        assert_eq!(event["sequence"].as_u64().unwrap(), index as u64 + 1);
        assert_eq!(event["run_id"], events[0]["run_id"]);
    }
    let operations: Vec<&str> = events
        .iter()
        .map(|event| event["operation"].as_str().unwrap())
        .collect();
    for expected in [
        "put-file",
        "create-multipart-upload",
        "upload-part",
        "complete-multipart-upload",
        "head",
        "put-object",
        "get-range",
        "delete",
        "put-annotation",
    ] {
        assert!(operations.contains(&expected), "missing {expected}");
    }
    let parts: Vec<&Value> = events
        .iter()
        .filter(|event| event["operation"] == "upload-part")
        .collect();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0]["bytes"], 5 * 1024 * 1024);
    assert_eq!(parts[1]["bytes"], 137);
    assert_eq!(parts[1]["part_number"], 2);
    assert!(
        events
            .iter()
            .any(|event| { event["operation"] == "delete" && event["outcome"] == "suppressed" })
    );
    assert!(events.iter().any(|event| {
        event["operation"] == "put-annotation" && event["outcome"] == "suppressed"
    }));
    assert!(ActionJournal::create(&journal_path).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&journal_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[tokio::test]
async fn journal_records_backend_failures() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("journal.jsonl");
    let local = LocalStorage::open(root.path().join("objects")).unwrap();
    local.faults().fail(op::PUT_FILE);
    let storage = JournalStorage::new(local, ActionJournal::create(&path).unwrap());
    let source = root.path().join("input");
    fs::write(&source, b"data").unwrap();
    let object = ObjectRef::new("archive", "packs/input.gcp");
    assert!(
        storage
            .put_file(&object, &source, &PutOptions::new())
            .await
            .is_err()
    );
    let events = events(&path);
    assert!(
        events
            .iter()
            .any(|event| { event["operation"] == "put-file" && event["outcome"] == "failed" })
    );
}
