use glacierfs::selection::{RuleAction, RuleSet, Selection, inline_rule, prefix_set_contains};
use rusqlite::Connection;
use std::collections::BTreeSet;
use std::fs;
use tempfile::TempDir;

#[test]
fn ordered_rules_and_prefix_boundaries_are_respected() {
    let mut selection = Selection::default();
    selection
        .apply(RuleSet {
            rules: vec![
                inline_rule(RuleAction::Include, "documents").unwrap(),
                inline_rule(RuleAction::Exclude, "documents/private").unwrap(),
                inline_rule(RuleAction::Exclude, "**/*.tmp").unwrap(),
                inline_rule(RuleAction::Include, "documents/private/keep.txt").unwrap(),
            ],
            ..RuleSet::default()
        })
        .unwrap();
    assert!(selection.includes("documents/report.pdf"));
    assert!(!selection.includes("documents/private/secret.pdf"));
    assert!(selection.includes("documents/private/keep.txt"));
    assert!(!selection.includes("documents/nested/cache.tmp"));
    assert!(!selection.includes("cache.tmp"));
    assert!(!selection.includes("other/file.txt"));
    assert!(!selection.includes("documents2/report.pdf"));
    let paths = BTreeSet::from(["documents".to_string()]);
    assert!(prefix_set_contains(&paths, "documents/a"));
    assert!(!prefix_set_contains(&paths, "documents2/a"));
}

#[test]
fn exclude_only_lists_preserve_unmatched_files_and_json_controls_order() {
    let root = TempDir::new().unwrap();
    let text = root.path().join("exclude.list");
    fs::write(&text, "# comment\nmedia\n**/*.tmp\n").unwrap();
    let mut selection = Selection::default();
    selection
        .apply(RuleSet::from_path(&text, RuleAction::Exclude).unwrap())
        .unwrap();
    assert!(selection.includes("documents/report.txt"));
    assert!(!selection.includes("media/movie.mp4"));
    assert!(!selection.includes("nested/cache.tmp"));

    let json = root.path().join("rules.json");
    fs::write(
        &json,
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "default_include": false,
            "rules": [
                {"action": "include", "pattern": "documents/**"},
                {"action": "exclude", "pattern": "documents/private/**"},
                {"action": "include", "pattern": "documents/private/keep.txt"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let mut selection = Selection::default();
    selection
        .apply(RuleSet::from_path(&json, RuleAction::Include).unwrap())
        .unwrap();
    assert!(selection.includes("documents/a.txt"));
    assert!(!selection.includes("documents/private/no.txt"));
    assert!(selection.includes("documents/private/keep.txt"));
    assert!(!selection.includes("other/a.txt"));
}

#[test]
fn decider_db_only_is_conservative_and_classifications_filter_decisions() {
    let root = TempDir::new().unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let database = root.path().join("inventory.db");
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE dirs (path TEXT PRIMARY KEY, parent TEXT, depth INTEGER, total_bytes INTEGER, total_files INTEGER, record TEXT NOT NULL);",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO meta VALUES ('scan_root', ?1)",
            [serde_json::to_string(&source).unwrap()],
        )
        .unwrap();
    connection
        .execute("INSERT INTO dirs VALUES ('.', NULL, 0, 100, 4, '{}')", [])
        .unwrap();
    for (path, bytes, files) in [("critical", 40, 2), ("media", 50, 1), ("review", 10, 1)] {
        connection
            .execute(
                "INSERT INTO dirs VALUES (?1, '.', 1, ?2, ?3, '{}')",
                rusqlite::params![path, bytes, files],
            )
            .unwrap();
    }
    drop(connection);
    let selection = glacierfs::decider::load_db_selection(&database, None).unwrap();
    assert!(selection.includes("anything/at/all.txt"));
    assert_eq!(selection.include.len(), 1);

    let classifications = root.path().join("classifications.json");
    fs::write(
        &classifications,
        serde_json::to_vec(&serde_json::json!({
            "scan_root": source,
            "results": [
                {"path": "critical", "classification": "CRITICAL", "confidence": 0.99, "recommended_action": "INCLUDE", "requires_human_review": false},
                {"path": "media", "classification": "REPLACEABLE", "confidence": 0.99, "recommended_action": "EXCLUDE", "requires_human_review": false},
                {"path": "review", "classification": "LOW", "confidence": 0.70, "recommended_action": "EXCLUDE", "requires_human_review": true}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let selection =
        glacierfs::decider::load_db_selection(&database, Some(&classifications)).unwrap();
    assert!(selection.includes("critical/report.txt"));
    assert!(selection.includes("review/uncertain.txt"));
    assert!(!selection.includes("media/movie.mp4"));
    assert_eq!(selection.skipped_files, 1);
    assert_eq!(selection.skipped_bytes, 50);
}

#[test]
fn classification_streaming_accepts_documents_beyond_the_old_cap() {
    let root = TempDir::new().unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let database = root.path().join("inventory.db");
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE dirs (path TEXT PRIMARY KEY, parent TEXT, depth INTEGER, total_bytes INTEGER, total_files INTEGER, record TEXT NOT NULL);",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO meta VALUES ('scan_root', ?1)",
            [serde_json::to_string(&source).unwrap()],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO dirs VALUES ('critical', '.', 1, 40, 1, '{}')",
            [],
        )
        .unwrap();
    drop(connection);
    let classifications = root.path().join("large-classifications.json");
    let mut output = std::io::BufWriter::new(fs::File::create(&classifications).unwrap());
    use std::io::Write;
    write!(
        output,
        "{{\"scan_root\":{},\"padding\":\"",
        serde_json::to_string(&source).unwrap()
    )
    .unwrap();
    let padding = vec![b'x'; 1024 * 1024];
    for _ in 0..129 {
        output.write_all(&padding).unwrap();
    }
    write!(output, "\",\"results\":[{{\"path\":\"critical\",\"classification\":\"CRITICAL\",\"confidence\":0.99,\"recommended_action\":\"INCLUDE\",\"requires_human_review\":false}}]}}").unwrap();
    drop(output);
    assert!(fs::metadata(&classifications).unwrap().len() > 128 * 1024 * 1024);
    let selection =
        glacierfs::decider::load_db_selection(&database, Some(&classifications)).unwrap();
    assert!(selection.includes("critical/report.txt"));
}

#[test]
fn generic_selection_filters_real_scanning() {
    let root = TempDir::new().unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(source.join("documents")).unwrap();
    fs::create_dir_all(source.join("media")).unwrap();
    fs::write(source.join("documents/report.txt"), b"document").unwrap();
    fs::write(source.join("media/movie.mp4"), b"movie").unwrap();
    let mut selection = Selection::default();
    selection
        .apply(RuleSet {
            rules: vec![inline_rule(RuleAction::Include, "documents").unwrap()],
            ..RuleSet::default()
        })
        .unwrap();
    let scanned = glacierfs::backup::scan_source_with_selection(
        uuid::Uuid::new_v4(),
        &source,
        Some(&selection),
    )
    .unwrap();
    assert_eq!(scanned.logical_files, 1);
    assert_eq!(scanned.skipped_files, 1);
    assert_eq!(scanned.skipped_bytes, 5);
}
