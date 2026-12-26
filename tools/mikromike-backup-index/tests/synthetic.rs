use mikromike_backup_index as index;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let base = std::env::temp_dir();
        loop {
            let path = base.join(format!("mm-index-test-{}-{}-{}",
                std::process::id(),
                SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed)));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("Fixture creation failed: {e}"),
            }
        }
    }
    fn source(&self) -> PathBuf {
        let root = self.0.join("source");
        fs::create_dir(&root).unwrap();
        root
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn round_trip_and_deterministic_manifest() {
    let f = Fixture::new();
    let root = f.source();
    fs::create_dir_all(root.join("nested/empty")).unwrap();
    fs::write(root.join("nested/ä.txt"), b"abc").unwrap();
    fs::write(root.join("zero"), b"").unwrap();
    let one = index::create_manifest(&root, &f.0.join("one.jsonl")).unwrap();
    let two = index::create_manifest(&root, &f.0.join("two.jsonl")).unwrap();
    assert_eq!(one.sha256, two.sha256);
    assert_eq!(one.totals.files, 2);
    assert_eq!(one.totals.directories, 2);
    assert_eq!(one.totals.bytes, 3);
    assert_eq!(one.entries["nested/ä.txt"].sha256.as_deref(),
        Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    let loaded = index::load_manifest(&f.0.join("one.jsonl"), Some(&one.sha256)).unwrap();
    assert_eq!(one.entries, loaded.entries);
    assert_eq!(index::report(&loaded.entries).unwrap().empty_directories, 1);
    assert!(index::compare(&one.entries, &index::scan(&root).unwrap()).exact_metadata_matches());
}

#[test]
fn detect_content_changes_missing_added_and_type_changes() {
    let f = Fixture::new();
    let root = f.source();
    fs::write(root.join("modified"), b"abc").unwrap();
    fs::write(root.join("removed"), b"bye").unwrap();
    fs::write(root.join("type"), b"").unwrap();
    let first = index::scan(&root).unwrap();
    fs::write(root.join("modified"), b"xyz").unwrap();
    fs::remove_file(root.join("removed")).unwrap();
    fs::remove_file(root.join("type")).unwrap();
    fs::create_dir(root.join("type")).unwrap();
    fs::write(root.join("added"), b"new").unwrap();
    let diff = index::compare(&first, &index::scan(&root).unwrap());
    assert_eq!(diff.missing, vec!["removed"]);
    assert_eq!(diff.additional, vec!["added"]);
    assert_eq!(diff.changed_content_or_type, vec!["modified", "type"]);
    assert!(!diff.content_matches());
}

#[test]
fn metadata_difference_is_not_a_content_mismatch() {
    let f = Fixture::new();
    let root = f.source();
    fs::write(root.join("a"), b"a").unwrap();
    let original = index::scan(&root).unwrap();
    let mut changed = original.clone();
    changed.get_mut("a").unwrap().modified_unix_ns = "0".into();
    let diff = index::compare(&original, &changed);
    assert!(diff.content_matches());
    assert!(!diff.exact_metadata_matches());
    assert_eq!(diff.metadata_only, vec!["a"]);
}

#[test]
fn output_cannot_overwrite_or_live_inside_source() {
    let f = Fixture::new();
    let root = f.source();
    fs::write(root.join("data"), b"original").unwrap();
    let existing = f.0.join("existing");
    fs::write(&existing, b"preserve").unwrap();
    assert!(index::create_manifest(&root, &existing).is_err());
    assert_eq!(fs::read(&existing).unwrap(), b"preserve");
    let inside = root.join("manifest.jsonl");
    assert!(index::create_manifest(&root, &inside).is_err());
    assert!(!inside.exists());
}

#[test]
fn manifest_tampering_truncation_and_wrong_pin_fail() {
    let f = Fixture::new();
    let root = f.source();
    fs::write(root.join("item"), b"abc").unwrap();
    let path = f.0.join("manifest.jsonl");
    index::create_manifest(&root, &path).unwrap();
    assert!(index::load_manifest(&path, Some(&"0".repeat(64))).is_err());
    let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, original.replace("\"path\":\"item\"", "\"path\":\"evil\"")).unwrap();
    assert!(index::load_manifest(&path, None).is_err());
    let without_footer = original.lines().take(2).collect::<Vec<_>>().join("\n") + "\n";
    fs::write(&path, without_footer).unwrap();
    assert!(index::load_manifest(&path, None).is_err());
    fs::write(&path, original + "{}\n").unwrap();
    assert!(index::load_manifest(&path, None).is_err());
}

#[test]
fn empty_source_has_valid_zero_entry_manifest() {
    let f = Fixture::new();
    let root = f.source();
    let path = f.0.join("manifest.jsonl");
    let manifest = index::create_manifest(&root, &path).unwrap();
    assert_eq!(manifest.totals, index::Totals::default());
    assert!(index::load_manifest(&path, Some(&manifest.sha256)).is_ok());
}

#[cfg(unix)]
#[test]
fn symlink_refused_without_manifest_creation() {
    let f = Fixture::new();
    let root = f.source();
    std::os::unix::fs::symlink(&f.0, root.join("link")).unwrap();
    let path = f.0.join("manifest.jsonl");
    assert!(index::create_manifest(&root, &path).is_err());
    assert!(!path.exists());
}

#[test]
fn cli_exit_contract() {
    let f = Fixture::new();
    let root = f.source();
    fs::write(root.join("sample"), b"test").unwrap();
    let path = f.0.join("manifest.jsonl");
    let bin = env!("CARGO_BIN_EXE_mikromike-backup-index");
    assert!(Command::new(bin).arg("scan").arg(&root).arg(&path).status().unwrap().success());
    assert!(Command::new(bin).arg("verify").arg(&root).arg(&path).arg("--json").status().unwrap().success());
    assert!(Command::new(bin).arg("report").arg(&path).arg("--json").status().unwrap().success());
    fs::write(root.join("sample"), b"fail").unwrap();
    assert_eq!(Command::new(bin).arg("verify").arg(&root).arg(&path).status().unwrap().code(), Some(1));
    assert_eq!(Command::new(bin).arg("scan").arg(&root).arg(&path).status().unwrap().code(), Some(2));
}
