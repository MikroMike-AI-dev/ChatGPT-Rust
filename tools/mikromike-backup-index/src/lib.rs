use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const HEADER: &str = r#"{"format":"mikromike-backup-index","version":1,"hash":"sha256"}"#;
const MAX_LINE_BYTES: u64 = 1024 * 1024;

fn invalid(message: impl Into<String>) -> Box<dyn std::error::Error> {
    io::Error::new(io::ErrorKind::InvalidData, message.into()).into()
}

fn hex(hash: impl AsRef<[u8]>) -> String {
    format!("{:x}", Hex(hash.as_ref()))
}

struct Hex<'a>(&'a [u8]);
impl std::fmt::LowerHex for Hex<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

fn valid_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub path: String,
    pub kind: Kind,
    pub bytes: u64,
    pub modified_unix_ns: String,
    pub readonly: bool,
    pub unix_mode: Option<u32>,
    pub windows_attributes: Option<u32>,
    pub sha256: Option<String>,
}

pub type Entries = BTreeMap<String, Entry>;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Totals {
    pub files: u64,
    pub directories: u64,
    pub bytes: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Footer {
    end: bool,
    totals: Totals,
    entries_sha256: String,
}

#[derive(Debug)]
pub struct Manifest {
    pub entries: Entries,
    pub totals: Totals,
    pub sha256: String,
}

fn totals(entries: &Entries) -> Result<Totals> {
    let mut total = Totals::default();
    for entry in entries.values() {
        match entry.kind {
            Kind::Directory => total.directories += 1,
            Kind::File => {
                total.files += 1;
                total.bytes = total.bytes.checked_add(entry.bytes)
                    .ok_or_else(|| invalid("Total size overflow"))?;
            }
        }
    }
    Ok(total)
}

fn timestamp(time: SystemTime) -> Result<String> {
    let ns = match time.duration_since(UNIX_EPOCH) {
        Ok(d) => i128::try_from(d.as_nanos())?,
        Err(e) => -i128::try_from(e.duration().as_nanos())?,
    };
    Ok(ns.to_string())
}

fn kind(meta: &Metadata, path: &Path) -> Result<Kind> {
    let file_type = meta.file_type();
    #[cfg(windows)]
    let reparse = {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    };
    #[cfg(not(windows))]
    let reparse = false;
    if file_type.is_symlink() || reparse {
        return Err(invalid(format!("Link or reparse point rejected: {path:?}")));
    }
    if file_type.is_file() {
        Ok(Kind::File)
    } else if file_type.is_dir() {
        Ok(Kind::Directory)
    } else {
        Err(invalid(format!("Unsupported filesystem object: {path:?}")))
    }
}

fn attributes(meta: &Metadata) -> (Option<u32>, Option<u32>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (Some(meta.mode()), None)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (None, Some(meta.file_attributes()))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = meta;
        (None, None)
    }
}

fn validate_path(path: &str) -> Result<()> {
    if path.is_empty() || path.contains('\\') || path.contains('\0')
        || path.split('/').any(|p| p.is_empty() || p == "." || p == "..")
        || path.split('/').any(|p| p.contains(':'))
    {
        return Err(invalid(format!("Unsupported relative path: {path:?}")));
    }
    Ok(())
}

fn relative_path(root: &Path, path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for component in path.strip_prefix(root)?.components() {
        match component {
            Component::Normal(name) => parts.push(
                name.to_str().ok_or_else(|| invalid("Non-Unicode path rejected"))?
            ),
            _ => return Err(invalid("Unnormalized relative path")),
        }
    }
    let path = parts.join("/");
    validate_path(&path)?;
    Ok(path)
}

fn describe(path: String, meta: &Metadata, kind: Kind) -> Result<Entry> {
    let (unix_mode, windows_attributes) = attributes(meta);
    Ok(Entry {
        path,
        kind,
        bytes: if kind == Kind::File { meta.len() } else { 0 },
        modified_unix_ns: timestamp(meta.modified()?)?,
        readonly: meta.permissions().readonly(),
        unix_mode,
        windows_attributes,
        sha256: None,
    })
}

fn same_metadata(a: &Entry, b: &Entry) -> bool {
    a.path == b.path && a.kind == b.kind && a.bytes == b.bytes
        && a.modified_unix_ns == b.modified_unix_ns
        && a.readonly == b.readonly && a.unix_mode == b.unix_mode
        && a.windows_attributes == b.windows_attributes
}

fn same_object(a: &Metadata, b: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        // No portable stable object ID is supplied by std on this platform.
        true
    }
}

fn file_digest(path: &Path, initial: &Metadata, entry: &Entry) -> Result<String> {
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    if kind(&opened, path)? != Kind::File || !same_object(initial, &opened)
        || !same_metadata(entry, &describe(entry.path.clone(), &opened, Kind::File)?)
    {
        return Err(invalid(format!("File changed before hashing: {path:?}")));
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 128 * 1024];
    let mut bytes = 0_u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 { break; }
        hasher.update(&buffer[..n]);
        bytes = bytes.checked_add(n as u64).ok_or_else(|| invalid("Size overflow"))?;
    }
    let after_handle = file.metadata()?;
    let after_path = fs::symlink_metadata(path)?;
    if bytes != entry.bytes || kind(&after_path, path)? != Kind::File
        || !same_object(initial, &after_path) || !same_object(initial, &after_handle)
        || !same_metadata(entry, &describe(entry.path.clone(), &after_handle, Kind::File)?)
        || !same_metadata(entry, &describe(entry.path.clone(), &after_path, Kind::File)?)
    {
        return Err(invalid(format!("File changed during hashing: {path:?}")));
    }
    Ok(hex(hasher.finalize()))
}

fn check_root(root: &Path) -> Result<PathBuf> {
    if kind(&fs::symlink_metadata(root)?, root)? != Kind::Directory {
        return Err(invalid("Root must be a directory"));
    }
    let resolved = fs::canonicalize(root)?;
    if kind(&fs::symlink_metadata(&resolved)?, &resolved)? != Kind::Directory {
        return Err(invalid("Resolved root must be a directory"));
    }
    Ok(resolved)
}

fn walk(root: &Path, hash: bool) -> Result<Entries> {
    let mut pending = vec![root.to_path_buf()];
    let mut entries = Entries::new();
    while let Some(dir) = pending.pop() {
        if kind(&fs::symlink_metadata(&dir)?, &dir)? != Kind::Directory {
            return Err(invalid(format!("Directory replaced during scan: {dir:?}")));
        }
        for item in fs::read_dir(&dir)? {
            let path = item?.path();
            let meta = fs::symlink_metadata(&path)?;
            let object_kind = kind(&meta, &path)?;
            let mut entry = describe(relative_path(root, &path)?, &meta, object_kind)?;
            match object_kind {
                Kind::Directory => pending.push(path),
                Kind::File if hash => entry.sha256 = Some(file_digest(&path, &meta, &entry)?),
                Kind::File => {}
            }
            if entries.insert(entry.path.clone(), entry).is_some() {
                return Err(invalid("Duplicate normalized path"));
            }
        }
    }
    Ok(entries)
}

/// Hash a quiescent, trusted tree and repeat the metadata inventory.
/// This is not a filesystem snapshot or an adversarial race-proof traversal.
pub fn scan(root: &Path) -> Result<Entries> {
    let root = check_root(root)?;
    let before = fs::symlink_metadata(&root)?;
    let entries = walk(&root, true)?;
    let after = walk(&root, false)?;
    let root_after = fs::symlink_metadata(&root)?;
    if !same_object(&before, &root_after)
        || kind(&root_after, &root)? != Kind::Directory
        || before.modified()? != root_after.modified()?
        || entries.len() != after.len()
        || entries.iter().any(|(path, entry)| {
            after.get(path).map_or(true, |new| !same_metadata(entry, new))
        })
    {
        return Err(invalid("Source population or metadata changed during scan"));
    }
    validate_entries(&entries)?;
    Ok(entries)
}

fn validate_entries(entries: &Entries) -> Result<()> {
    for (path, entry) in entries {
        validate_path(path)?;
        if path != &entry.path || entry.modified_unix_ns.parse::<i128>().is_err() {
            return Err(invalid("Invalid entry identity or timestamp"));
        }
        match entry.kind {
            Kind::File if entry.sha256.as_deref().is_some_and(valid_digest) => {},
            Kind::Directory if entry.sha256.is_none() && entry.bytes == 0 => {},
            _ => return Err(invalid("Invalid file digest or directory metadata")),
        }
        if let Some((parent, _)) = path.rsplit_once('/') {
            if entries.get(parent).map(|p| p.kind) != Some(Kind::Directory) {
                return Err(invalid(format!("Missing directory parent: {path:?}")));
            }
        }
    }
    Ok(())
}

fn inside_root(root: &Path, parent: &Path) -> bool {
    #[cfg(windows)]
    {
        let root = root.to_string_lossy().to_lowercase();
        let parent = parent.to_string_lossy().to_lowercase();
        let root = root.trim_end_matches('\\');
        parent == root || parent.starts_with(&format!("{root}\\"))
    }
    #[cfg(not(windows))]
    {
        parent.starts_with(root)
    }
}

/// A manifest must be a new file in an existing directory outside the scan root.
pub fn create_manifest(root: &Path, destination: &Path) -> Result<Manifest> {
    let root = check_root(root)?;
    let name = destination.file_name().ok_or_else(|| invalid("Missing output filename"))?;
    let parent = destination.parent().filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = fs::canonicalize(parent)?;
    if inside_root(&root, &parent) {
        return Err(invalid("Manifest output must be outside the source root"));
    }
    let destination = parent.join(name);
    if fs::symlink_metadata(&destination).is_ok() {
        return Err(invalid("Output already exists; refusing to overwrite"));
    }
    let entries = scan(&root)?;
    let total = totals(&entries)?;
    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let file = open.open(&destination)?;
    let mut writer = BufWriter::new(file);
    let mut all = Sha256::new();
    let mut body = Sha256::new();
    fn line(writer: &mut impl Write, digest: &mut Sha256, data: &[u8]) -> Result<()> {
        writer.write_all(data)?;
        writer.write_all(b"\n")?;
        digest.update(data);
        digest.update(b"\n");
        Ok(())
    }
    line(&mut writer, &mut all, HEADER.as_bytes())?;
    for entry in entries.values() {
        let data = serde_json::to_vec(entry)?;
        body.update(&data);
        body.update(b"\n");
        line(&mut writer, &mut all, &data)?;
    }
    let footer = Footer { end: true, totals: total.clone(), entries_sha256: hex(body.finalize()) };
    line(&mut writer, &mut all, &serde_json::to_vec(&footer)?)?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    let expected = hex(all.finalize());
    let retained = load_manifest(&destination, Some(&expected))?;
    if retained.entries != entries || retained.totals != total {
        return Err(invalid("Manifest readback mismatch"));
    }
    Ok(retained)
}

fn read_line(reader: &mut impl BufRead, buffer: &mut Vec<u8>) -> Result<bool> {
    buffer.clear();
    let n = (&mut *reader).take(MAX_LINE_BYTES + 1).read_until(b'\n', buffer)?;
    if n == 0 { return Ok(false); }
    if n as u64 > MAX_LINE_BYTES || buffer.last() != Some(&b'\n') {
        return Err(invalid("Oversized or unterminated manifest line"));
    }
    if buffer.ends_with(b"\r\n") {
        return Err(invalid("Manifest requires LF line endings"));
    }
    Ok(true)
}

/// Validate structure, footer, ordered paths, and optionally an external digest.
pub fn load_manifest(path: &Path, expected_sha256: Option<&str>) -> Result<Manifest> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut buffer = Vec::new();
    let mut all = Sha256::new();
    let mut body = Sha256::new();
    let mut entries = Entries::new();
    if !read_line(&mut reader, &mut buffer)? || &buffer[..buffer.len()-1] != HEADER.as_bytes() {
        return Err(invalid("Unsupported manifest header"));
    }
    all.update(&buffer);
    let mut previous: Option<String> = None;
    let footer = loop {
        if !read_line(&mut reader, &mut buffer)? {
            return Err(invalid("Missing manifest footer"));
        }
        all.update(&buffer);
        let value: serde_json::Value = serde_json::from_slice(&buffer)?;
        if value.get("end").is_some() {
            break serde_json::from_slice::<Footer>(&buffer)?;
        }
        let entry: Entry = serde_json::from_slice(&buffer)?;
        if previous.as_ref().is_some_and(|p| p >= &entry.path) {
            return Err(invalid("Duplicate or unordered manifest path"));
        }
        previous = Some(entry.path.clone());
        body.update(&buffer);
        entries.insert(entry.path.clone(), entry);
    };
    if read_line(&mut reader, &mut buffer)? {
        return Err(invalid("Unexpected data following manifest footer"));
    }
    validate_entries(&entries)?;
    let total = totals(&entries)?;
    if !footer.end || footer.totals != total || footer.entries_sha256 != hex(body.finalize()) {
        return Err(invalid("Manifest footer integrity mismatch"));
    }
    let sha256 = hex(all.finalize());
    if let Some(expected) = expected_sha256 {
        if !valid_digest(expected) || expected != sha256 {
            return Err(invalid("Externally supplied manifest SHA-256 does not match"));
        }
    }
    Ok(Manifest { entries, totals: total, sha256 })
}

#[derive(Debug, Default, Serialize)]
pub struct Comparison {
    pub missing: Vec<String>,
    pub additional: Vec<String>,
    pub changed_content_or_type: Vec<String>,
    pub metadata_only: Vec<String>,
    pub matching: u64,
}

impl Comparison {
    pub fn content_matches(&self) -> bool {
        self.missing.is_empty() && self.additional.is_empty() && self.changed_content_or_type.is_empty()
    }

    pub fn exact_metadata_matches(&self) -> bool {
        self.content_matches() && self.metadata_only.is_empty()
    }
}

pub fn compare(expected: &Entries, observed: &Entries) -> Comparison {
    let mut result = Comparison::default();
    for (path, old) in expected {
        match observed.get(path) {
            None => result.missing.push(path.clone()),
            Some(new) if old.kind != new.kind || old.bytes != new.bytes
                || old.sha256 != new.sha256 => result.changed_content_or_type.push(path.clone()),
            Some(new) if !same_metadata(old, new) => result.metadata_only.push(path.clone()),
            Some(_) => result.matching += 1,
        }
    }
    for path in observed.keys() {
        if !expected.contains_key(path) {
            result.additional.push(path.clone());
        }
    }
    result
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub totals: Totals,
    pub empty_directories: u64,
    pub by_top_level: BTreeMap<String, Totals>,
}

pub fn report(entries: &Entries) -> Result<Report> {
    let mut by_top_level: BTreeMap<String, Totals> = BTreeMap::new();
    let mut nonempty = BTreeSet::new();
    for entry in entries.values() {
        if let Some((parent, _)) = entry.path.rsplit_once('/') {
            nonempty.insert(parent);
        }
        let top = entry.path.split('/').next().unwrap_or_default();
        let group = by_top_level.entry(top.to_owned()).or_default();
        match entry.kind {
            Kind::Directory => group.directories += 1,
            Kind::File => {
                group.files += 1;
                group.bytes = group.bytes.checked_add(entry.bytes)
                    .ok_or_else(|| invalid("Group size overflow"))?;
            }
        }
    }
    let empty_directories = entries.values().filter(|entry| {
        entry.kind == Kind::Directory && !nonempty.contains(entry.path.as_str())
    }).count() as u64;
    Ok(Report { totals: totals(entries)?, empty_directories, by_top_level })
}
