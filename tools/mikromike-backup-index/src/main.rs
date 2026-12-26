use mikromike_backup_index as index;
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "MikroMike Backup Index 0.1.0

Usage:
  mikromike-backup-index scan ROOT NEW_MANIFEST.jsonl
  mikromike-backup-index verify ROOT MANIFEST.jsonl [--expected-sha256 DIGEST] [--strict-metadata] [--json]
  mikromike-backup-index compare EXPECTED.jsonl OBSERVED.jsonl [--strict-metadata] [--json]
  mikromike-backup-index report MANIFEST.jsonl [--expected-sha256 DIGEST] [--json]

Scan always hashes every regular file with SHA-256.
The manifest must be a new file outside the source root.
Exit status: 0 = success/content match, 1 = comparison mismatch,
             2 = invalid arguments or incomplete observation.
";

fn value(arg: &OsString) -> index::Result<&str> {
    arg.to_str().ok_or_else(|| "Command or option must be Unicode".into())
}

#[derive(Default)]
struct Options {
    json: bool,
    strict: bool,
    expected: Option<String>,
}

fn options(args: &[OsString], allow_strict: bool, allow_pin: bool) -> index::Result<Options> {
    let mut result = Options::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match value(arg)? {
            "--json" if !result.json => result.json = true,
            "--strict-metadata" if allow_strict && !result.strict => result.strict = true,
            "--expected-sha256" if allow_pin && result.expected.is_none() => {
                let digest = args.next().ok_or("Missing expected SHA-256 digest")?;
                result.expected = Some(value(digest)?.to_owned());
            }
            _ => return Err(format!("Unsupported or duplicate option: {arg:?}").into()),
        }
    }
    Ok(result)
}

fn comparison_output(result: index::Comparison, options: &Options) -> index::Result<u8> {
    let matched = if options.strict { result.exact_metadata_matches() } else { result.content_matches() };
    if options.json {
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({
            "content_matches": result.content_matches(),
            "observed_metadata_matches": result.exact_metadata_matches(),
            "strict_metadata": options.strict,
            "accepted": matched,
            "comparison": result,
        }))?);
    } else {
        for (label, paths) in [
            ("MISSING", &result.missing),
            ("ADDITIONAL", &result.additional),
            ("CHANGED", &result.changed_content_or_type),
            ("METADATA_ONLY", &result.metadata_only),
        ] {
            for path in paths { println!("{label} {path:?}"); }
        }
        println!("Matching entries: {}", result.matching);
        println!("Missing: {}", result.missing.len());
        println!("Additional: {}", result.additional.len());
        println!("Changed content/type: {}", result.changed_content_or_type.len());
        println!("Metadata only: {}", result.metadata_only.len());
        println!("Content match: {}", result.content_matches());
        println!("Result: {}", if matched { "PASS" } else { "MISMATCH" });
    }
    Ok(if matched { 0 } else { 1 })
}

fn run(args: &[OsString]) -> index::Result<u8> {
    if args.is_empty() || (args.len() == 1 && (args[0] == "--help" || args[0] == "-h")) {
        print!("{HELP}");
        return Ok(0);
    }
    if args.len() == 1 && args[0] == "--version" {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    match value(&args[0])? {
        "scan" if args.len() == 3 => {
            let manifest = index::create_manifest(Path::new(&args[1]), Path::new(&args[2]))?;
            println!("Files: {}", manifest.totals.files);
            println!("Directories (excluding root): {}", manifest.totals.directories);
            println!("Bytes: {}", manifest.totals.bytes);
            println!("Manifest SHA-256: {}", manifest.sha256);
            println!("Manifest write/readback: PASS");
            Ok(0)
        }
        "verify" if args.len() >= 3 => {
            let opts = options(&args[3..], true, true)?;
            let expected = index::load_manifest(Path::new(&args[2]), opts.expected.as_deref())?;
            let observed = index::scan(Path::new(&args[1]))?;
            comparison_output(index::compare(&expected.entries, &observed), &opts)
        }
        "compare" if args.len() >= 3 => {
            let opts = options(&args[3..], true, false)?;
            let expected = index::load_manifest(Path::new(&args[1]), None)?;
            let observed = index::load_manifest(Path::new(&args[2]), None)?;
            comparison_output(index::compare(&expected.entries, &observed.entries), &opts)
        }
        "report" if args.len() >= 2 => {
            let opts = options(&args[2..], false, true)?;
            let manifest = index::load_manifest(Path::new(&args[1]), opts.expected.as_deref())?;
            let report = index::report(&manifest.entries)?;
            if opts.json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                    "manifest_sha256": manifest.sha256,
                    "report": report,
                }))?);
            } else {
                println!("Manifest SHA-256: {}", manifest.sha256);
                println!("Files: {}", report.totals.files);
                println!("Directories (excluding root): {}", report.totals.directories);
                println!("Empty directories: {}", report.empty_directories);
                println!("Logical bytes: {}", report.totals.bytes);
                println!("{:>16} {:>12} {:>12}  Path", "Bytes", "Files", "Directories");
                let mut groups: Vec<_> = report.by_top_level.iter().collect();
                groups.sort_by(|(a, x), (b, y)| y.bytes.cmp(&x.bytes).then_with(|| a.cmp(b)));
                for (name, totals) in groups {
                    println!("{:>16} {:>12} {:>12}  {name:?}", totals.bytes, totals.files, totals.directories);
                }
            }
            Ok(0)
        }
        _ => Err("Invalid command or arguments; use --help".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("ERROR: {error}");
            ExitCode::from(2)
        }
    }
}
