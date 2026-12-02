//! Embeds the bundled lists.
//!
//! The lists live in this crate's `data/` directory. They are built by the PHP package
//! (harungecit/php-email-validator) and copied here daily by
//! `.github/workflows/update-lists.yml`, so the published crate carries them.
//! `EMAILVALIDATOR_DATA_DIR` overrides the directory, for example to build with a list of
//! your own.
//!
//! The lists are normalized (lowercase, trimmed, comments dropped), sorted and deduplicated
//! here, so the runtime only splits a newline-separated blob into a set.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo::rerun-if-env-changed=EMAILVALIDATOR_DATA_DIR");

    let data = data_dir();
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));

    let blocklist = normalize(&read(&data.join("blocklist.conf")));
    let allowlist = normalize(&read(&data.join("allowlist.conf")));

    if blocklist.len() < 1_000 && env::var_os("EMAILVALIDATOR_DATA_DIR").is_none() {
        panic!(
            "the bundled blocklist in {} has only {} domains; is the data directory complete?",
            data.display(),
            blocklist.len()
        );
    }

    write(&out.join("blocklist.txt"), &join(&blocklist));
    write(&out.join("allowlist.txt"), &join(&allowlist));
    write(&out.join("metadata.rs"), &metadata(&data.join("metadata.json")));
}

fn data_dir() -> PathBuf {
    if let Some(dir) = env::var_os("EMAILVALIDATOR_DATA_DIR") {
        return PathBuf::from(dir);
    }

    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by cargo"));
    let local = manifest.join("data");
    if local.join("blocklist.conf").is_file() {
        return local;
    }

    panic!(
        "no bundled lists found in {}; set EMAILVALIDATOR_DATA_DIR",
        local.display()
    );
}

fn read(path: &Path) -> String {
    println!("cargo::rerun-if-changed={}", path.display());
    fs::read_to_string(path).unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn write(path: &Path, content: &str) {
    fs::write(path, content).unwrap_or_else(|error| panic!("cannot write {}: {error}", path.display()));
}

fn normalize(content: &str) -> BTreeSet<String> {
    content
        .lines()
        .map(|line| line.split(['#', ';']).next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .map(|line| line.trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase())
        .filter(|line| !line.is_empty())
        .collect()
}

fn join(domains: &BTreeSet<String>) -> String {
    let mut out = String::with_capacity(domains.len() * 16);
    for domain in domains {
        out.push_str(domain);
        out.push('\n');
    }
    out
}

fn metadata(path: &Path) -> String {
    let (generated_at, sources) = if path.is_file() {
        let json: serde_json::Value = serde_json::from_str(&read(path)).unwrap_or(serde_json::Value::Null);
        let generated_at = json.get("generated_at").and_then(|v| v.as_str()).map(str::to_owned);
        let sources = json
            .get("sources")
            .and_then(|v| v.as_object())
            .map(|o| o.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        (generated_at, sources)
    } else {
        (None, Vec::new())
    };

    format!(
        "/// When the bundled blocklist was built (ISO 8601), if known.\n\
         pub const GENERATED_AT: Option<&str> = {generated_at:?};\n\
         /// The upstream sources the bundled blocklist was built from.\n\
         pub const SOURCES: &[&str] = &{sources:?};\n"
    )
}
