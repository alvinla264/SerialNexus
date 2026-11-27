//! Documentation trust-model regression scan (design §12.3, test 40).
//!
//! The compact one-key decision changes the default pairing story. These are
//! the terms that must be present, and the retired two-key phrases that must
//! not reappear as if they still described the default.

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

fn read(relative: &str) -> String {
    let path = root().join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn normalized(relative: &str) -> String {
    read(relative)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn the_default_pairing_guides_describe_the_one_compact_key_and_its_combined_access() {
    let sharing = normalized("docs/sharing.md");
    for needed in [
        "one compact sharing key",
        "both capabilities",
        "enrolls an AI peer",
        "impersonate this host",
        "long AI credential",
        "endpoint handover",
        "Refresh keys",
    ] {
        assert!(
            sharing.contains(needed),
            "docs/sharing.md is missing {needed:?}"
        );
    }
    assert!(normalized("GLOSSARY.md").contains("One key deliberately grants both capabilities"));
    assert!(normalized("README.md").contains("one 22-character compact sharing key"));
    assert!(normalized("docs/getting-started.md").contains("one 22-character compact sharing key"));
    assert!(normalized("docs/clients.md").contains("one 22-character compact sharing key"));
    assert!(
        normalized("docs/release-notes-v0.1.md").contains("one 22-character compact sharing key")
    );
    let development = normalized("docs/development.md");
    assert!(development.contains("Long"));
    assert!(development.contains("Compact"));
    assert!(development.contains("accept-any-certificate"));
    assert!(normalized("docs/sharing.md").contains("does not use a key-borne CA"));
    assert!(normalized("crates/serial-nexus-mcp/README.md").contains("compact sharing key"));
}

#[test]
fn the_security_notes_keep_the_combined_access_and_accepted_risks_explicit() {
    let security = read("SECURITY.md");
    for needed in [
        "both capabilities",
        "impersonate the host",
        "long AI credential",
        "rogue enrollment",
        "60",
    ] {
        assert!(
            security.contains(needed),
            "SECURITY.md is missing {needed:?}"
        );
    }
}

#[test]
fn retired_two_key_default_language_does_not_reappear() {
    let files = [
        "README.md",
        "GLOSSARY.md",
        "SECURITY.md",
        "docs/sharing.md",
        "docs/clients.md",
        "docs/getting-started.md",
        "docs/development.md",
        "docs/release-notes-v0.1.md",
        "crates/serial-nexus-mcp/README.md",
    ];
    for file in files {
        let text = read(file).to_lowercase();
        for forbidden in [
            "compact human key",
            "compact ai key",
            "mcp/ai sharing key",
            "two compact keys",
            "both compact keys",
            "saving never connects",
            "saving a key never connects",
            "remote clients trust only the pairing ca",
            "verify the host certificate and present the credential",
        ] {
            assert!(
                !text.contains(forbidden),
                "{file} still contains retired default wording {forbidden:?}"
            );
        }
    }
}

fn markdown_files(directory: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("read dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git" || name == "target" {
            continue;
        }
        if path.is_dir() {
            markdown_files(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "md") {
            out.push(path);
        }
    }
}

#[test]
fn role_specific_language_is_scoped_to_the_long_path_repository_wide() {
    let mut files = Vec::new();
    markdown_files(&root(), &mut files);
    assert!(files.len() > 10, "the inventory found the repository docs");
    for path in files {
        let text = std::fs::read_to_string(&path).expect("read markdown");
        let lower = text.to_lowercase();
        for term in [
            "human key",
            "human sharing key",
            "ai key",
            "mcp/ai key",
            "per role",
            "pairing ca",
            "pin the",
            "sni",
            "verify the host certificate",
            "never connects",
        ] {
            let mut from = 0;
            while let Some(found) = lower[from..].find(term) {
                let absolute = from + found;
                let start = absolute.saturating_sub(240);
                let end = (absolute + term.len() + 240).min(lower.len());
                let scope = &lower[start..end];
                assert!(
                    scope.contains("long")
                        || scope.contains("legacy")
                        || scope.contains("snx1")
                        || scope.contains("compact"),
                    "{}: {:?} is not scoped to Long/legacy near byte {absolute}",
                    path.display(),
                    term
                );
                from = absolute + term.len();
            }
        }
    }
}
