//! Repository-wide trust-model wording inventory (design §12.3, test 40).
//! Scope is a Markdown paragraph or an explicitly Long/legacy section, never
//! a byte window or the mere presence of the word "compact" nearby.

use std::path::{Path, PathBuf};

const TERMS: &[&str] = &[
    "per role",
    "pairing ca",
    "pin the",
    "sni",
    "never connects",
    "human key",
    "human sharing key",
    "ai key",
    "mcp/ai key",
    "two distinct",
    "two clearly labelled",
    "verify the host certificate",
];
const GUIDES: &[&str] = &[
    "README.md",
    "docs/sharing.md",
    "docs/development.md",
    "docs/clients.md",
    "docs/getting-started.md",
    "docs/release-notes-v0.1.md",
    "crates/serial-nexus-mcp/README.md",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}
fn normalized(text: &str) -> String {
    text.replace(['*', '`'], "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}
fn read(relative: &str) -> String {
    std::fs::read_to_string(root().join(relative)).expect("read documentation")
}
fn long_scope(text: &str) -> bool {
    text.split(|ch: char| !ch.is_alphanumeric())
        .any(|word| matches!(word, "long" | "legacy" | "snx1"))
}

/// Every occurrence is inventoried, including those in lists and code samples.
/// Headings carry scope only to their own descendants, not adjacent sections.
fn wording_violations(text: &str) -> Vec<String> {
    let mut headings: Vec<(usize, String)> = Vec::new();
    let mut violations = Vec::new();
    for paragraph in text.split("\n\n") {
        let trimmed = paragraph.trim_start();
        if trimmed.starts_with('#') {
            let level = trimmed.chars().take_while(|ch| *ch == '#').count();
            headings.retain(|(parent, _)| *parent < level);
            headings.push((level, normalized(trimmed)));
        }
        let paragraph = normalized(paragraph);
        let scoped = long_scope(&paragraph) || headings.iter().any(|(_, title)| long_scope(title));
        for term in TERMS {
            for (start, _) in paragraph.match_indices(term) {
                let end = start + term.len();
                if paragraph[..start]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_alphanumeric)
                    || paragraph[end..]
                        .chars()
                        .next()
                        .is_some_and(char::is_alphanumeric)
                {
                    continue;
                }
                // This is an identity-token count, not a role-key claim. Keep
                // it in the inventory but do not reclassify node identities.
                let non_auth_identity_count = *term == "two distinct"
                    && paragraph.contains("generation-token")
                    && paragraph.contains("node");
                if !scoped && !non_auth_identity_count {
                    violations.push((*term).to_string());
                }
            }
        }
        // Even an explicitly Long-scoped paragraph cannot claim the compact
        // key separates roles. A nearby Long sentence cannot excuse this.
        for forbidden in [
            "compact human key",
            "compact ai key",
            "two compact keys",
            "both compact keys",
            "compact key separates human from ai",
            "compact key is human-only",
            "compact key is ai-only",
            "compact keys are role-specific",
        ] {
            if paragraph.contains(forbidden) {
                violations.push(forbidden.to_string());
            }
        }
    }
    violations
}

#[test]
fn wording_inventory_has_positive_negative_and_unicode_controls() {
    for valid in [
        "## Long keys\n\nTwo clearly labelled keys, one per role.\n\nPin the host leaf.",
        "The Long human key verifies the host certificate.",
        "Équipement 🦀: the Long AI key never connects while saving.",
        "The node uses two distinct opaque generation-token forms.",
    ] {
        assert!(
            wording_violations(valid).is_empty(),
            "an explicitly scoped fixture was refused"
        );
    }
    for invalid in [
        "A compact key is available. The human key only grants Human access.",
        "Long keys remain available.\n\nA compact key separates Human from AI.",
        "## Long keys\n\nA human key exists.\n\n## Compact keys\n\nTwo clearly labelled keys, one per role.",
        "A Long key is available.\n\nÉquipement 🦀: pin the host using the compact key's pairing CA.",
        "## Long keys\n\nThe compact key is AI-only.",
    ] { assert!(!wording_violations(invalid).is_empty(), "an unscoped or false compact claim escaped the inventory"); }
    for term in TERMS {
        let fixture = format!("Équipement 🦀: {term}.");
        assert!(
            !wording_violations(&fixture).is_empty(),
            "a required inventory term was omitted"
        );
    }
}

#[test]
fn every_default_guide_explains_combined_access_host_proof_and_enrollment_before_save() {
    for guide in GUIDES {
        let source = read(guide);
        let text = normalized(&source);
        assert!(source.split("\n\n").map(normalized).any(|paragraph| {
            paragraph.contains("compact") && paragraph.contains("human") && paragraph.contains("ai")
                && (paragraph.contains("both") || paragraph.contains("same key"))
        }), "{guide}: combined access must be explained together, not inferred from unrelated sections");
        for required in [
            "compact sharing key",
            "human",
            "ai",
            "exporter-bound",
            "user-initiated",
            "enrollment",
            "consent",
        ] {
            assert!(
                text.contains(required),
                "{guide}: missing default pairing explanation {required}"
            );
        }
        assert!(
            text.contains("no key-borne ca")
                || text.contains("not a key-borne ca")
                || text.contains("does not use a key-borne ca"),
            "{guide}: distinguish compact host proof from key-borne CA/pin trust"
        );
    }
    let glossary = normalized(&read("GLOSSARY.md"));
    assert!(glossary.contains("one key deliberately grants both capabilities"));
    assert!(glossary.contains("compact human connect proof"));
}

#[test]
fn the_security_notes_retain_host_impersonation_durable_rogue_enrollment_and_lifetime() {
    let security = normalized(&read("SECURITY.md"));
    for required in [
        "both capabilities",
        "impersonate the host",
        "long ai credential",
        "rogue enrollment",
        "60",
        "refresh",
        "handover",
        "stop",
    ] {
        assert!(
            security.contains(required),
            "SECURITY.md is missing {required}"
        );
    }
    let sharing = normalized(&read("docs/sharing.md"));
    for required in [
        "impersonate this host",
        "rogue",
        "long ai credential",
        "refresh keys",
        "endpoint handover",
        "stop sharing",
    ] {
        assert!(
            sharing.contains(required),
            "docs/sharing.md is missing {required}"
        );
    }
}

fn markdown_files(directory: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("read dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if entry.file_name() == ".git" || entry.file_name() == "target" {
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
fn repository_wide_inventory_rejects_unscoped_role_key_and_trust_claims() {
    let mut files = Vec::new();
    markdown_files(&root(), &mut files);
    assert!(
        files.len() > 10,
        "inventory must include repository-wide guides"
    );
    for path in files {
        let text = std::fs::read_to_string(&path).expect("read markdown");
        let violations = wording_violations(&text);
        assert!(
            violations.is_empty(),
            "{}: unscoped trust-model terms: {violations:?}",
            path.display()
        );
    }
}
