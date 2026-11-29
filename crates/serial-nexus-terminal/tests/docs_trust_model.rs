//! Repository-wide trust-model wording inventory (design §12.3, test 40).
//! Inventory includes every matching tracked UTF-8 file, not just named guides.
//! Prose scope is the actual sentence/clause or an explicitly Long-only section;
//! mentioning an alternative format elsewhere cannot grant blanket scope.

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
        let long_section = headings
            .iter()
            .any(|(_, title)| long_scope(title) && !title.contains("compact"));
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
                let start_clause = paragraph[..start]
                    .rfind(['.', ';', '!', '?'])
                    .map_or(0, |separator| separator + 1);
                let end_clause = paragraph[end..]
                    .find(['.', ';', '!', '?'])
                    .map_or(paragraph.len(), |separator| end + separator);
                let clause = &paragraph[start_clause..end_clause];
                // A mixed-format heading grants no scope. Within mixed prose,
                // the role-key noun itself must be explicitly Long-qualified.
                let scoped = if clause.contains("compact") {
                    match *term {
                        "human key" | "human sharing key" | "ai key" | "mcp/ai key" => {
                            paragraph[..start].ends_with("long ")
                                || paragraph[..start].ends_with("long snx1 ")
                        }
                        "two distinct" | "two clearly labelled" => {
                            paragraph[end..].trim_start().starts_with("long ")
                                || paragraph[end..].trim_start().starts_with("snx1 ")
                        }
                        _ => false,
                    }
                } else {
                    long_scope(clause) || long_section
                };
                // This is an identity-token count, not a role-key claim. Keep
                // it in the inventory but do not reclassify node identities.
                let non_auth_identity_count = *term == "two distinct"
                    && paragraph.contains("generation-token")
                    && paragraph.contains("node");
                if !scoped && !non_auth_identity_count {
                    violations.push(format!("{term}: {clause}"));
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
        "Long keys remain available. The pairing CA is required for compact pairing.",
        "## Long and Compact pairing\n\nThe pairing CA is required for compact pairing.",
        "The Long key is retained, but the compact human key grants only Human access.",
        "Long keys remain available; the pairing CA is required for compact pairing.",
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

fn has_durable_rogue_warning(source: &str) -> bool {
    source.split("\n\n").map(normalized).any(|paragraph| {
        paragraph.contains("rogue")
            && paragraph.contains("no expiration")
            && paragraph.contains("legitimate host")
            && ((paragraph.contains("can persist")
                && paragraph.contains("after the legitimate host refreshes or stops")
                && paragraph.contains("until that entry is deleted"))
                || (paragraph.contains("does not revoke it")
                    && paragraph.contains("refresh, stop or restart")
                    && paragraph.contains("until the person deletes or re-enrolls")))
    })
}

fn has_long_ai_lifetime(source: &str) -> bool {
    source.split("\n\n").map(normalized).any(|paragraph| {
        paragraph.contains("long ai credential")
            && paragraph
                .contains("keeps working until refresh keys, endpoint handover or stop sharing")
    })
}

#[test]
fn semantic_warning_controls_reject_expiry_and_inverted_lifetime() {
    for path in ["SECURITY.md", "docs/sharing.md"] {
        let source = read(path);
        assert!(
            has_durable_rogue_warning(&source),
            "durable rogue warning missing"
        );
        assert!(has_long_ai_lifetime(&source), "AI lifetime missing");
        assert!(
            !has_durable_rogue_warning(
                &source.replace("no expiration", "expiration after Refresh")
            ),
            "rogue expiry mutation passed"
        );
        assert!(
            !has_long_ai_lifetime(&source.replace("keeps working until", "stops working before")),
            "inverted AI lifetime passed"
        );
    }
    assert!(!has_durable_rogue_warning("A rogue enrollment expires after Refresh. The legitimate host stops. The long AI credential has no expiration."), "unrelated lifetime words granted semantic approval");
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

fn matching_tracked_files() -> Vec<(PathBuf, String)> {
    let output = std::process::Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root())
        .output()
        .expect("tracked file inventory");
    assert!(output.status.success(), "tracked file inventory failed");
    output
        .stdout
        .split(|byte| *byte == 0)
        .filter_map(|name| {
            let relative = std::str::from_utf8(name).ok()?;
            let path = PathBuf::from(relative);
            // Binary files cannot contain a prose claim. Deleted tracked files
            // are absent during an ordinary pending deletion, before git add.
            let source = std::fs::read_to_string(root().join(&path)).ok()?;
            let lower = normalized(&source);
            TERMS
                .iter()
                .any(|term| lower.contains(term))
                .then_some((path, source))
        })
        .collect()
}

#[test]
fn repository_wide_inventory_rejects_unscoped_role_key_and_trust_claims() {
    let files = matching_tracked_files();
    assert!(
        files.len() > 20,
        "inventory must include non-Markdown source files"
    );
    assert!(
        files
            .iter()
            .any(|(path, _)| path.extension().is_some_and(|ext| ext == "rs")),
        "source inventory is missing"
    );
    for (path, source) in files {
        // All matching files are inventoried, including UI/source/test files.
        // Only documentation prose is subject to the Long-section rule: Rust
        // codec identifiers and negative-test strings are not guide claims.
        // Actual UI wording is exercised through production App/PTY tests.
        println!("trust-model inventory: {}", path.display());
        if !path
            .extension()
            .is_some_and(|ext| matches!(ext.to_str(), Some("md" | "txt" | "rst" | "adoc")))
        {
            continue;
        }
        let violations = wording_violations(&source);
        assert!(
            violations.is_empty(),
            "{}: unscoped trust-model terms: {violations:?}",
            path.display()
        );
    }
}
