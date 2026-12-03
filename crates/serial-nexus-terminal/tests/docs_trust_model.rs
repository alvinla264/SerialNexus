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

/// A format only qualifies a claim when it governs it, not when it appears in
/// a subordinate clause such as an "even when <format> keys are optional" tail.
fn subordinate_scope_only(clause: &str, qualifier_at: usize) -> bool {
    let before = &clause[..qualifier_at];
    [
        "even when",
        "even if",
        "although",
        "though",
        "whereas",
        "unless",
        "despite",
        "because",
        "since",
        "so that",
    ]
    .iter()
    .any(|subordinator| before.contains(subordinator))
}

fn long_claim_scope(text: &str) -> bool {
    // "With or without" and "regardless of whether" explicitly include Compact
    // connections, so a Long word in the same clause cannot scope the claim.
    if ["with or without", "regardless of whether", "whether or not"]
        .iter()
        .any(|inclusive| text.contains(inclusive))
    {
        return false;
    }
    // A format must qualify the subject or introduce the governing path,
    // rather than merely occur somewhere in the same clause.
    [
        "long key",
        "long sharing key",
        "long credential",
        "long pairing credential",
        "long human",
        "long ai",
        "long mcp/ai",
        "long snx1",
        "long format",
        "long view",
        "long authentication",
        "legacy key",
        "legacy path",
        "legacy pairing",
        "snx1 key",
        "on the long path",
        "in the long view",
        "for long pairing",
    ]
    .iter()
    .any(|qualifier| {
        text.find(qualifier)
            .is_some_and(|at| !subordinate_scope_only(text, at))
    })
}

/// Every occurrence is inventoried, including those in lists and code samples.
/// Headings carry scope only to their own descendants, not adjacent sections.
fn wording_violations(text: &str) -> Vec<String> {
    let mut headings: Vec<(usize, String)> = Vec::new();
    let mut violations = Vec::new();
    for paragraph in text.split("\n\n") {
        // A scope sentinel from a Rust source scan: headings end here.
        if paragraph.contains('\u{0}') {
            headings.clear();
        }
        let mut trimmed = paragraph.trim_start();
        // Consecutive ATX headings can share one blank-line block; each
        // heading line grants its own scope, and only body text follows.
        while trimmed.starts_with('#') {
            let (heading, rest) = trimmed
                .split_once('\n')
                .map_or((trimmed, ""), |(line, rest)| (line, rest));
            let level = heading.chars().take_while(|ch| *ch == '#').count();
            headings.retain(|(parent, _)| *parent < level);
            headings.push((level, normalized(heading)));
            trimmed = rest.trim_start();
        }
        let paragraph = normalized(paragraph);
        // Walk from the deepest heading up: the nearest heading that names a
        // format decides. A "Compact default" child of "Long view" is Compact.
        let mut long_section = false;
        for (_, title) in headings.iter().rev() {
            if title.contains("compact") {
                long_section = false;
                break;
            }
            if long_scope(title) {
                long_section = true;
                break;
            }
        }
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
                // Punctuation and coordinating conjunctions end local scope:
                // an optional Long alternative cannot qualify a later claim.
                let separators = [
                    ".",
                    ";",
                    "!",
                    "?",
                    ",",
                    " but ",
                    " and ",
                    " while ",
                    " because ",
                    " since ",
                    " so that ",
                ];
                let start_clause = separators
                    .iter()
                    .filter_map(|separator| {
                        paragraph[..start]
                            .rfind(separator)
                            .map(|at| at + separator.len())
                    })
                    .max()
                    .unwrap_or(0);
                let end_clause = separators
                    .iter()
                    .filter_map(|separator| paragraph[end..].find(separator).map(|at| end + at))
                    .min()
                    .unwrap_or(paragraph.len());
                let clause = &paragraph[start_clause..end_clause];
                let sentence_start = paragraph[..start]
                    .rfind(['.', ';', '!', '?'])
                    .map_or(0, |at| at + 1);
                let sentence_end = paragraph[end..]
                    .find(['.', ';', '!', '?'])
                    .map_or(paragraph.len(), |at| end + at);
                let sentence = &paragraph[sentence_start..sentence_end];
                let both_formats = sentence.contains("both formats")
                    || sentence.contains("all formats")
                    || sentence.contains("either format");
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
                    long_claim_scope(clause)
                        || (sentence.trim_start().starts_with("on the long path ")
                            && !sentence.contains("compact"))
                        || long_section
                };
                // This is an identity-token count, not a role-key claim. Keep
                // it in the inventory but do not reclassify node identities.
                let non_auth_identity_count = *term == "two distinct"
                    && paragraph.contains("generation-token")
                    && paragraph.contains("node");
                if (!scoped || both_formats) && !non_auth_identity_count {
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
            "human access only",
            "grants human access only",
            "different key is needed for ai",
            "separate key for ai enrollment",
            "does not enroll ai",
            "cannot enroll ai",
            "no ai enrollment",
            "human session only",
            "even when long keys are optional",
            "with or without a long key",
            "opens a human session exclusively",
            "strictly for human sessions",
            "cannot be used to enroll",
            "ai enrollment requires a different secret",
            "human sessions only",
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
        "Long is optional, but the pairing CA is required for both formats.",
        "Long is optional and the pairing CA is required for both formats.",
        "Long is optional, the pairing CA is required.",
        "## Long keys\n\nThe pairing CA is required for both formats.",
        "The default always requires the pairing CA even when long keys are optional.",
        "## Long view\n\n### Compact default\n\nEvery connection must verify the host certificate.",
        "The compact sharing key grants Human access only; a different key is needed for AI enrollment.",
        "Long keys are optional because every connection must verify the host certificate.",
        "The compact sharing key opens a Human session but does not enroll AI peers.",
        "Every connection must verify the host certificate with or without a Long key.",
        "The compact sharing key opens a Human session exclusively; AI enrollment requires a different secret.",
        "The compact sharing key is strictly for Human sessions.",
        "## Pairing\n\nUse a Long key when you need independent host identity.\n\nEvery connection must verify the host certificate.",
        "## Long keys\n## Compact pairing\n\nEvery connection must verify the host certificate.",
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
        // The consent order itself must not be reversed: enrollment never
        // saves on its own.
        for reversal in [
            "without consent",
            "without approval",
            "saves the pairing automatically",
            "automatically saves",
            "no separate approval",
            "saves without asking",
        ] {
            assert!(
                !text.contains(reversal),
                "{guide}: enrollment must never be described as saving without consent"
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

fn rust_documentation(source: &str) -> String {
    // Scan lexical comments, not lines: a negative Rust-source fixture can
    // itself contain doc-looking lines inside a raw or ordinary string.
    let bytes = source.as_bytes();
    let mut prose = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if source[i..].starts_with("//") {
            let end = source[i..].find('\n').map_or(bytes.len(), |n| i + n);
            if source[i..].starts_with("//!")
                || (source[i..].starts_with("///") && !source[i..].starts_with("////"))
            {
                prose.push_str(&source[i + 3..end]);
                prose.push('\n');
            } else {
                prose.push_str("\n\n");
            }
            i = end;
            continue;
        }
        if source[i..].starts_with("/*") {
            let is_doc = source[i..].starts_with("/*!")
                || (source[i..].starts_with("/**") && !source[i..].starts_with("/***"));
            let start = i + 3;
            let mut depth = 1;
            i += 2;
            while i + 1 < bytes.len() && depth != 0 {
                if &bytes[i..i + 2] == b"/*" {
                    depth += 1;
                    i += 2;
                } else if &bytes[i..i + 2] == b"*/" {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if is_doc && depth == 0 && start <= i - 2 {
                for line in source[start..i - 2].lines() {
                    prose.push_str(line.trim_start().trim_start_matches('*'));
                    prose.push('\n');
                }
            }
            prose.push_str("\n\n");
            continue;
        }
        // Code ends any Markdown heading scope from the previous item: a
        // Long heading in one rustdoc item cannot exempt a later item.
        if !prose.ends_with("\n\n") {
            prose.push_str("\n\n");
        }
        prose.push_str("\u{0}\n\n");
        if bytes[i] == b'r' {
            let mut quote = i + 1;
            while bytes.get(quote) == Some(&b'#') {
                quote += 1;
            }
            if bytes.get(quote) == Some(&b'"') {
                let ending = format!("\"{}", "#".repeat(quote - i - 1));
                i = source[quote + 1..]
                    .find(&ending)
                    .map_or(bytes.len(), |n| quote + 1 + n + ending.len());
                continue;
            }
        }
        // Ignore a character literal (but not a lifetime) before looking for
        // ordinary string literals, including escaped quotes and newlines.
        if bytes[i] == b'\'' {
            let next = source[i + 1..].chars().next();
            let end = next.map(|ch| i + 1 + ch.len_utf8());
            if end.is_some_and(|end| bytes.get(end) == Some(&b'\'')) {
                i = end.expect("character end") + 1;
                continue;
            }
        }
        if bytes[i] == b'"' || (bytes[i] == b'\'' && bytes.get(i + 1) == Some(&b'\\')) {
            let delimiter = bytes[i];
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == delimiter {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Advance by a character so every source slice remains UTF-8 aligned.
        i += source[i..]
            .chars()
            .next()
            .expect("source character")
            .len_utf8();
    }
    prose
        .trim_matches(|ch: char| ch == '\u{0}' || ch.is_whitespace())
        .to_string()
}

#[test]
fn rust_prose_is_checked_but_negative_fixture_strings_are_not_claims() {
    let source = r#"
//! The pairing CA is required for both formats.
const NEGATIVE_FIXTURE: &str = "The human key is the default.";
/// The compact key is human-only.
pub struct Example;
/** The AI key never connects. */
fn example() {}
"#;
    let prose = rust_documentation(source);
    let violations = wording_violations(&prose);
    assert!(
        violations.len() == 4,
        "Rust documentation claims must be checked, not negative fixture strings: {violations:?}"
    );
    for fixture in [
        "const NEGATIVE: &str = \"The pairing CA is required.\";",
        r##"const NEGATIVE: &str = r#"
/// The pairing CA is required for both formats.
/** The compact key is human-only. */
"#;"##,
        "/* outer /* nested */\n/// The pairing CA is required.\n*/",
        "const NEGATIVE: &str = \"first line\n/// The pairing CA is required.\";",
    ] {
        assert!(
            rust_documentation(fixture).is_empty(),
            "Rust literal fixtures and ordinary comments are not documentation claims"
        );
    }
    assert!(
        wording_violations(&rust_documentation(
            "const QUOTE: char = '\"'; const CRAB: char = '🦀';\n/// The compact key is human-only."
        )).len() == 1,
        "a character literal must not hide subsequent Rust documentation"
    );
    // A Long heading inside one rustdoc item must not scope a later item.
    let scoped_then_unrelated = rust_documentation(
        "/// # Long keys\n///\n/// Long keys remain available.\npub struct First;\n\n/// Every connection must verify the host certificate.\npub struct Second;",
    );
    assert!(
        !wording_violations(&scoped_then_unrelated).is_empty(),
        "a Long rustdoc heading leaked into an unrelated item"
    );
}

/// The inventory selects a file when it mentions any trust-model term, or any
/// compact-key subject: a file containing only a false separation claim must
/// still reach the scanner.
fn inventories(source: &str) -> bool {
    let lower = normalized(source);
    TERMS.iter().any(|term| lower.contains(term))
        || ["compact sharing key", "compact key", "sharing key"]
            .iter()
            .any(|marker| lower.contains(marker))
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
            inventories(&source).then_some((path, source))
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
        // Check Rust documentation prose too, but not codec identifiers or
        // negative-test strings. Actual UI wording uses App/PTY tests.
        println!("trust-model inventory: {}", path.display());
        let prose = match path.extension().and_then(|ext| ext.to_str()) {
            Some("md" | "txt" | "rst" | "adoc") => source,
            Some("rs") => rust_documentation(&source),
            _ => continue,
        };
        let violations = wording_violations(&prose);
        assert!(
            violations.is_empty(),
            "{}: unscoped trust-model terms: {violations:?}",
            path.display()
        );
    }
}
