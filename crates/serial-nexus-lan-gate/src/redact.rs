//! Diagnostics redaction for the LAN gate.
//!
//! The gate never logs pairing material on purpose. This is the second line of
//! defence: an error string from a future dependency is masked before it can
//! reach a container log, a terminal log or a CI transcript.

/// Replace anything that looks like a sharing key or a credential value.
///
/// A sharing key is `snx<digits>.<role>.<base64url>`; a pairing credential is
/// an opaque ASCII token. Masking whole whitespace-separated tokens (plus the
/// JSON `"credential":"..."` form) keeps the rest of the message readable.
pub fn redact(text: &str) -> String {
    let text = mask_compact_runs(text);
    let mut out = String::with_capacity(text.len());
    for (index, token) in text.split(' ').enumerate() {
        if index > 0 {
            out.push(' ');
        }
        out.push_str(&redact_token(token));
    }
    out
}

fn is_base58(byte: u8) -> bool {
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".contains(&byte)
}

fn mask_compact_runs(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < bytes.len() {
        if is_base58(bytes[index]) {
            let start = index;
            while index < bytes.len() && is_base58(bytes[index]) {
                index += 1;
            }
            if index - start == 22 {
                out.push_str("<redacted>");
            } else {
                out.push_str(&text[start..index]);
            }
        } else {
            // ASCII base58 runs end on a UTF-8 character boundary. Copy the
            // complete untouched scalar, never reinterpret its bytes as chars.
            let end = index + text[index..].chars().next().expect("character").len_utf8();
            out.push_str(&text[index..end]);
            index = end;
        }
    }
    out
}

fn redact_token(token: &str) -> String {
    let trimmed =
        token.trim_matches(|c: char| c == '"' || c == ',' || c == '\'' || c == '(' || c == ')');
    let is_key = trimmed
        .strip_prefix("snx")
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(version, rest)| {
            !version.is_empty()
                && version.bytes().all(|byte| byte.is_ascii_digit())
                && (rest.starts_with("human.") || rest.starts_with("ai."))
        });
    // Only a credential with a value is masked. The plain word "credential"
    // stays readable: diagnostics such as "invalid credential refused" name
    // the kind of check without carrying a secret.
    let lowered = trimmed.to_ascii_lowercase();
    let credential_with_value = lowered.contains("credential")
        && (lowered.contains("credential=")
            || lowered.contains("credential:")
            || lowered.contains("\"credential\""));
    let is_compact_key = trimmed.len() == 22
        && trimmed.bytes().all(|byte| {
            b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".contains(&byte)
        });
    if is_key || is_compact_key || credential_with_value {
        return "<redacted>".to_string();
    }
    token.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_credentials_are_masked_and_ordinary_text_survives() {
        let key = "snx1.human.eyJ2IjoxLCJyIjoiaHVtYW4ifQ";
        let text = format!(
            "pair failed for {key} with credential=abc123 at 172.18.0.2:7331: authentication failed"
        );
        let masked = redact(&text);
        assert!(!masked.contains(key), "{masked}");
        assert!(!masked.contains("abc123"), "{masked}");
        assert!(masked.contains("172.18.0.2:7331"), "{masked}");
        assert!(masked.contains("authentication failed"), "{masked}");
        let compact = "YcVfxkQb6JRzqk5kF2tNLv";
        let second = "1111111111111111111111";
        let masked = redact(&format!("compact={compact},{second} failed"));
        assert!(!masked.contains(compact), "{masked}");
        assert!(!masked.contains(second), "{masked}");
    }

    #[test]
    fn compact_redaction_preserves_unicode_and_adjacent_delimiters() {
        let first = "YcVfxkQb6JRzqk5kF2tNLv";
        let second = "1111111111111111111111";
        for delimiter in [",", ";", "=", "é", "🦀"] {
            let source = format!("診断 compact={first}{delimiter}{second} café 🦀");
            let expected = format!("診断 compact=<redacted>{delimiter}<redacted> café 🦀");
            assert!(
                redact(&source) == expected,
                "redaction must preserve UTF-8 and delimiters while masking both keys"
            );
        }
    }

    #[test]
    fn ordinary_words_that_start_with_snx_are_not_touched() {
        assert_eq!(redact("snx is not a key"), "snx is not a key");
        assert_eq!(redact("snx1..bad"), "snx1..bad");
    }

    #[test]
    fn naming_a_credential_check_does_not_mask_the_words() {
        assert_eq!(
            redact("invalid credential refused"),
            "invalid credential refused"
        );
        assert_eq!(redact("role from credential"), "role from credential");
    }
}
