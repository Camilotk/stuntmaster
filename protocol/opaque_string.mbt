///|
/// Why `prepare_opaque_string` refused a string.
pub(all) enum PrecisError {
  /// The string is empty after preparation (RFC 8264 §7, RFC 8265 §4.2.3).
  EmptyString
  /// The code point is DISALLOWED by the FreeformClass: control characters
  /// and default-ignorable format characters such as U+00AD SOFT HYPHEN
  /// (RFC 8264 §9.12, §9.13).
  DisallowedCodePoint(Char)
  /// The code point lies outside the tables this library embeds. It may be
  /// valid OpaqueString input, but without full Unicode tables (NFC,
  /// general categories) it cannot be prepared correctly, so it is refused
  /// rather than guessed at.
  UnsupportedCodePoint(Char)
} derive(Eq, @debug.Debug)

///|
/// Unicode space separators (general category Zs) other than U+0020.
/// OpaqueString maps each to U+0020 (RFC 8265 §4.2.2, rule 1).
fn is_non_ascii_space(c : Char) -> Bool {
  match c.to_int() {
    0x00A0 | 0x1680 | 0x202F | 0x205F | 0x3000 => true
    code => code >= 0x2000 && code <= 0x200A
  }
}

///|
/// Code points this subset accepts as-is. Each one is PVALID or FREE_PVAL
/// in the FreeformClass, assigned, and unchanged by NFC (no character here
/// composes with a neighbour that is also in the table), so passing them
/// through unchanged *is* OpaqueString enforcement:
/// printable ASCII, the printable Latin-1 Supplement except U+00AD, and the
/// precomposed Hiragana (U+3041–U+3096) and Katakana (U+30A1–U+30FA,
/// U+30FC) letters.
fn is_supported_opaque_code_point(c : Char) -> Bool {
  let code = c.to_int()
  (code >= 0x0020 && code <= 0x007E) ||
  (code >= 0x00A1 && code <= 0x00FF && code != 0x00AD) ||
  (code >= 0x3041 && code <= 0x3096) ||
  (code >= 0x30A1 && code <= 0x30FA) ||
  code == 0x30FC
}

///|
/// Prepares `input` with the PRECIS OpaqueString profile (RFC 8265 §4.2),
/// which RFC 8489 requires for USERNAME, realm and password (§9.2.2, §14.3).
///
/// This is a deliberately small, fail-closed subset, not full PRECIS:
/// - every Unicode space separator is mapped to U+0020;
/// - control characters and U+00AD are rejected as DISALLOWED;
/// - printable ASCII, Latin-1 and precomposed Hiragana/Katakana pass through
///   unchanged (they are already NFC);
/// - anything else is rejected with `UnsupportedCodePoint` instead of being
///   prepared without the Unicode tables that would make it correct;
/// - an empty result is rejected.
///
/// OpaqueString is not SASLprep: it neither removes U+00AD nor applies
/// NFKC, so the RFC 5769 §2.4 raw password `The­MªtrⅨ`
/// (prepared there with RFC 5389's SASLprep) is rejected here.
pub fn prepare_opaque_string(input : StringView) -> Result[String, PrecisError] {
  let builder = StringBuilder::new()
  let mut count = 0
  for c in input {
    if is_non_ascii_space(c) {
      builder.write_char(' ')
    } else if is_supported_opaque_code_point(c) {
      builder.write_char(c)
    } else if c.to_int() < 0x20 ||
      (c.to_int() >= 0x7F && c.to_int() <= 0x9F) ||
      c.to_int() == 0x00AD {
      return Err(DisallowedCodePoint(c))
    } else {
      return Err(UnsupportedCodePoint(c))
    }
    count = count + 1
  }
  if count == 0 {
    Err(EmptyString)
  } else {
    Ok(builder.to_string())
  }
}
