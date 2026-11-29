///|
test "OpaqueString passes prepared ASCII, Latin-1 and kana through" {
  for
    input in [
      "TheMatrIX",
      "pass",
      "example.org",
      "café",
      "ª",
      // The RFC 5769 username.
      String::from_array([
        '\u{30DE}', '\u{30C8}', '\u{30EA}', '\u{30C3}', '\u{30AF}', '\u{30B9}',
      ]),
      "ひらがな",
    ] {
    @test.assert_eq(@protocol.prepare_opaque_string(input), Ok(input))
  }
}

///|
test "OpaqueString maps every non-ASCII space to U+0020" {
  @test.assert_eq(
    @protocol.prepare_opaque_string("a\u{00A0}b\u{2003}c\u{3000}d"),
    Ok("a b c d"),
  )
  @test.assert_eq(@protocol.prepare_opaque_string("\u{00A0}"), Ok(" "))
}

///|
test "OpaqueString rejects disallowed, unsupported and empty input" {
  @test.assert_eq(
    @protocol.prepare_opaque_string("a\u{0007}b"),
    Err(@protocol.DisallowedCodePoint('\u{0007}')),
  )
  @test.assert_eq(
    @protocol.prepare_opaque_string("\u{0085}"),
    Err(@protocol.DisallowedCodePoint('\u{0085}')),
  )
  @test.assert_eq(
    @protocol.prepare_opaque_string(""),
    Err(@protocol.EmptyString),
  )
  // A combining mark needs NFC tables this subset does not embed.
  @test.assert_eq(
    @protocol.prepare_opaque_string("e\u{0301}"),
    Err(@protocol.UnsupportedCodePoint('\u{0301}')),
  )
}

///|
test "the raw RFC 5769 password is SASLprep input, not OpaqueString" {
  // RFC 5769 §2.4 prepared "The\u{00AD}M\u{00AA}tr\u{2168}" with RFC 5389's
  // SASLprep (drop U+00AD, NFKC) to get "TheMatrIX". OpaqueString keeps
  // U+00AD DISALLOWED, so the raw form is refused rather than misprepared.
  @test.assert_eq(
    @protocol.prepare_opaque_string("The\u{00AD}M\u{00AA}tr\u{2168}"),
    Err(@protocol.DisallowedCodePoint('\u{00AD}')),
  )
}

///|
test "from_raw_credentials prepares fields before deriving the key" {
  let username = String::from_array([
    '\u{30DE}', '\u{30C8}', '\u{30EA}', '\u{30C3}', '\u{30AF}', '\u{30B9}',
  ])
  // Already-prepared input reproduces the RFC 5769 long-term key.
  @test.assert_eq(
    @protocol.LongTermCredentialKey::from_raw_credentials(
      username, "example.org", "TheMatrIX",
    )
    .unwrap()
    .bytes(),
    b"\xE8\xCA\x7A\xD5\x9D\x5E\xB0\x51\x8E\x31\x29\x11\xD2\xDA\xB2\xA9"[:],
  )
  // A no-break space in the password is mapped before hashing.
  @test.assert_eq(
    @protocol.LongTermCredentialKey::from_raw_credentials(
      "user",
      "realm",
      "pa\u{00A0}ss",
      algorithm=@protocol.PasswordAlgorithm::sha256(),
    )
    .unwrap()
    .bytes(),
    @protocol.LongTermCredentialKey::from_credentials_with_algorithm(
      "user",
      "realm",
      "pa ss",
      @protocol.PasswordAlgorithm::sha256(),
    )
    .unwrap()
    .bytes(),
  )
  assert_true(
    @protocol.LongTermCredentialKey::from_raw_credentials("user", "", "pass")
    is Err(@protocol.CredentialPreparationFailed(@protocol.EmptyString)),
  )
}
