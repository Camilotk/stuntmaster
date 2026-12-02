///|
/// RFC 8489 Appendix B.1: "Sample Request with Long-Term Authentication
/// with MESSAGE-INTEGRITY-SHA256 and USERHASH".
///
/// The vector is internally inconsistent; this file pins what reproduces
/// and documents what does not. Checked independently with Python's
/// `hashlib`/`hmac` (2026-12-02):
/// - the USERHASH reproduces;
/// - the header's message length is 0x9c (156) — the length of the whole
///   printed message *including* its 20-byte header — while the body is
///   0x88 (136) bytes;
/// - the printed HMAC is HMAC-SHA256 under the SHA-256 long-term key, taken
///   over the message with that wrong 0x9c length. Neither the MD5 key nor
///   the correct length 0x88 (the one §14.6 prescribes) reproduces it, so a
///   conforming verifier rejects the vector as printed;
/// - its nonce cookie "AAAC" sets only the "Username anonymity" bit, not
///   "Password algorithms", so §9.2.4 would process the request as MD5;
/// - its password "The<U+00AD>M<U+00AA>tr<U+2168>" does not become
///   "TheMatrIX" under OpaqueString (RFC 8265 §4.2): U+00AD is a
///   Default_Ignorable code point, DISALLOWED by PRECIS (RFC 8264 §9.13),
///   and NFC leaves U+00AA and U+2168 alone. That mapping is SASLprep's
///   (RFC 4013: soft hyphen mapped to nothing, NFKC), as RFC 5769 used. The
///   key below is therefore derived from the already-processed
///   "TheMatrIX".

///|
const B1_HEX : String =
  #|000100 9c2112a442 78ad3433 c6ad72c0 29da412e
  #|001e0020 4a3cf38f ef6992bd a952c678 0417da0f 24819415 569e60b2 05c46e41 407f1704
  #|00150029 6f624d61 744a6f73 32414141 43662f2f 3439396b 39353464 364f4c33 346f4c39 46535476 79363473 41000000
  #|0014000b 6578616d 706c652e 6f726700
  #|001c0020 e4686c8f 0edeb590 13e07090 010a93ef ccbccc54 4c0a45d9 f830aa6d 6f735a01

///|
fn b1_bytes(text : String) -> Bytes {
  let digits = text
    .iter()
    .filter(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))
    .to_array()
  let value = (c : Char) => {
    if c <= '9' {
      c.to_int() - '0'.to_int()
    } else {
      c.to_int() - 'a'.to_int() + 10
    }
  }
  Bytes::makei(digits.length() / 2, i => {
    ((value(digits[2 * i]) << 4) | value(digits[2 * i + 1])).to_byte()
  })
}

///|
fn b1_username() -> String {
  "\u{30DE}\u{30C8}\u{30EA}\u{30C3}\u{30AF}\u{30B9}"
}

///|
fn b1_sha256_key() -> LongTermCredentialKey {
  LongTermCredentialKey::from_credentials_with_algorithm(
    b1_username(),
    "example.org",
    "TheMatrIX",
    PasswordAlgorithm::sha256(),
  ).unwrap()
}

///|
test "RFC 8489 B.1: the printed message is 156 bytes with a 136-byte body" {
  let message = b1_bytes(B1_HEX)
  assert_eq(message.length(), 156)
  // The header claims 0x9c: the whole message, header included.
  assert_eq(message[2:4].to_owned(), b"\x00\x9c")
}

///|
test "RFC 8489 B.1: the USERHASH reproduces" {
  let message = b1_bytes(B1_HEX)
  assert_eq(
    Userhash::compute(b1_username(), "example.org").bytes(),
    message[24:56],
  )
}

///|
test "RFC 8489 B.1: OpaqueString rejects the printed password" {
  assert_eq(
    prepare_opaque_string("The\u{00AD}M\u{00AA}tr\u{2168}"),
    Err(DisallowedCodePoint('\u{ad}')),
  )
  // SHA-256(username ":" realm ":" password), from Python's hashlib.
  assert_eq(
    b1_sha256_key().bytes().to_owned(),
    b1_bytes("dd295a613b9058c3c23d6dc7165bda072304d989c9d0af3a8c7e184b4f9bb4a1"),
  )
}

///|
test "RFC 8489 B.1: the HMAC reproduces only over the wrong length" {
  let message = b1_bytes(B1_HEX)
  let printed_mac = message[124:156]
  let key = b1_sha256_key()
  let prefix = message[0:120].to_owned()
  // As printed (length 0x9c): matches.
  assert_eq(hmac_sha256(key.bytes(), prefix[:])[:], printed_mac)
  // With the length §14.6 prescribes (up to the end of the attribute,
  // 0x88): does not.
  let corrected = Bytes::makei(prefix.length(), i => {
    if i == 3 {
      b'\x88'
    } else {
      prefix[i]
    }
  })
  assert_true(hmac_sha256(key.bytes(), corrected[:])[:] != printed_mac)
  // So a conforming verifier rejects the vector as printed ...
  assert_true(key.verify_message_integrity_sha256(message[:]) is Err(_))
  // ... and accepts the same request signed per §14.6.
  let resigned = key
    .append_message_integrity_sha256(
      Bytes::makei(120, i => if i == 3 { b'\x64' } else { message[i] })[:],
    )
    .unwrap()
  assert_true(key.verify_message_integrity_sha256(resigned[:]) is Ok(_))
}
