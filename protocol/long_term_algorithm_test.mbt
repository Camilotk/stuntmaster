///|
fn rfc5769_username() -> String {
  String::from_array([
    '\u{30DE}', '\u{30C8}', '\u{30EA}', '\u{30C3}', '\u{30AF}', '\u{30B9}',
  ])
}

///|
test "MD5 algorithm key matches the legacy RFC 5769 key" {
  let key = @protocol.LongTermCredentialKey::from_credentials_with_algorithm(
    rfc5769_username(),
    "example.org",
    "TheMatrIX",
    @protocol.PasswordAlgorithm::md5(),
  ).unwrap()
  @test.assert_eq(
    key.bytes(),
    @protocol.LongTermCredentialKey::from_credentials(
      rfc5769_username(),
      "example.org",
      "TheMatrIX",
    ).bytes(),
  )
}

///|
test "SHA-256 algorithm key is SHA-256 of username:realm:password" {
  // python3 -c "import hashlib; print(hashlib.sha256(
  //   'マトリックス:example.org:TheMatrIX'.encode()).hexdigest())"
  let key = @protocol.LongTermCredentialKey::from_credentials_with_algorithm(
    rfc5769_username(),
    "example.org",
    "TheMatrIX",
    @protocol.PasswordAlgorithm::sha256(),
  ).unwrap()
  @test.assert_eq(
    key.bytes(),
    b"\xDD\x29\x5A\x61\x3B\x90\x58\xC3\xC2\x3D\x6D\xC7\x16\x5B\xDA\x07\x23\x04\xD9\x89\xC9\xD0\xAF\x3A\x8C\x7E\x18\x4B\x4F\x9B\xB4\xA1"[:],
  )
  // python3 -c "import hashlib; print(hashlib.sha256(b'::').hexdigest())"
  let empty = @protocol.LongTermCredentialKey::from_credentials_with_algorithm(
    "",
    "",
    "",
    @protocol.PasswordAlgorithm::sha256(),
  ).unwrap()
  @test.assert_eq(
    empty.bytes(),
    b"\x71\x54\x68\x55\xD6\x27\x9E\xF7\x0D\x20\x90\x9B\x29\x2C\x42\xC2\xDC\xB0\x2C\xD0\x6B\xDE\x01\x48\x5D\xA5\x2D\x13\xE3\x04\xEB\xF4"[:],
  )
}

///|
test "unsupported password algorithms fail closed" {
  let unknown = @protocol.PasswordAlgorithm::new(0x0003U, b"").unwrap()
  assert_true(
    @protocol.LongTermCredentialKey::from_credentials_with_algorithm(
      "u", "r", "p", unknown,
    )
    is Err(@protocol.UnsupportedPasswordAlgorithm(0x0003U)),
  )
  let md5_with_parameters = @protocol.PasswordAlgorithm::new(
    @protocol.password_algorithm_md5, b"\x01\x02\x03\x04",
  ).unwrap()
  assert_true(
    @protocol.LongTermCredentialKey::from_credentials_with_algorithm(
      "u", "r", "p", md5_with_parameters,
    )
    is Err(@protocol.UnsupportedPasswordAlgorithm(0x0001U)),
  )
}

///|
test "SHA-256 long-term key signs and verifies both integrity attributes" {
  let key = @protocol.LongTermCredentialKey::from_credentials_with_algorithm(
    "user",
    "realm",
    "pass",
    @protocol.PasswordAlgorithm::sha256(),
  ).unwrap()
  let request = @protocol.build_binding_request(
    @protocol.TransactionId::from_bytes(
      b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C",
    ).unwrap(),
    [],
  ).unwrap()
  let encoded = @protocol.encode_message(request).unwrap()
  let signed = key.append_message_integrity_sha256(encoded[:]).unwrap()
  assert_true(key.verify_message_integrity_sha256(signed[:]) is Ok(_))
  let other = @protocol.LongTermCredentialKey::from_credentials(
    "user", "realm", "pass",
  )
  assert_true(other.verify_message_integrity_sha256(signed[:]) is Err(_))
}
