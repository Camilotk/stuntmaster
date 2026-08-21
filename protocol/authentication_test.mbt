///|
test "short-term credentials sign and verify HMAC-SHA1" {
  let credential = @protocol.ShortTermCredential::new(
    b"\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B\x0B"[:],
  )
  let digest = credential.sign(b"Hi There"[:])
  @test.assert_eq(
    digest, b"\xB6\x17\x31\x86\x55\x05\x72\x64\xE2\x8B\xC0\xB6\xFB\x37\x8C\x8E\xF1\x46\xBE\x00",
  )
  @test.assert_eq(credential.verify(b"Hi There"[:], digest[:]), Ok(()))
  @test.assert_eq(
    credential.verify(
      b"Hi There"[:],
      b"\xB6\x17\x31\x86\x55\x05\x72\x64\xE2\x8B\xC0\xB6\xFB\x37\x8C\x8E\xF1\x46\xBE\x01"[:],
    ),
    Err(@protocol.AuthenticationFailed),
  )
}

///|
test "short-term verification enforces SHA-1 digest length" {
  let credential = @protocol.ShortTermCredential::new(b"password"[:])
  @test.assert_eq(
    credential.verify(b"message"[:], b"too short"[:]),
    Err(@protocol.InvalidIntegrityLength),
  )
  @test.assert_eq(
    credential.verify(
      b"message"[:],
      b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"[:],
    ),
    Err(@protocol.InvalidIntegrityLength),
  )
}

///|
test "long-term key is MD5 of exact UTF-8 credential bytes" {
  let username = String::from_array([
    '\u{30DE}', '\u{30C8}', '\u{30EA}', '\u{30C3}', '\u{30AF}', '\u{30B9}',
  ])
  let key = @protocol.LongTermCredentialKey::from_credentials(
    username, "example.org", "TheMatrIX",
  )
  @test.assert_eq(
    key.bytes(),
    b"\xE8\xCA\x7A\xD5\x9D\x5E\xB0\x51\x8E\x31\x29\x11\xD2\xDA\xB2\xA9"[:],
  )
}
