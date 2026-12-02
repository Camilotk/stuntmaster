///|
/// RFC 8489 §9.2.2: the key hashes "the username, with any quotes and
/// trailing nulls removed", "the realm, with any quotes and trailing nulls
/// removed", and "the password, with any trailing nulls removed".

///|
fn key_hex(username : String, realm : String, password : String) -> String {
  let bytes = @protocol.LongTermCredentialKey::from_credentials(
    username, realm, password,
  ).bytes()
  let digits = "0123456789abcdef"
  let out = StringBuilder()
  for byte in bytes {
    out.write_char(digits.get_char(byte.to_int() >> 4).unwrap())
    out.write_char(digits.get_char(byte.to_int() & 15).unwrap())
  }
  out.to_string()
}

///|
/// The RFC's own example: MD5("user:realm:pass").
const USER_REALM_PASS_KEY : String = "8493fbc53ba582fb4c044c456bdc40eb"

///|
test "the RFC 8489 §9.2.2 example key" {
  assert_eq(key_hex("user", "realm", "pass"), USER_REALM_PASS_KEY)
}

///|
test "surrounding quotes are removed from the username and realm" {
  assert_eq(key_hex("\"user\"", "\"realm\"", "pass"), USER_REALM_PASS_KEY)
}

///|
/// Only a surrounding pair is quoting; a quote inside a value is part of
/// it, as peers that hash the value as is (pion, coturn) see it.
test "quotes inside a value, or unpaired, are kept" {
  assert_true(key_hex("us\"er", "realm", "pass") != USER_REALM_PASS_KEY)
  assert_true(key_hex("user", "re\"alm", "pass") != USER_REALM_PASS_KEY)
  assert_true(key_hex("\"user", "realm", "pass") != USER_REALM_PASS_KEY)
}

///|
test "trailing nulls are removed from all three fields" {
  assert_eq(
    key_hex("user\u{0}", "realm\u{0}\u{0}", "pass\u{0}"),
    USER_REALM_PASS_KEY,
  )
}

///|
test "only trailing nulls, and no password quotes, are removed" {
  assert_true(key_hex("user", "re\u{0}alm", "pass") != USER_REALM_PASS_KEY)
  assert_true(key_hex("user", "realm", "\"pass\"") != USER_REALM_PASS_KEY)
}

///|
test "from_raw_credentials strips before OpaqueString" {
  // A trailing NUL would otherwise be refused as a control character.
  let key = @protocol.LongTermCredentialKey::from_raw_credentials(
    "user", "\"realm\"", "pass\u{0}",
  ).unwrap()
  assert_eq(
    key.bytes().to_owned(),
    @protocol.LongTermCredentialKey::from_credentials("user", "realm", "pass")
    .bytes()
    .to_owned(),
  )
}
