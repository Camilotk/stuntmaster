///|
fn hex(bytes : BytesView) -> String {
  let digits = "0123456789abcdef"
  let builder = StringBuilder::new()
  for byte in bytes {
    let value = byte.to_int()
    builder.write_char(digits[value >> 4].unsafe_to_char())
    builder.write_char(digits[value & 0x0F].unsafe_to_char())
  }
  builder.to_string()
}

///|
/// Expected values generated independently with Python:
///   hashlib.sha256(b"user:example.org").hexdigest()
///   hashlib.sha256("マトリックス:example.org".encode()).hexdigest()
test "USERHASH is SHA-256 of username, colon, realm" {
  @test.assert_eq(
    hex(@protocol.Userhash::compute("user", "example.org").bytes()),
    "cf9fa894dfc9b7680968aec1efb3a6b8b2a1cac25c0461cab3b0c2f87c25eeaf",
  )
  let username = String::from_array([
    '\u{30DE}', '\u{30C8}', '\u{30EA}', '\u{30C3}', '\u{30AF}', '\u{30B9}',
  ])
  @test.assert_eq(
    hex(@protocol.Userhash::compute(username, "example.org").bytes()),
    "4a3cf38fef6992bda952c6780417da0f24819415569e60b205c46e41407f1704",
  )
}

///|
test "USERHASH frames round trip and enforce the 32-byte length" {
  let userhash = @protocol.Userhash::compute("user", "example.org")
  let frame = @protocol.encode_userhash(userhash)
  @test.assert_eq(frame.attribute_type(), 0x001EU)
  @test.assert_eq(frame.value().length(), 32)
  @test.assert_eq(@protocol.decode_userhash(frame), Ok(userhash))
  for length in [0, 31, 33] {
    @test.assert_eq(
      @protocol.Userhash::from_bytes(Bytes::make(length, b'\x00')[:]),
      Err(@protocol.InvalidUserhashLength),
    )
    @test.assert_eq(
      @protocol.decode_userhash(
        @protocol.AttributeFrame::new(0x001EU, Bytes::make(length, b'\x00')[:]).unwrap(),
      ),
      Err(@protocol.InvalidUserhashLength),
    )
  }
  @test.assert_eq(
    @protocol.decode_userhash(
      @protocol.AttributeFrame::new(0x0006U, Bytes::make(32, b'\x00')[:]).unwrap(),
    ),
    Err(@protocol.UnexpectedAttributeType),
  )
}

///|
test "USERHASH matching is by value" {
  let a = @protocol.Userhash::compute("user", "example.org")
  let b = @protocol.Userhash::compute("user", "example.org")
  let c = @protocol.Userhash::compute("user", "example.com")
  assert_true(a.matches(b))
  assert_false(a.matches(c))
}
