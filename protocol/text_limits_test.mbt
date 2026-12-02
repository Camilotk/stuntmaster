///|
/// `count` copies of U+3042 (3 bytes each in UTF-8).
fn hiragana_a(count : Int32) -> Bytes {
  let output = FixedArray::make(count * 3, b'\x00')
  for i in 0..<count {
    output[i * 3] = b'\xE3'
    output[i * 3 + 1] = b'\x81'
    output[i * 3 + 2] = b'\x82'
  }
  Bytes::from_array(output)
}

///|
fn text(bytes : Bytes) -> @protocol.WireText {
  @protocol.WireText::from_bytes(bytes).unwrap()
}

///|
test "character count follows UTF-8 lead bytes" {
  @test.assert_eq(text(b"").character_count(), 0)
  @test.assert_eq(text(b"abc").character_count(), 3)
  @test.assert_eq(text(hiragana_a(5)).character_count(), 5)
  @test.assert_eq(
    text(b"a\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80").character_count(),
    4,
  )
}

///|
test "USERNAME is limited to fewer than 509 bytes on send and 763 on receive" {
  let ok = @protocol.encode_text_attribute(
    @protocol.Username(text(Bytes::make(508, b'u'))),
  ).unwrap()
  @test.assert_eq(ok.value().length(), 508)
  @test.assert_eq(
    @protocol.encode_text_attribute(
      @protocol.Username(text(Bytes::make(509, b'u'))),
    ),
    Err(@protocol.AttributeValueTooLong),
  )
  // A peer may legitimately send up to 763 bytes; we must parse it.
  let long = @protocol.AttributeFrame::new(0x0006U, Bytes::make(763, b'u')[:]).unwrap()
  assert_true(
    @protocol.decode_text_attribute(long) is Ok(@protocol.Username(_)),
  )
  let too_long = @protocol.AttributeFrame::new(
    0x0006U,
    Bytes::make(764, b'u')[:],
  ).unwrap()
  @test.assert_eq(
    @protocol.decode_text_attribute(too_long),
    Err(@protocol.TextAttributeTooLong),
  )
}

///|
test "REALM and NONCE are limited to fewer than 128 characters both ways" {
  for
    build in [
      fn(t : @protocol.WireText) { @protocol.Realm(t) },
      fn(t : @protocol.WireText) { @protocol.Nonce(t) },
    ] {
    // 127 ASCII characters: fine.
    let frame = @protocol.encode_text_attribute(
      build(text(Bytes::make(127, b'r'))),
    ).unwrap()
    @test.assert_eq(
      @protocol.decode_text_attribute(frame),
      Ok(build(text(Bytes::make(127, b'r')))),
    )
    // 128 ASCII characters: rejected on encode.
    @test.assert_eq(
      @protocol.encode_text_attribute(build(text(Bytes::make(128, b'r')))),
      Err(@protocol.AttributeValueTooLong),
    )
    // 127 three-byte characters (381 bytes) are still only 127 characters.
    let wide = @protocol.encode_text_attribute(build(text(hiragana_a(127)))).unwrap()
    @test.assert_eq(wide.value().length(), 381)
    @test.assert_eq(
      @protocol.decode_text_attribute(wide),
      Ok(build(text(hiragana_a(127)))),
    )
    // 128 three-byte characters (384 bytes, well under 763) exceed the character limit.
    @test.assert_eq(
      @protocol.encode_text_attribute(build(text(hiragana_a(128)))),
      Err(@protocol.AttributeValueTooLong),
    )
  }
  for attribute_type in [0x0014U, 0x0015U] {
    let frame = @protocol.AttributeFrame::new(
      attribute_type,
      Bytes::make(128, b'r')[:],
    ).unwrap()
    @test.assert_eq(
      @protocol.decode_text_attribute(frame),
      Err(@protocol.TextAttributeTooLong),
    )
    let wide = @protocol.AttributeFrame::new(attribute_type, hiragana_a(128)[:]).unwrap()
    @test.assert_eq(
      @protocol.decode_text_attribute(wide),
      Err(@protocol.TextAttributeTooLong),
    )
  }
}

///|
test "SOFTWARE enforces the character limit on send but tolerates peers on receive" {
  @test.assert_eq(
    @protocol.encode_text_attribute(
      @protocol.Software(text(Bytes::make(128, b's'))),
    ),
    Err(@protocol.AttributeValueTooLong),
  )
  let frame = @protocol.AttributeFrame::new(0x8022U, Bytes::make(300, b's')[:]).unwrap()
  assert_true(
    @protocol.decode_text_attribute(frame) is Ok(@protocol.Software(_)),
  )
}

///|
test "ERROR-CODE reason phrase is limited to fewer than 128 characters on construction" {
  assert_true(
    @protocol.ErrorCode::new(400U, text(Bytes::make(127, b'e'))) is Ok(_),
  )
  @test.assert_eq(
    @protocol.ErrorCode::new(400U, text(Bytes::make(128, b'e'))),
    Err(@protocol.TextAttributeTooLong),
  )
  @test.assert_eq(
    @protocol.ErrorCode::new(400U, text(hiragana_a(128))),
    Err(@protocol.TextAttributeTooLong),
  )
  // Lenient on receipt: an over-long reason phrase from a peer still decodes.
  let value = FixedArray::make(4 + 200, b'e')
  value[0] = b'\x00'
  value[1] = b'\x00'
  value[2] = b'\x04'
  value[3] = b'\x00'
  let frame = @protocol.AttributeFrame::new(
    0x0009U,
    Bytes::from_array(value)[:],
  ).unwrap()
  let decoded = @protocol.decode_error_code(frame).unwrap()
  @test.assert_eq(decoded.code(), 400U)
  @test.assert_eq(decoded.reason().character_count(), 200)
}
