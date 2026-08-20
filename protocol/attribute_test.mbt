///|
fn assert_attribute_frame(input : Bytes, expected_value : Bytes) -> Unit raise {
  let frame = @protocol.parse_attribute_frame(input[:]).unwrap()
  @test.assert_eq(frame.attribute_type(), 0x1234U)
  @test.assert_eq(frame.value(), expected_value[:])
}

///|
test "attribute frames separate values from padding" {
  assert_attribute_frame(b"\x12\x34\x00\x00", b"")
  assert_attribute_frame(b"\x12\x34\x00\x01\xAA\x00\x00\x00", b"\xAA")
  assert_attribute_frame(b"\x12\x34\x00\x02\xAA\xBB\x00\x00", b"\xAA\xBB")
  assert_attribute_frame(b"\x12\x34\x00\x03\xAA\xBB\xCC\x00", b"\xAA\xBB\xCC")
  assert_attribute_frame(
    b"\x12\x34\x00\x04\xAA\xBB\xCC\xDD", b"\xAA\xBB\xCC\xDD",
  )
}

///|
test "attribute frame parsing rejects truncation" {
  @test.assert_eq(
    @protocol.parse_attribute_frame(b"\x12\x34\x00"[:]),
    Err(@protocol.TruncatedAttributeHeader),
  )
  @test.assert_eq(
    @protocol.parse_attribute_frame(b"\x12\x34\x00\x04\xAA\xBB\xCC"[:]),
    Err(@protocol.TruncatedAttributeValue),
  )
  @test.assert_eq(
    @protocol.parse_attribute_frame(b"\x12\x34\x00\x01\xAA\x00"[:]),
    Err(@protocol.TruncatedAttributePadding),
  )
  @test.assert_eq(
    @protocol.parse_attribute_frame(b"\x12\x34\x00\x05\xAA\xBB\xCC\xDD"[:]),
    Err(@protocol.TruncatedAttributeValue),
  )
}

///|
test "attribute traversal skips padding exactly once" {
  let body = b"\x00\x01\x00\x01\xAA\x00\x00\x00\x80\x22\x00\x04\x01\x02\x03\x04"
  let frames = @protocol.parse_attribute_frames(body[:]).unwrap()
  @test.assert_eq(frames.length(), 2)
  @test.assert_eq(frames[0].attribute_type(), 0x0001U)
  @test.assert_eq(frames[0].value(), b"\xAA"[:])
  @test.assert_eq(frames[1].attribute_type(), 0x8022U)
  @test.assert_eq(frames[1].value(), b"\x01\x02\x03\x04"[:])
  @test.assert_eq(@protocol.parse_attribute_frames(b""[:]).unwrap().length(), 0)
}

///|
test "attribute traversal rejects malformed final frames" {
  @test.assert_eq(
    @protocol.parse_attribute_frames(b"\x00\x01\x00\x00\x00\x02\x00"[:]),
    Err(@protocol.TruncatedAttributeHeader),
  )
  @test.assert_eq(
    @protocol.parse_attribute_frames(
      b"\x00\x01\x00\x00\x00\x02\x00\x04\xAA\xBB\xCC"[:],
    ),
    Err(@protocol.TruncatedAttributeValue),
  )
}
