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
