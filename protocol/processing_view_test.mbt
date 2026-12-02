///|
fn view_frame(attribute_type : UInt32) -> @protocol.AttributeFrame {
  @protocol.AttributeFrame::new(attribute_type, b"\x00\x00\x00\x00").unwrap()
}

///|
fn view_types(attributes : Array[@protocol.AttributeFrame]) -> Array[UInt32] {
  let message = @protocol.Message::new(
    @protocol.Binding,
    @protocol.SuccessResponse,
    @protocol.TransactionId::from_bytes(
      b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C",
    ).unwrap(),
    attributes,
  ).unwrap()
  message
  .processing_view()
  .attributes()
  .iter()
  .map(fn(frame) { frame.attribute_type() })
  .to_array()
}

///|
let view_software : UInt32 = 0x8022U

///|
let view_unknown : UInt32 = 0x7FFEU

///|
test "a message without integrity is processed whole" {
  @test.assert_eq(
    view_types([view_frame(view_software), view_frame(view_unknown)]),
    [view_software, view_unknown],
  )
}

///|
test "only MESSAGE-INTEGRITY-SHA256 and FINGERPRINT survive after MESSAGE-INTEGRITY" {
  @test.assert_eq(
    view_types([
      view_frame(view_software),
      view_frame(@protocol.attribute_message_integrity),
      view_frame(view_unknown),
      view_frame(@protocol.attribute_message_integrity_sha256),
      view_frame(@protocol.attribute_xor_mapped_address),
      view_frame(@protocol.attribute_fingerprint),
    ]),
    [
      view_software, @protocol.attribute_message_integrity, @protocol.attribute_message_integrity_sha256,
      @protocol.attribute_fingerprint,
    ],
  )
}

///|
test "only FINGERPRINT survives after a lone MESSAGE-INTEGRITY-SHA256" {
  @test.assert_eq(
    view_types([
      view_frame(view_software),
      view_frame(@protocol.attribute_message_integrity_sha256),
      view_frame(view_unknown),
      view_frame(@protocol.attribute_fingerprint),
    ]),
    [
      view_software, @protocol.attribute_message_integrity_sha256, @protocol.attribute_fingerprint,
    ],
  )
}

///|
test "a second MESSAGE-INTEGRITY after the first is ignored" {
  @test.assert_eq(
    view_types([
      view_frame(@protocol.attribute_message_integrity),
      view_frame(@protocol.attribute_message_integrity),
    ]),
    [@protocol.attribute_message_integrity],
  )
}

///|
test "the processing view of the RFC 5769 request keeps every attribute" {
  // SOFTWARE, PRIORITY, ICE-CONTROLLED, USERNAME, MESSAGE-INTEGRITY,
  // FINGERPRINT: nothing but FINGERPRINT follows the integrity attribute.
  let message = @protocol.decode_message(rfc5769_short_term_request()[:]).unwrap()
  @test.assert_eq(message.processing_view(), message)
}

///|
test "the processing view is self-consistent and re-encodable" {
  let message = @protocol.Message::new(
    @protocol.Binding,
    @protocol.Request,
    @protocol.TransactionId::from_bytes(
      b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C",
    ).unwrap(),
    [
      view_frame(@protocol.attribute_message_integrity),
      view_frame(view_unknown),
    ],
  ).unwrap()
  let view = message.processing_view()
  @test.assert_eq(view.header().body_length(), 8)
  let encoded = @protocol.encode_message(view).unwrap()
  @test.assert_eq(@protocol.decode_message(encoded[:]), Ok(view))
}

///|
test "a MESSAGE-INTEGRITY appended after MESSAGE-INTEGRITY-SHA256 cannot move the boundary" {
  // [A, MI-SHA256, X, MI]: the first integrity attribute is the boundary,
  // so X stays ignored even though a MESSAGE-INTEGRITY now appears later.
  @test.assert_eq(
    view_types([
      view_frame(view_software),
      view_frame(@protocol.attribute_message_integrity_sha256),
      view_frame(view_unknown),
      view_frame(@protocol.attribute_message_integrity),
      view_frame(@protocol.attribute_fingerprint),
    ]),
    [
      view_software, @protocol.attribute_message_integrity_sha256, @protocol.attribute_fingerprint,
    ],
  )
}
