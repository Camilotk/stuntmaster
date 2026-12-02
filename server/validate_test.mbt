///|
fn server_test_id() -> @protocol.TransactionId {
  @protocol.TransactionId::from_bytes(
    b"\xB7\xE7\xA7\x01\xBC\x34\xD6\x86\xFA\x87\xDF\xAE",
  ).unwrap()
}

///|
fn encoded(
  stun_method : @protocol.Method,
  message_class : @protocol.MessageClass,
  attributes : Array[@protocol.AttributeFrame],
) -> Bytes {
  @protocol.encode_message(
    @protocol.Message::new(
      stun_method,
      message_class,
      server_test_id(),
      attributes,
    ).unwrap(),
  ).unwrap()
}

///|
fn filler_attribute(attribute_type : UInt32) -> @protocol.AttributeFrame {
  @protocol.AttributeFrame::new(attribute_type, b"\x00\x00\x00\x00").unwrap()
}

///|
test "a plain Binding request is processed" {
  let bytes = encoded(@protocol.Binding, @protocol.Request, [])
  assert_true(@server.classify_inbound(bytes[:]) is @server.ProcessRequest(_))
  let with_fingerprint = @protocol.append_fingerprint(bytes[:]).unwrap()
  assert_true(
    @server.classify_inbound(with_fingerprint[:]) is @server.ProcessRequest(_),
  )
}

///|
test "requests with unknown comprehension-required attributes get 420" {
  let bytes = encoded(@protocol.Binding, @protocol.Request, [
    filler_attribute(0x7FFEU),
    filler_attribute(0x8FFEU),
    filler_attribute(0x0031U),
  ])
  match @server.classify_inbound(bytes[:]) {
    @server.RejectUnknownAttributes(message, unknown) => {
      @test.assert_eq(unknown, [0x7FFEU, 0x0031U])
      @test.assert_eq(message.header().transaction_id(), server_test_id())
    }
    _ => fail("expected RejectUnknownAttributes")
  }
}

///|
test "indications are processed or silently dropped" {
  let plain = encoded(@protocol.Binding, @protocol.Indication, [
    filler_attribute(0x8FFEU),
  ])
  assert_true(
    @server.classify_inbound(plain[:]) is @server.ProcessIndication(_),
  )
  let unknown = encoded(@protocol.Binding, @protocol.Indication, [
    filler_attribute(0x7FFEU),
  ])
  @test.assert_eq(
    @server.classify_inbound(unknown[:]),
    @server.Ignore(@server.UnknownAttributesInIndication([0x7FFEU])),
  )
}

///|
test "responses, unknown methods, garbage and bad fingerprints are ignored" {
  @test.assert_eq(
    @server.classify_inbound(
      encoded(@protocol.Binding, @protocol.SuccessResponse, [])[:],
    ),
    @server.Ignore(@server.UnexpectedResponse),
  )
  @test.assert_eq(
    @server.classify_inbound(
      encoded(@protocol.Unknown(0x003U), @protocol.Request, [])[:],
    ),
    @server.Ignore(@server.UnsupportedMethod(@protocol.Unknown(0x003U))),
  )
  assert_true(
    @server.classify_inbound(b"\x00\x01\x00"[:])
    is @server.Ignore(@server.Undecodable(_)),
  )
  let signed = @protocol.append_fingerprint(
    encoded(@protocol.Binding, @protocol.Request, [])[:],
  ).unwrap()
  let corrupted = signed.to_fixedarray()
  corrupted[corrupted.length() - 1] = corrupted[corrupted.length() - 1] ^
    b'\x80'
  @test.assert_eq(
    @server.classify_inbound(Bytes::from_array(corrupted)[:]),
    @server.Ignore(@server.BadFingerprint),
  )
}
