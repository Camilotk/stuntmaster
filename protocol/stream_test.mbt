///|
fn stream_request(attribute_value : Bytes) -> Bytes {
  let id = @protocol.TransactionId::from_bytes(
    b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C",
  ).unwrap()
  let attributes = if attribute_value.length() == 0 {
    []
  } else {
    [@protocol.AttributeFrame::new(0x8022U, attribute_value[:]).unwrap()]
  }
  @protocol.encode_message(
    @protocol.build_binding_request(id, attributes).unwrap(),
  ).unwrap()
}

///|
test "stream framing asks for the header first" {
  let message = stream_request(b"abcd")
  @test.assert_eq(
    @protocol.next_stream_message_length(b""[:]),
    @protocol.NeedMore(20),
  )
  @test.assert_eq(
    @protocol.next_stream_message_length(message[0:19]),
    @protocol.NeedMore(1),
  )
  // With the header in hand, the remaining body length is known.
  @test.assert_eq(
    @protocol.next_stream_message_length(message[0:20]),
    @protocol.NeedMore(8),
  )
  @test.assert_eq(
    @protocol.next_stream_message_length(message[0:27]),
    @protocol.NeedMore(1),
  )
}

///|
test "stream framing finds complete and back-to-back messages" {
  let first = stream_request(b"abcd")
  let second = stream_request(b"")
  @test.assert_eq(
    @protocol.next_stream_message_length(first[:]),
    @protocol.Complete(28),
  )
  @test.assert_eq(
    @protocol.next_stream_message_length(second[:]),
    @protocol.Complete(20),
  )
  let both = first.to_array()
  both.append(second.to_array())
  let buffer = Bytes::from_array(both)
  @test.assert_eq(
    @protocol.next_stream_message_length(buffer[:]),
    @protocol.Complete(28),
  )
  @test.assert_eq(
    @protocol.next_stream_message_length(buffer[28:]),
    @protocol.Complete(20),
  )
  // A complete message followed by a partial next one.
  @test.assert_eq(
    @protocol.next_stream_message_length(buffer[0:35]),
    @protocol.Complete(28),
  )
  @test.assert_eq(
    @protocol.next_stream_message_length(buffer[28:35]),
    @protocol.NeedMore(13),
  )
}

///|
test "stream framing rejects garbage as early as possible" {
  @test.assert_eq(
    @protocol.next_stream_message_length(b"\x80"[:]),
    @protocol.Invalid(
      @protocol.InvalidMessageType(@protocol.InvalidLeadingBits),
    ),
  )
  @test.assert_eq(
    @protocol.next_stream_message_length(b"\x00\x01\x00\x00\x21\x12\xA4\x43"[:]),
    @protocol.Invalid(@protocol.InvalidMagicCookie),
  )
  let misaligned = stream_request(b"").to_fixedarray()
  misaligned[3] = b'\x02'
  @test.assert_eq(
    @protocol.next_stream_message_length(Bytes::from_array(misaligned)[:]),
    @protocol.Invalid(@protocol.MisalignedBodyLength),
  )
}

///|
test "stream framing handles the maximum body length" {
  let header = stream_request(b"").to_fixedarray()
  header[2] = b'\xFF'
  header[3] = b'\xFC'
  @test.assert_eq(
    @protocol.next_stream_message_length(Bytes::from_array(header)[:]),
    @protocol.NeedMore(65532),
  )
  let full = FixedArray::make(20 + 65532, b'\x00')
  full.blit_from_bytes(0, Bytes::from_array(header), 0, 20)
  @test.assert_eq(
    @protocol.next_stream_message_length(Bytes::from_array(full)[:]),
    @protocol.Complete(65552),
  )
}
