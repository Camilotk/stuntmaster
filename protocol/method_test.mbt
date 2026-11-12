///|
test "method numbers round trip through the canonical constructor" {
  @test.assert_eq(@protocol.Method::from_number(1U), @protocol.Binding)
  @test.assert_eq(@protocol.Binding.number(), 1U)
  @test.assert_eq(@protocol.Method::from_number(2U), @protocol.Unknown(2U))
  @test.assert_eq(@protocol.Unknown(0x0FFFU).number(), 0x0FFFU)
  @test.assert_eq(
    @protocol.Method::from_number(0x1000U),
    @protocol.Unknown(0x1000U),
  )
}

///|
test "Unknown(1) is canonicalised to Binding by Message::new" {
  let transaction_id = @protocol.TransactionId::from_bytes(
    b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B",
  ).unwrap()
  let canonical = @protocol.Message::new(
    @protocol.Binding,
    @protocol.Request,
    transaction_id,
    [][:],
  ).unwrap()
  let aliased = @protocol.Message::new(
    @protocol.Unknown(1U),
    @protocol.Request,
    transaction_id,
    [][:],
  ).unwrap()
  @test.assert_eq(aliased, canonical)
  @test.assert_eq(aliased.header().stun_method(), @protocol.Binding)
  @test.assert_eq(
    @protocol.encode_message(aliased),
    @protocol.encode_message(canonical),
  )
}

///|
test "decode then encode is stable for unknown methods" {
  let transaction_id = @protocol.TransactionId::from_bytes(
    b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B",
  ).unwrap()
  let message = @protocol.Message::new(
    @protocol.Unknown(0x0ABCU),
    @protocol.Indication,
    transaction_id,
    [][:],
  ).unwrap()
  let encoded = @protocol.encode_message(message).unwrap()
  let decoded = @protocol.decode_message(encoded[:]).unwrap()
  @test.assert_eq(decoded.header().stun_method(), @protocol.Unknown(0x0ABCU))
  @test.assert_eq(@protocol.encode_message(decoded), Ok(encoded))
}
