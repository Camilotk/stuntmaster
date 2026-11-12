///|
/// Transaction ID of the RFC 5769 §2.2/§2.3 responses.
fn rfc5769_response_transaction_id() -> @protocol.TransactionId {
  @protocol.TransactionId::from_bytes(
    b"\xB7\xE7\xA7\x01\xBC\x34\xD6\x86\xFA\x87\xDF\xAE",
  ).unwrap()
}

///|
fn ipv4_address() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(32853U).unwrap(),
  )
}

///|
fn ipv6_address() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x20\x01\x0D\xB8\x12\x34\x56\x78\x00\x11\x22\x33\x44\x55\x66\x77",
      ).unwrap(),
    ),
    @protocol.Port::new(32853U).unwrap(),
  )
}

///|
test "XOR-MAPPED-ADDRESS frames match the RFC 5769 response vectors" {
  let transaction_id = rfc5769_response_transaction_id()
  let ipv4 = @protocol.encode_xor_mapped_address_attribute(
    ipv4_address(),
    transaction_id,
  ).unwrap()
  @test.assert_eq(ipv4.attribute_type(), 0x0020U)
  @test.assert_eq(ipv4.value(), b"\x00\x01\xA1\x47\xE1\x12\xA6\x43"[:])
  @test.assert_eq(
    @protocol.decode_xor_mapped_address_attribute(ipv4, transaction_id),
    Ok(ipv4_address()),
  )
  let ipv6 = @protocol.encode_xor_mapped_address_attribute(
    ipv6_address(),
    transaction_id,
  ).unwrap()
  @test.assert_eq(
    ipv6.value(),
    b"\x00\x02\xA1\x47\x01\x13\xA9\xFA\xA5\xD3\xF1\x79\xBC\x25\xF4\xB5\xBE\xD2\xB9\xD9"[:],
  )
  @test.assert_eq(
    @protocol.decode_xor_mapped_address_attribute(ipv6, transaction_id),
    Ok(ipv6_address()),
  )
}

///|
test "MAPPED-ADDRESS frames round trip for IPv4 and IPv6" {
  for address in [ipv4_address(), ipv6_address()] {
    let frame = @protocol.encode_mapped_address_attribute(address).unwrap()
    @test.assert_eq(frame.attribute_type(), 0x0001U)
    @test.assert_eq(
      @protocol.decode_mapped_address_attribute(frame),
      Ok(address),
    )
  }
  let frame = @protocol.encode_mapped_address_attribute(ipv4_address()).unwrap()
  @test.assert_eq(frame.value(), b"\x00\x01\x80\x55\xC0\x00\x02\x01"[:])
}

///|
test "frame-level address decoders reject the wrong attribute type" {
  let transaction_id = rfc5769_response_transaction_id()
  let mapped = @protocol.encode_mapped_address_attribute(ipv4_address()).unwrap()
  let xor = @protocol.encode_xor_mapped_address_attribute(
    ipv4_address(),
    transaction_id,
  ).unwrap()
  @test.assert_eq(
    @protocol.decode_xor_mapped_address_attribute(mapped, transaction_id),
    Err(@protocol.UnexpectedAddressAttribute),
  )
  @test.assert_eq(
    @protocol.decode_mapped_address_attribute(xor),
    Err(@protocol.UnexpectedAddressAttribute),
  )
  @test.assert_eq(
    @protocol.decode_alternate_server(xor),
    Err(@protocol.UnexpectedAddressAttribute),
  )
}
