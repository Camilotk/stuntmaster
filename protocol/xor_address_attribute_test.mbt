///|
/// A usage's own XOR-encoded address attribute (made up here; TURN's
/// XOR-PEER-ADDRESS and XOR-RELAYED-ADDRESS work the same way, RFC 8656
/// §18.3, §18.5).
const USAGE_XOR_ADDRESS : UInt32 = 0x0F12

///|
fn xor_test_id() -> @protocol.TransactionId {
  @protocol.TransactionId::from_bytes(
    b"\xB7\xE7\xA7\x01\xBC\x34\xD6\x86\xFA\x87\xDF\xAE",
  ).unwrap()
}

///|
test "a usage's XOR address attribute round-trips with XOR-MAPPED-ADDRESS's encoding" {
  let ipv4 = @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(32853).unwrap(),
  )
  let ipv6 = @protocol.TransportAddress::new(
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x20\x01\x0d\xb8\x12\x34\x56\x78\x00\x11\x22\x33\x44\x55\x66\x77",
      ).unwrap(),
    ),
    @protocol.Port::new(32853).unwrap(),
  )
  for address in [ipv4, ipv6] {
    let frame = @protocol.encode_xor_address_attribute(
      USAGE_XOR_ADDRESS,
      address,
      xor_test_id(),
    ).unwrap()
    assert_eq(frame.attribute_type(), USAGE_XOR_ADDRESS)
    // Same bytes as XOR-MAPPED-ADDRESS.
    assert_eq(
      frame.value().to_owned(),
      @protocol.encode_xor_mapped_address(address, xor_test_id()).unwrap(),
    )
    assert_eq(
      @protocol.decode_xor_address_attribute(
        USAGE_XOR_ADDRESS,
        frame,
        xor_test_id(),
      ),
      Ok(address),
    )
  }
}

///|
test "decode_xor_address_attribute rejects another attribute type" {
  let address = @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(1).unwrap(),
  )
  let frame = @protocol.encode_xor_mapped_address_attribute(
    address,
    xor_test_id(),
  ).unwrap()
  assert_eq(
    @protocol.decode_xor_address_attribute(
      USAGE_XOR_ADDRESS,
      frame,
      xor_test_id(),
    ),
    Err(@protocol.UnexpectedAddressAttribute),
  )
}
