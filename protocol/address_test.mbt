///|
test "IP address construction enforces binary widths" {
  @test.assert_eq(
    @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01"),
    @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01"),
  )
  @test.assert_eq(
    @protocol.Ipv4Address::from_bytes(Bytes::make(3, b'\x00')),
    Err(@protocol.InvalidIpv4Length),
  )
  @test.assert_eq(
    @protocol.Ipv4Address::from_bytes(Bytes::make(5, b'\x00')),
    Err(@protocol.InvalidIpv4Length),
  )
  @test.assert_eq(
    @protocol.Ipv6Address::from_bytes(Bytes::make(16, b'\x00')),
    @protocol.Ipv6Address::from_bytes(Bytes::make(16, b'\x00')),
  )
  @test.assert_eq(
    @protocol.Ipv6Address::from_bytes(Bytes::make(15, b'\x00')),
    Err(@protocol.InvalidIpv6Length),
  )
  @test.assert_eq(
    @protocol.Ipv6Address::from_bytes(Bytes::make(17, b'\x00')),
    Err(@protocol.InvalidIpv6Length),
  )
}

///|
test "transport addresses preserve binary IP and bounded port" {
  let ip = @protocol.Ipv4(
    @protocol.Ipv4Address::from_bytes(b"\xCB\x00\x71\x07").unwrap(),
  )
  let port = @protocol.Port::new(3478U).unwrap()
  let address = @protocol.TransportAddress::new(ip, port)
  @test.assert_eq(address.ip(), ip)
  @test.assert_eq(address.port(), port)
  @test.assert_eq(@protocol.Port::new(0U).unwrap().value(), 0U)
  @test.assert_eq(@protocol.Port::new(0xFFFFU).unwrap().value(), 0xFFFFU)
  @test.assert_eq(@protocol.Port::new(0x10000U), Err(@protocol.PortOutOfRange))
}

///|
test "MAPPED-ADDRESS decoding supports IPv4 and IPv6" {
  let ipv4 = @protocol.decode_mapped_address(
    b"\x00\x01\x0D\x96\xC0\x00\x02\x01"[:],
  ).unwrap()
  @test.assert_eq(ipv4.port().value(), 3478U)
  @test.assert_eq(
    ipv4.ip(),
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
  )
  let ipv6 = @protocol.decode_mapped_address(
    b"\x00\x02\x0D\x96\x20\x01\x0D\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"[:],
  ).unwrap()
  @test.assert_eq(ipv6.port().value(), 3478U)
  @test.assert_eq(
    ipv6.ip(),
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x20\x01\x0D\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
      ).unwrap(),
    ),
  )
}

///|
test "MAPPED-ADDRESS decoding ignores the reserved byte" {
  let expected = @protocol.decode_mapped_address(
    b"\x00\x01\x00\x50\xC0\x00\x02\x01"[:],
  )
  @test.assert_eq(
    @protocol.decode_mapped_address(b"\x01\x01\x00\x50\xC0\x00\x02\x01"[:]),
    expected,
  )
}

///|
test "MAPPED-ADDRESS decoding rejects malformed structure" {
  @test.assert_eq(
    @protocol.decode_mapped_address(b"\x00\x03\x00\x50\xC0\x00\x02\x01"[:]),
    Err(@protocol.InvalidAddressFamily),
  )
  @test.assert_eq(
    @protocol.decode_mapped_address(b"\x00\x01\x00\x50\xC0\x00\x02"[:]),
    Err(@protocol.InvalidMappedAddressLength),
  )
  @test.assert_eq(
    @protocol.decode_mapped_address(b"\x00\x02\x00\x50\xC0\x00\x02\x01"[:]),
    Err(@protocol.InvalidMappedAddressLength),
  )
}

///|
test "MAPPED-ADDRESS encoding is byte exact and round trips" {
  let ipv4 = @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(3478U).unwrap(),
  )
  @test.assert_eq(
    @protocol.encode_mapped_address(ipv4),
    Ok(b"\x00\x01\x0D\x96\xC0\x00\x02\x01"),
  )
  @test.assert_eq(
    @protocol.decode_mapped_address(
      @protocol.encode_mapped_address(ipv4).unwrap()[:],
    ),
    Ok(ipv4),
  )
  let ipv6 = @protocol.TransportAddress::new(
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x20\x01\x0D\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
      ).unwrap(),
    ),
    @protocol.Port::new(3478U).unwrap(),
  )
  @test.assert_eq(
    @protocol.encode_mapped_address(ipv6),
    Ok(
      b"\x00\x02\x0D\x96\x20\x01\x0D\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
    ),
  )
  @test.assert_eq(
    @protocol.decode_mapped_address(
      @protocol.encode_mapped_address(ipv6).unwrap()[:],
    ),
    Ok(ipv6),
  )
}

///|
test "XOR-MAPPED-ADDRESS IPv4 matches RFC 5769" {
  let transaction_id = @protocol.TransactionId::from_bytes(
    b"\xB7\xE7\xA7\x01\xBC\x34\xD6\x86\xFA\x87\xDF\xAE",
  ).unwrap()
  let encoded = b"\x00\x01\xA1\x47\xE1\x12\xA6\x43"
  let address = @protocol.decode_xor_mapped_address(encoded[:], transaction_id).unwrap()
  @test.assert_eq(address.port().value(), 32853U)
  @test.assert_eq(
    address.ip(),
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
  )
  @test.assert_eq(
    @protocol.encode_xor_mapped_address(address, transaction_id),
    Ok(encoded),
  )
  @test.assert_eq(
    @protocol.decode_xor_mapped_address(
      b"\xFF\x01\xA1\x47\xE1\x12\xA6\x43"[:],
      transaction_id,
    ),
    Ok(address),
  )
}

///|
test "XOR-MAPPED-ADDRESS IPv6 matches RFC 5769" {
  let transaction_id = @protocol.TransactionId::from_bytes(
    b"\xB7\xE7\xA7\x01\xBC\x34\xD6\x86\xFA\x87\xDF\xAE",
  ).unwrap()
  let encoded = b"\x00\x02\xA1\x47\x01\x13\xA9\xFA\xA5\xD3\xF1\x79\xBC\x25\xF4\xB5\xBE\xD2\xB9\xD9"
  let address = @protocol.decode_xor_mapped_address(encoded[:], transaction_id).unwrap()
  @test.assert_eq(address.port().value(), 32853U)
  @test.assert_eq(
    address.ip(),
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x20\x01\x0D\xB8\x12\x34\x56\x78\x00\x11\x22\x33\x44\x55\x66\x77",
      ).unwrap(),
    ),
  )
  @test.assert_eq(
    @protocol.encode_xor_mapped_address(address, transaction_id),
    Ok(encoded),
  )
}

///|
test "ALTERNATE-SERVER reuses MAPPED-ADDRESS encoding" {
  let address = @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(3478U).unwrap(),
  )
  let frame = @protocol.encode_alternate_server(address).unwrap()
  @test.assert_eq(frame.attribute_type(), 0x8023U)
  @test.assert_eq(frame.value(), b"\x00\x01\x0D\x96\xC0\x00\x02\x01"[:])
  @test.assert_eq(@protocol.decode_alternate_server(frame), Ok(address))
  @test.assert_eq(
    @protocol.decode_alternate_server(
      @protocol.AttributeFrame::new(0x0001U, frame.value()).unwrap(),
    ),
    Err(@protocol.UnexpectedAddressAttribute),
  )
}

///|
test "ALTERNATE-SERVER supports IPv6" {
  let address = @protocol.TransportAddress::new(
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x20\x01\x0D\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
      ).unwrap(),
    ),
    @protocol.Port::new(3479U).unwrap(),
  )
  let frame = @protocol.encode_alternate_server(address).unwrap()
  @test.assert_eq(frame.attribute_type(), 0x8023U)
  @test.assert_eq(@protocol.decode_alternate_server(frame), Ok(address))
}
