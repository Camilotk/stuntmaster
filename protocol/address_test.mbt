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
