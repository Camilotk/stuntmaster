///|
fn v6(text : String) -> Bytes? {
  parse_ipv6_text(text)
}

///|
fn hex_bytes(groups : Array[Int32]) -> Bytes {
  Bytes::makei(16, i => {
    (groups[i / 2] >> (if i % 2 == 0 { 8 } else { 0 })).to_byte()
  })
}

///|
test "parse_ipv6_text accepts RFC 4291 §2.2 forms" {
  assert_eq(v6("::"), Some(Bytes::make(16, 0)))
  assert_eq(v6("::1"), Some(hex_bytes([0, 0, 0, 0, 0, 0, 0, 1])))
  assert_eq(v6("1::"), Some(hex_bytes([1, 0, 0, 0, 0, 0, 0, 0])))
  assert_eq(
    v6("2001:db8::ff00:42:8329"),
    Some(hex_bytes([0x2001, 0xdb8, 0, 0, 0, 0xff00, 0x42, 0x8329])),
  )
  assert_eq(
    v6("2001:DB8:0:0:8:800:200C:417A"),
    Some(hex_bytes([0x2001, 0xdb8, 0, 0, 8, 0x800, 0x200c, 0x417a])),
  )
  // "::" may stand for a single zero group (RFC 4291; RFC 5952 only says
  // writers should not emit it).
  assert_eq(v6("1:2:3:4:5:6:7::"), Some(hex_bytes([1, 2, 3, 4, 5, 6, 7, 0])))
  assert_eq(
    v6("::ffff:192.0.2.1"),
    Some(hex_bytes([0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201])),
  )
  assert_eq(
    v6("::13.1.68.3"),
    Some(hex_bytes([0, 0, 0, 0, 0, 0, 0x0d01, 0x4403])),
  )
  assert_eq(v6("fe80::1%en0"), Some(hex_bytes([0xfe80, 0, 0, 0, 0, 0, 0, 1])))
}

///|
test "parse_ipv6_text rejects malformed text" {
  for
    text in [
      "", ":", ":::", "1::2::3", "12345::", "g::", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9",
      "1:2:3:4:5:6:7::8", "::1.2.3.256", "::1.2.3", "::1.2.3.4.5", "1.2.3.4::", "::1.2.3.4:5",
      ":1::", "1:", "::01234", "::1.2.03x.4",
    ] {
    assert_eq(v6(text), None, msg="accepted \{text}")
  }
}

///|
/// Deterministic test addresses with zero runs in every position, so the
/// `::` compression and v4-mapped forms `@socket.Addr` writes are all hit.
fn sample_ipv6_addresses() -> Array[Bytes] {
  let samples = [
    Bytes::make(16, 0),
    hex_bytes([0, 0, 0, 0, 0, 0, 0, 1]),
    hex_bytes([0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201]),
    hex_bytes([0, 0, 0, 0, 0, 0, 0xc000, 0x0201]),
    hex_bytes([0xfe80, 0, 0, 0, 0, 0, 0, 1]),
    hex_bytes([1, 0, 0, 2, 0, 0, 0, 3]),
    hex_bytes([1, 0, 2, 0, 3, 0, 4, 0]),
    hex_bytes([0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff]),
  ]
  let mut seed = 0x2545F491
  for _ in 0..<200 {
    let groups = Array::makei(8, _ => {
      seed = seed * 1103515245 + 12345
      // Zero about half the groups to create runs of zeros.
      if (seed >> 16) % 2 == 0 {
        0
      } else {
        (seed >> 8) & 0xFFFF
      }
    })
    samples.push(hex_bytes(groups))
  }
  samples
}

///|
test "IPv6 addresses round-trip through @socket.Addr" {
  for bytes in sample_ipv6_addresses() {
    let address = @protocol.TransportAddress::new(
      Ipv6(@protocol.Ipv6Address::from_bytes(bytes).unwrap()),
      @protocol.Port::new(3478).unwrap(),
    )
    let back = from_socket_addr(to_socket_addr(address))
    assert_eq(back, address, msg=to_socket_addr(address).to_string())
  }
}

///|
test "IPv4 addresses round-trip through @socket.Addr" {
  for
    octets in [
      b"\x00\x00\x00\x00", b"\x7f\x00\x00\x01", b"\xc0\x00\x02\x01", b"\xff\xff\xff\xff",
      b"\x80\x00\x00\x00",
    ] {
    for port in [0U, 1, 3478, 65535] {
      let address = @protocol.TransportAddress::new(
        Ipv4(@protocol.Ipv4Address::from_bytes(octets).unwrap()),
        @protocol.Port::new(port).unwrap(),
      )
      assert_eq(from_socket_addr(to_socket_addr(address)), address)
    }
  }
}
