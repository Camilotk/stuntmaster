///|
/// `@socket.Addr` is opaque: it exposes an IPv4 address as a `UInt32` but has
/// no public IPv6 byte accessor or constructor. IPv6 therefore crosses the
/// boundary as text — the full eight-group form going out, and the RFC 5952
/// compressed form `Addr::to_string` writes coming back.
fn to_socket_addr(address : @protocol.TransportAddress) -> @socket.Addr raise {
  let port = address.port().value().reinterpret_as_int()
  match address.ip() {
    Ipv4(ipv4) => {
      let b = ipv4.bytes()
      @socket.Addr::new(
        (b[0].to_uint() << 24) |
        (b[1].to_uint() << 16) |
        (b[2].to_uint() << 8) |
        b[3].to_uint(),
        port,
      )
    }
    Ipv6(ipv6) =>
      @socket.Addr::parse("[\{ipv6_full_text(ipv6.bytes())}]:\{port}")
  }
}

///|
/// The uncompressed `x:x:x:x:x:x:x:x` form of a 16-byte IPv6 address.
fn ipv6_full_text(bytes : Bytes) -> String {
  let builder = StringBuilder()
  for i in 0..<8 {
    if i > 0 {
      builder.write_char(':')
    }
    let group = (bytes[2 * i].to_int() << 8) | bytes[2 * i + 1].to_int()
    builder.write_string(group.to_string(radix=16))
  }
  builder.to_string()
}

///|
/// Converts a socket address back to a STUN transport address. An IPv6
/// zone (`%en0`) is dropped: `@protocol.TransportAddress` has no scope id,
/// which is why replies to a received datagram go to its original
/// `@socket.Addr` instead (see `Datagram`).
fn from_socket_addr(
  address : @socket.Addr,
) -> @protocol.TransportAddress raise TransportAddressError {
  let port = match @protocol.Port::new(address.port().reinterpret_as_uint()) {
    Ok(port) => port
    Err(_) => raise UnrepresentableAddress(address.to_string())
  }
  let ip : @protocol.IpAddress = if address.is_ipv6() {
    let text = address.to_string()
    guard text.find("]") is Some(close) &&
      text.has_prefix("[") &&
      parse_ipv6_text(text[1:close]) is Some(bytes) &&
      @protocol.Ipv6Address::from_bytes(bytes) is Ok(ipv6) else {
      raise UnrepresentableAddress(text)
    }
    Ipv6(ipv6)
  } else {
    let ip = address.ip()
    let bytes = Bytes::makei(4, i => (ip >> (24 - 8 * i)).to_byte())
    guard @protocol.Ipv4Address::from_bytes(bytes) is Ok(ipv4) else {
      raise UnrepresentableAddress(address.to_string())
    }
    Ipv4(ipv4)
  }
  @protocol.TransportAddress::new(ip, port)
}

///|
/// A socket address `transport` cannot represent as a STUN transport
/// address. Never expected from the socket layer; reported rather than
/// aborting so a surprise in `moonbitlang/async`'s text format drops one
/// datagram instead of the process.
#derive(Eq, Debug)
suberror TransportAddressError {
  UnrepresentableAddress(String)
}

///|
/// Parses IPv6 text as `@socket.Addr` writes it: RFC 4291 §2.2 forms
/// (`@protocol.Ipv6Address::parse`) plus an RFC 4007 `%zone` suffix,
/// which is dropped.
fn parse_ipv6_text(text : StringView) -> Bytes? {
  let text = match text.find("%") {
    Some(zone) => text[:zone]
    None => text
  }
  @protocol.Ipv6Address::parse(text).map(address => address.bytes())
}
