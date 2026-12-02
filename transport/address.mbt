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
/// Parses IPv6 text: RFC 4291 §2.2 forms, including `::` compression, an
/// embedded dotted IPv4 tail and an RFC 4007 `%zone` suffix (ignored).
fn parse_ipv6_text(text : StringView) -> Bytes? {
  let text = match text.find("%") {
    Some(zone) => text[:zone]
    None => text
  }
  let (head, tail, compressed) = match text.find("::") {
    Some(at) => (text[:at], text[at + 2:], true)
    None => (text, text[0:0], false)
  }
  guard parse_ipv6_groups(head, dotted_tail=!compressed) is Some(left) &&
    parse_ipv6_groups(tail, dotted_tail=true) is Some(right) else {
    return None
  }
  let total = left.length() + right.length()
  if compressed {
    // `::` stands for at least one zero group and appears at most once.
    guard total <= 7 && tail.find("::") is None else { return None }
  } else {
    guard total == 8 else { return None }
  }
  let groups = left
  for _ in 0..<(8 - total) {
    groups.push(0)
  }
  groups.append(right)
  Some(
    Bytes::makei(16, i => {
      (groups[i / 2] >> (if i % 2 == 0 { 8 } else { 0 })).to_byte()
    }),
  )
}

///|
/// The 16-bit groups of one side of a `::`. When that side ends the address
/// (`dotted_tail`), its last element may be a dotted IPv4 address, which
/// counts as two groups.
fn parse_ipv6_groups(text : StringView, dotted_tail~ : Bool) -> Array[Int32]? {
  let groups = []
  if text.length() == 0 {
    return Some(groups)
  }
  let parts = text.split(":").to_array()
  for i, part in parts {
    if dotted_tail && i == parts.length() - 1 && part.find(".") is Some(_) {
      guard parse_dotted_ipv4(part) is Some(value) else { return None }
      groups.push(value >> 16)
      groups.push(value & 0xFFFF)
    } else {
      guard part.length() >= 1 && part.length() <= 4 else { return None }
      let mut value = 0
      for ch in part {
        guard hex_digit(ch) is Some(digit) else { return None }
        value = value * 16 + digit
      }
      groups.push(value)
    }
  }
  Some(groups)
}

///|
fn parse_dotted_ipv4(text : StringView) -> Int32? {
  let parts = text.split(".").to_array()
  guard parts.length() == 4 else { return None }
  let mut value = 0
  for part in parts {
    guard part.length() >= 1 && part.length() <= 3 else { return None }
    let mut octet = 0
    for ch in part {
      guard ch >= '0' && ch <= '9' else { return None }
      octet = octet * 10 + (ch.to_int() - '0'.to_int())
    }
    guard octet <= 255 else { return None }
    value = (value << 8) | octet
  }
  Some(value)
}

///|
fn hex_digit(ch : Char) -> Int32? {
  if ch >= '0' && ch <= '9' {
    Some(ch.to_int() - '0'.to_int())
  } else if ch >= 'a' && ch <= 'f' {
    Some(ch.to_int() - 'a'.to_int() + 10)
  } else if ch >= 'A' && ch <= 'F' {
    Some(ch.to_int() - 'A'.to_int() + 10)
  } else {
    None
  }
}
