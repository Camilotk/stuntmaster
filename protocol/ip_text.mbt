///|
/// Parses dotted-decimal IPv4 text (RFC 3986 `IPv4address`): four decimal
/// octets 0–255 without leading zeros (which some parsers read as octal).
pub fn Ipv4Address::parse(text : StringView) -> Ipv4Address? {
  guard parse_dotted_ipv4(text) is Some(value) else { return None }
  Some({ bytes: Bytes::makei(4, i => (value >> (24 - 8 * i)).to_byte()), })
}

///|
/// Parses IPv6 text in the RFC 4291 §2.2 forms: eight hex groups, `::`
/// compression (once, standing for at least one zero group), and an
/// embedded dotted IPv4 tail. No zone (`%en0`): strip it first.
pub fn Ipv6Address::parse(text : StringView) -> Ipv6Address? {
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
    guard total <= 7 && tail.find("::") is None else { return None }
  } else {
    guard total == 8 else { return None }
  }
  let groups = left
  for _ in 0..<(8 - total) {
    groups.push(0)
  }
  groups.append(right)
  Some({
    bytes: Bytes::makei(16, i => {
      (groups[i / 2] >> (if i % 2 == 0 { 8 } else { 0 })).to_byte()
    }),
  })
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
        guard hex_value(ch) is Some(digit) else { return None }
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
    guard part.length() == 1 || !part.has_prefix("0") else { return None }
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
fn hex_value(ch : Char) -> Int32? {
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
