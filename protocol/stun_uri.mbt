///|
/// The scheme of a STUN URI (RFC 7064 §3.2): `stuns` for STUN over TLS (or,
/// later, DTLS), `stun` otherwise.
#derive(Eq, Debug)
pub(all) enum StunScheme {
  Stun
  Stuns
}

///|
/// The host of a STUN URI: an IP address to contact directly, or a name to
/// resolve (RFC 8489 §8.1).
#derive(Eq, Debug)
pub(all) enum StunHost {
  HostAddress(IpAddress)
  HostName(String)
}

///|
/// A parsed `stun:`/`stuns:` URI (RFC 7064).
#derive(Eq, Debug)
pub struct StunUri {
  scheme : StunScheme
  host : StunHost
  port : Port
}

///|
pub fn StunUri::scheme(self : StunUri) -> StunScheme {
  self.scheme
}

///|
pub fn StunUri::host(self : StunUri) -> StunHost {
  self.host
}

///|
/// The URI's port, or the default: 3478 for `stun`, 5349 for `stuns`
/// (RFC 7064 §3.2, RFC 8489 §8.1).
pub fn StunUri::port(self : StunUri) -> Port {
  self.port
}

///|
/// The transport address to contact when the host is an IP address
/// (RFC 8489 §8.1: "this IP address is used directly"); `None` for a name,
/// which must be resolved first.
pub fn StunUri::transport_address(self : StunUri) -> TransportAddress? {
  match self.host {
    HostAddress(ip) => Some(TransportAddress::new(ip, self.port))
    HostName(_) => None
  }
}

///|
/// Why `parse_stun_uri` rejected a URI.
#derive(Eq, Debug)
pub(all) enum StunUriError {
  /// Not `stun:` or `stuns:` (case-insensitive).
  UnknownScheme
  /// Empty host, an unbracketed IPv6 address, an IPvFuture literal, or a
  /// character `reg-name` does not allow — including the `//`, `/`, `?`
  /// and `#` of a hierarchical URI, which STUN URIs are not.
  InvalidHost
  /// Not 0–65535 in decimal.
  InvalidPort
  /// RFC 8489 §8.1: "A 'stuns' URI containing an IP address MUST be
  /// rejected" — its server could not be authenticated.
  StunsWithIpAddress
}

///|
/// Parses a STUN URI (RFC 7064 §3.1: `scheme ":" host [ ":" port ]`, with
/// RFC 3986's `host` and `port`). A dedicated parser, as RFC 7064 requires
/// ("Developers MUST NOT use a generic hierarchical URI parser"). The host
/// name is percent-decoded and lowercased; an empty port means the default.
pub fn parse_stun_uri(text : StringView) -> Result[StunUri, StunUriError] {
  guard text.find(":") is Some(colon) else { return Err(UnknownScheme) }
  let scheme = match text[:colon].to_owned().to_lower() {
    "stun" => Stun
    "stuns" => Stuns
    _ => return Err(UnknownScheme)
  }
  let rest = text[colon + 1:]
  let (host_text, port_text) = if rest.has_prefix("[") {
    guard rest.find("]") is Some(close) else { return Err(InvalidHost) }
    let after = rest[close + 1:]
    if after.length() == 0 {
      (rest[:close + 1], None)
    } else if after.has_prefix(":") {
      (rest[:close + 1], Some(after[1:]))
    } else {
      return Err(InvalidHost)
    }
  } else {
    match rest.find(":") {
      Some(at) => (rest[:at], Some(rest[at + 1:]))
      None => (rest, None)
    }
  }
  let host = match parse_uri_host(host_text) {
    Some(host) => host
    None => return Err(InvalidHost)
  }
  if scheme is Stuns && host is HostAddress(_) {
    return Err(StunsWithIpAddress)
  }
  let default_port : UInt32 = if scheme is Stuns { 5349 } else { 3478 }
  let port = match port_text {
    None => default_port
    Some(digits) if digits.length() == 0 => default_port
    Some(digits) => {
      guard digits.length() <= 5 else { return Err(InvalidPort) }
      let mut value : UInt32 = 0
      for ch in digits {
        guard ch >= '0' && ch <= '9' else { return Err(InvalidPort) }
        value = value * 10 + (ch.to_int() - '0'.to_int()).reinterpret_as_uint()
      }
      value
    }
  }
  match Port::new(port) {
    Ok(port) => Ok({ scheme, host, port, })
    Err(_) => Err(InvalidPort)
  }
}

///|
/// RFC 3986 `host`: `IP-literal` (only bracketed IPv6; IPvFuture is not
/// supported), `IPv4address`, or `reg-name` (unreserved, percent-encoded or
/// sub-delims characters), decoded by `decode_reg_name`. A reg-name that merely looks numeric
/// (`999.1.1.1`) is a name, per RFC 3986's first-match rule.
fn parse_uri_host(text : StringView) -> StunHost? {
  if text.has_prefix("[") {
    guard text.has_suffix("]") && text.length() > 2 else { return None }
    match Ipv6Address::parse(text[1:text.length() - 1]) {
      Some(ipv6) => Some(HostAddress(Ipv6(ipv6)))
      None => None
    }
  } else if Ipv4Address::parse(text) is Some(ipv4) {
    Some(HostAddress(Ipv4(ipv4)))
  } else {
    guard text.length() > 0 && is_reg_name(text) else { return None }
    match decode_reg_name(text) {
      Some(name) => Some(HostName(name))
      None => None
    }
  }
}

///|
/// The name a reg-name stands for: percent-encoded octets decoded (RFC 3986
/// §2.1), the result UTF-8, ASCII letters lowercased (hosts are
/// case-insensitive, §3.2.2). `None` if the octets are not UTF-8.
fn decode_reg_name(text : StringView) -> String? {
  let chars = text.iter().to_array()
  let octets = []
  let mut i = 0
  while i < chars.length() {
    if chars[i] == '%' {
      let high = hex_value(chars[i + 1]).unwrap_or(0)
      let low = hex_value(chars[i + 2]).unwrap_or(0)
      octets.push(((high << 4) | low).to_byte())
      i = i + 3
    } else {
      for byte in @utf8.encode(chars[i].to_string()) {
        octets.push(byte)
      }
      i = i + 1
    }
  }
  let decoded = @utf8.decode(Bytes::from_array(octets[:])) catch {
    _ => return None
  }
  Some(decoded.to_lower())
}

///|
fn is_reg_name(text : StringView) -> Bool {
  let chars = text.iter().to_array()
  let mut i = 0
  while i < chars.length() {
    let ch = chars[i]
    if ch == '%' {
      guard i + 2 < chars.length() &&
        hex_value(chars[i + 1]) is Some(_) &&
        hex_value(chars[i + 2]) is Some(_) else {
        return false
      }
      i = i + 3
      continue
    }
    let unreserved = (ch >= 'a' && ch <= 'z') ||
      (ch >= 'A' && ch <= 'Z') ||
      (ch >= '0' && ch <= '9') ||
      ch == '-' ||
      ch == '.' ||
      ch == '_' ||
      ch == '~'
    let sub_delim = "!$&'()*+,;=".contains_char(ch)
    guard unreserved || sub_delim else { return false }
    i = i + 1
  }
  true
}
