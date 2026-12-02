///|
/// ALTERNATE-DOMAIN (RFC 8489 §14.16): the domain name a client must use
/// to validate the ALTERNATE-SERVER's certificate on a (D)TLS redirect. "It
/// MUST be a valid DNS name [RFC1123] (including A-labels [RFC5890]) of 255
/// or fewer ASCII characters."
#derive(Eq, @debug.Debug)
pub struct AlternateDomain {
  name : Bytes
}

///|
pub let max_alternate_domain_length : Int32 = 255

///|
fn is_dns_label_byte(byte : Byte) -> Bool {
  let c = byte.to_int()
  (c >= 0x30 && c <= 0x39) || // 0-9
  (c >= 0x41 && c <= 0x5A) || // A-Z
  (c >= 0x61 && c <= 0x7A) || // a-z
  c == 0x2D // '-'
}

///|
/// Syntactic RFC 1123 hostname check over ASCII bytes: 1–255 characters,
/// dot-separated labels of 1–63 characters drawn from letters, digits and
/// hyphen, no label starting or ending with a hyphen, and at most one
/// trailing dot. A-labels (`xn--...`) pass as ordinary labels; U-labels do
/// not, since the attribute is ASCII-only.
fn validate_dns_name(name : BytesView) -> Bool {
  if name.length() == 0 || name.length() > max_alternate_domain_length {
    return false
  }
  // One trailing dot (fully-qualified form) is allowed; strip it.
  let body = if name.length() > 1 && name[name.length() - 1] == b'.' {
    name[0:name.length() - 1]
  } else {
    name
  }
  let mut label_start = 0
  for i in 0..<=body.length() {
    if i == body.length() || body[i] == b'.' {
      let label_length = i - label_start
      if label_length == 0 || label_length > 63 {
        return false
      }
      if body[label_start] == b'-' || body[i - 1] == b'-' {
        return false
      }
      label_start = i + 1
    } else if !is_dns_label_byte(body[i]) {
      return false
    }
  }
  true
}

///|
pub fn AlternateDomain::new(
  name : StringView,
) -> Result[AlternateDomain, AttributeValueError] {
  let bytes = @utf8.encode(name)
  if !validate_dns_name(bytes[:]) {
    Err(InvalidAlternateDomain)
  } else {
    Ok(AlternateDomain::{ name: bytes, })
  }
}

///|
/// The domain as a string; always pure ASCII.
pub fn AlternateDomain::name(self : AlternateDomain) -> String {
  try @utf8.decode(self.name[:]) catch {
    _ => ""
  } noraise {
    value => value
  }
}

///|
pub fn decode_alternate_domain(
  frame : AttributeFrame,
) -> Result[AlternateDomain, AttributeValueError] {
  if frame.attribute_type != attribute_alternate_domain {
    return Err(UnexpectedAttributeType)
  }
  if !validate_dns_name(frame.value) {
    return Err(InvalidAlternateDomain)
  }
  Ok(AlternateDomain::{ name: frame.value.to_owned(), })
}

///|
pub fn encode_alternate_domain(domain : AlternateDomain) -> AttributeFrame {
  AttributeFrame::{
    attribute_type: attribute_alternate_domain,
    value: domain.name[:],
  }
}
