///|
/// RFC 8489 §9.2: a server that implements this specification prefixes its
/// NONCE with the "nonce cookie" — the fixed string `obMatJos2` followed by
/// the 4-character base64 encoding of a 24-bit STUN Security Features
/// field — so a client can tell which RFC 8489 features it may rely on.
pub let nonce_cookie_prefix : String = "obMatJos2"

///|
/// Length of `nonce_cookie_prefix` plus the four base64 characters.
pub let nonce_cookie_length : Int32 = 13

///|
/// The 24-bit STUN Security Features field (RFC 8489 §18.1). Bit 0 is the
/// most significant bit of the first byte.
#derive(Eq, @debug.Debug)
pub struct SecurityFeatures {
  bits : UInt32
}

///|
let feature_password_algorithms : UInt32 = 0x800000U

///|
let feature_username_anonymity : UInt32 = 0x400000U

///|
pub fn SecurityFeatures::none() -> SecurityFeatures {
  SecurityFeatures::{ bits: 0U, }
}

///|
pub fn SecurityFeatures::new(
  password_algorithms~ : Bool,
  username_anonymity~ : Bool,
) -> SecurityFeatures {
  let mut bits = 0U
  if password_algorithms {
    bits = bits | feature_password_algorithms
  }
  if username_anonymity {
    bits = bits | feature_username_anonymity
  }
  SecurityFeatures::{ bits, }
}

///|
/// Bit 0, "Password algorithms": the server's 401/438 responses include
/// PASSWORD-ALGORITHMS, and the client must echo PASSWORD-ALGORITHM.
pub fn SecurityFeatures::password_algorithms(self : SecurityFeatures) -> Bool {
  (self.bits & feature_password_algorithms) != 0U
}

///|
/// Bit 1, "Username anonymity": the client MUST send USERHASH instead of
/// USERNAME (§9.2.5).
pub fn SecurityFeatures::username_anonymity(self : SecurityFeatures) -> Bool {
  (self.bits & feature_username_anonymity) != 0U
}

///|
/// The raw 24-bit field, including any bits this library does not interpret
/// (bits 2–23 are unassigned in RFC 8489 and are preserved as received).
pub fn SecurityFeatures::bits(self : SecurityFeatures) -> UInt32 {
  self.bits
}

///|
let base64_alphabet : String = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

///|
/// The four base64 characters encoding the 24-bit field (no padding is ever
/// needed for exactly three bytes).
pub fn SecurityFeatures::encode(self : SecurityFeatures) -> String {
  let builder = StringBuilder()
  for shift in [18, 12, 6, 0] {
    let index = ((self.bits >> shift) & 0x3FU).reinterpret_as_int()
    builder.write_char(base64_alphabet[index].unsafe_to_char())
  }
  builder.to_string()
}

///|
/// The complete nonce cookie: `obMatJos2` + encoded features.
pub fn SecurityFeatures::nonce_cookie(self : SecurityFeatures) -> String {
  nonce_cookie_prefix + self.encode()
}

///|
/// The base64 (RFC 4648 §4) value of one ASCII byte, or `None`.
fn base64_byte_value(byte : Byte) -> UInt32? {
  let b = byte.to_uint()
  if b >= 0x41U && b <= 0x5AU {
    Some(b - 0x41U) // 'A'..'Z'
  } else if b >= 0x61U && b <= 0x7AU {
    Some(b - 0x61U + 26U) // 'a'..'z'
  } else if b >= 0x30U && b <= 0x39U {
    Some(b - 0x30U + 52U) // '0'..'9'
  } else if b == 0x2BU {
    Some(62U) // '+'
  } else if b == 0x2FU {
    Some(63U) // '/'
  } else {
    None
  }
}

///|
/// Parses the nonce cookie at the start of a NONCE value. Returns `None`
/// when the nonce does not start with `obMatJos2` followed by four valid
/// base64 characters — i.e. the server predates RFC 8489 (or chose not to
/// advertise features) and the client must behave as RFC 5389.
///
/// The NONCE comes from the network, so this works on its UTF-8 bytes: the
/// cookie is pure ASCII, and a byte comparison cannot split a multi-byte
/// character the way slicing the decoded text by UTF-16 index could.
pub fn parse_nonce_cookie(nonce : WireText) -> SecurityFeatures? {
  let bytes = nonce.bytes
  let prefix_length = nonce_cookie_prefix.length()
  if bytes.length() < nonce_cookie_length {
    return None
  }
  for i in 0..<prefix_length {
    if bytes[i].to_int() != nonce_cookie_prefix[i].to_int() {
      return None
    }
  }
  let mut bits = 0U
  for i in 0..<4 {
    match base64_byte_value(bytes[prefix_length + i]) {
      Some(value) => bits = (bits << 6) | value
      None => return None
    }
  }
  Some(SecurityFeatures::{ bits, })
}

///|
/// Builds a NONCE value `cookie + suffix`, where `suffix` is the server's
/// unpredictable per-client material. Fails if the result would violate the
/// NONCE limits (fewer than 128 characters, ≤ 763 bytes).
pub fn build_nonce_with_cookie(
  features : SecurityFeatures,
  suffix : StringView,
) -> Result[WireText, AttributeValueError] {
  let text = match
    WireText::from_bytes(
      @utf8.encode(features.nonce_cookie() + suffix.to_owned()),
    ) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  if text.character_count() > 127 {
    return Err(TextAttributeTooLong)
  }
  Ok(text)
}
