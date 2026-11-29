///|
/// RFC 8489 §9.2: a server that implements this specification prefixes its
/// NONCE with the "nonce cookie" — the fixed string `obMatJos2` followed by
/// the 4-character base64 encoding of a 24-bit STUN Security Features
/// field — so a client can tell which RFC 8489 features it may rely on.
pub let nonce_cookie_prefix : String = "obMatJos2"

///|
/// Length of `nonce_cookie_prefix` plus the four base64 characters.
pub let nonce_cookie_length : Int = 13

///|
/// The 24-bit STUN Security Features field (RFC 8489 §18.1). Bit 0 is the
/// most significant bit of the first byte.
pub struct SecurityFeatures {
  bits : UInt
} derive(Eq, @debug.Debug)

///|
let feature_password_algorithms : UInt = 0x800000U

///|
let feature_username_anonymity : UInt = 0x400000U

///|
pub fn SecurityFeatures::none() -> SecurityFeatures {
  SecurityFeatures::{ bits: 0U }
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
pub fn SecurityFeatures::bits(self : SecurityFeatures) -> UInt {
  self.bits
}

///|
let base64_alphabet : String = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

///|
fn base64_value(c : Char) -> Int? {
  for i in 0..<64 {
    if base64_alphabet[i].unsafe_to_char() == c {
      return Some(i)
    }
  }
  None
}

///|
/// The four base64 characters encoding the 24-bit field (no padding is ever
/// needed for exactly three bytes).
pub fn SecurityFeatures::encode(self : SecurityFeatures) -> String {
  let builder = StringBuilder::new()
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
/// Parses the nonce cookie at the start of a NONCE value. Returns `None`
/// when the nonce does not start with `obMatJos2` followed by four valid
/// base64 characters — i.e. the server predates RFC 8489 (or chose not to
/// advertise features) and the client must behave as RFC 5389.
pub fn parse_nonce_cookie(nonce : WireText) -> SecurityFeatures? {
  let text = try @utf8.decode(nonce.bytes[:]) catch {
    _ => return None
  } noraise {
    value => value
  }
  if text.length() < nonce_cookie_length {
    return None
  }
  if text[0:nonce_cookie_prefix.length()] != nonce_cookie_prefix[:] {
    return None
  }
  let mut bits = 0U
  for i in 0..<4 {
    let c = text[nonce_cookie_prefix.length() + i].unsafe_to_char()
    match base64_value(c) {
      Some(value) => bits = (bits << 6) | value.reinterpret_as_uint()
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
