///|
#derive(Eq, @debug.Debug)
pub struct WireText {
  bytes : Bytes
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum TextAttribute {
  Username(WireText)
  Realm(WireText)
  Nonce(WireText)
  Software(WireText)
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum AttributeValueError {
  InvalidTextEncoding
  TextAttributeTooLong
  UnsupportedTextAttribute
  UnsupportedErrorAttribute
  InvalidErrorCode
  InvalidErrorCodeLength
  InvalidUnknownAttributesLength
  /// The frame's type is not the attribute this decoder handles.
  UnexpectedAttributeType
  /// USERHASH must be exactly 32 bytes (RFC 8489 §14.4).
  InvalidUserhashLength
  /// PASSWORD-ALGORITHM(S) value shorter than its declared parameters, or
  /// carrying trailing bytes (RFC 8489 §14.11, §14.12).
  InvalidPasswordAlgorithmLength
  /// A password algorithm number or parameter length above 16 bits.
  PasswordAlgorithmOutOfRange
  /// ALTERNATE-DOMAIN is not a DNS name of 1–255 ASCII characters
  /// (RFC 8489 §14.16).
  InvalidAlternateDomain
}

///|
/// RFC 8489 §14.3/§14.8/§14.9/§14.10/§14.14: every text-valued attribute
/// "MUST be able to parse a UTF-8-encoded sequence of 763 or fewer octets".
let max_decoded_text_bytes = 763

///|
/// RFC 8489 §14.3: USERNAME "MUST contain a UTF-8-encoded sequence of fewer
/// than 509 bytes" when sent.
let max_encoded_username_bytes = 508

///|
/// RFC 8489 §14.8/§14.9/§14.10/§14.14: REALM, NONCE, SOFTWARE and the
/// ERROR-CODE reason phrase "MUST be a UTF-8-encoded sequence of fewer than
/// 128 characters".
let max_text_characters = 127

///|
/// Validates UTF-8 and the generic 763-byte parse limit shared by every text
/// attribute. Per-attribute limits (bytes for USERNAME, characters for the
/// others) are applied by the attribute codecs, not here.
pub fn WireText::from_bytes(
  bytes : Bytes,
) -> Result[WireText, AttributeValueError] {
  if bytes.length() > max_decoded_text_bytes {
    return Err(TextAttributeTooLong)
  }
  try @utf8.decode(bytes[:]) catch {
    _ => Err(InvalidTextEncoding)
  } noraise {
    _ => Ok(WireText::{ bytes, })
  }
}

///|
pub fn WireText::bytes(self : WireText) -> Bytes {
  self.bytes
}

///|
/// Number of Unicode scalar values (UTF-8 lead bytes). `bytes` is already
/// known to be valid UTF-8, so continuation bytes are exactly those matching
/// `10xxxxxx`.
pub fn WireText::character_count(self : WireText) -> Int32 {
  let mut count = 0
  for byte in self.bytes {
    if (byte.to_int() & 0xC0) != 0x80 {
      count += 1
    }
  }
  count
}

///|
/// Whether `text` satisfies the "fewer than 128 characters" rule.
fn within_character_limit(text : WireText) -> Bool {
  text.character_count() <= max_text_characters
}

///|
/// Decodes a text attribute. USERNAME, REALM and NONCE feed authentication,
/// so their RFC limits are enforced on receipt as well as on send; SOFTWARE
/// is informational, so a peer's over-long value (up to the 763-byte parse
/// limit) is accepted for interoperability.
pub fn decode_text_attribute(
  frame : AttributeFrame,
) -> Result[TextAttribute, AttributeValueError] {
  let value = match WireText::from_bytes(frame.value.to_owned()) {
    Ok(text) => text
    Err(error) => return Err(error)
  }
  match frame.attribute_type {
    0x0006U => Ok(Username(value))
    0x0014U =>
      if within_character_limit(value) {
        Ok(Realm(value))
      } else {
        Err(TextAttributeTooLong)
      }
    0x0015U =>
      if within_character_limit(value) {
        Ok(Nonce(value))
      } else {
        Err(TextAttributeTooLong)
      }
    0x8022U => Ok(Software(value))
    _ => Err(UnsupportedTextAttribute)
  }
}

///|
/// Encodes a text attribute, enforcing the sender-side RFC 8489 limits:
/// USERNAME fewer than 509 bytes; REALM, NONCE and SOFTWARE fewer than 128
/// characters. Violations surface as `AttributeValueTooLong`.
pub fn encode_text_attribute(
  attribute : TextAttribute,
) -> Result[AttributeFrame, EncodeError] {
  let (attribute_type, value) = match attribute {
    Username(text) => (0x0006U, text)
    Realm(text) => (0x0014U, text)
    Nonce(text) => (0x0015U, text)
    Software(text) => (0x8022U, text)
  }
  let within_limit = if attribute_type == 0x0006U {
    value.bytes.length() <= max_encoded_username_bytes
  } else {
    within_character_limit(value)
  }
  if !within_limit {
    return Err(AttributeValueTooLong)
  }
  AttributeFrame::new(attribute_type, value.bytes[:])
}
