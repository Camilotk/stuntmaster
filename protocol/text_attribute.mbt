///|
pub struct WireText {
  bytes : Bytes
} derive(Eq, @debug.Debug)

///|
pub(all) enum TextAttribute {
  Username(WireText)
  Realm(WireText)
  Nonce(WireText)
  Software(WireText)
} derive(Eq, @debug.Debug)

///|
pub(all) enum AttributeValueError {
  InvalidTextEncoding
  TextAttributeTooLong
  UnsupportedTextAttribute
  UnsupportedErrorAttribute
  InvalidErrorCode
  InvalidErrorCodeLength
  InvalidUnknownAttributesLength
} derive(Eq, @debug.Debug)

///|
pub fn WireText::from_bytes(
  bytes : Bytes,
) -> Result[WireText, AttributeValueError] {
  if bytes.length() > 763 {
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
pub fn decode_text_attribute(
  frame : AttributeFrame,
) -> Result[TextAttribute, AttributeValueError] {
  let value = match WireText::from_bytes(frame.value.to_owned()) {
    Ok(text) => text
    Err(error) => return Err(error)
  }
  match frame.attribute_type {
    0x0006U => Ok(Username(value))
    0x0014U => Ok(Realm(value))
    0x0015U => Ok(Nonce(value))
    0x8022U => Ok(Software(value))
    _ => Err(UnsupportedTextAttribute)
  }
}

///|
pub fn encode_text_attribute(
  attribute : TextAttribute,
) -> Result[AttributeFrame, EncodeError] {
  let (attribute_type, value) = match attribute {
    Username(text) => (0x0006U, text)
    Realm(text) => (0x0014U, text)
    Nonce(text) => (0x0015U, text)
    Software(text) => (0x8022U, text)
  }
  AttributeFrame::new(attribute_type, value.bytes[:])
}
