///|
#derive(Eq, @debug.Debug)
pub struct ErrorCode {
  code : UInt32
  reason : WireText
}

///|
#derive(Eq, @debug.Debug)
pub struct UnknownAttributes {
  values : ReadOnlyArray[UInt32]
}

///|
/// Builds an ERROR-CODE for sending. RFC 8489 §14.8: the code is 300–699 and
/// the reason phrase is "fewer than 128 characters". (Decoding is lenient
/// about the phrase length, up to the 763-byte parse limit, because the
/// phrase is informational.)
pub fn ErrorCode::new(
  code : UInt32,
  reason : WireText,
) -> Result[ErrorCode, AttributeValueError] {
  if code < 300U || code > 699U {
    Err(InvalidErrorCode)
  } else if !within_character_limit(reason) {
    Err(TextAttributeTooLong)
  } else {
    Ok(ErrorCode::{ code, reason, })
  }
}

///|
pub fn ErrorCode::code(self : ErrorCode) -> UInt32 {
  self.code
}

///|
/// RFC 8489 §14.8 error codes.
pub let error_try_alternate : UInt32 = 300U

///|
pub let error_bad_request : UInt32 = 400U

///|
pub let error_unauthenticated : UInt32 = 401U

///|
pub let error_unknown_attribute : UInt32 = 420U

///|
pub let error_stale_nonce : UInt32 = 438U

///|
pub let error_server_error : UInt32 = 500U

///|
/// The RFC 8489 §14.8 recommended reason phrase for a standard code, or
/// `None` for codes this specification does not define. Reason phrases are
/// informational only; receivers must act on the numeric code.
pub fn standard_error_reason(code : UInt32) -> String? {
  if code == error_try_alternate {
    Some("Try Alternate")
  } else if code == error_bad_request {
    Some("Bad Request")
  } else if code == error_unauthenticated {
    Some("Unauthenticated")
  } else if code == error_unknown_attribute {
    Some("Unknown Attribute")
  } else if code == error_stale_nonce {
    Some("Stale Nonce")
  } else if code == error_server_error {
    Some("Server Error")
  } else {
    None
  }
}

///|
/// Builds an ERROR-CODE for a standard RFC 8489 code with its recommended
/// reason phrase. Non-standard codes in 300–699 get an empty reason phrase;
/// out-of-range codes fail with `InvalidErrorCode`.
pub fn ErrorCode::standard(
  code : UInt32,
) -> Result[ErrorCode, AttributeValueError] {
  let reason = match standard_error_reason(code) {
    Some(text) => @utf8.encode(text)
    None => b""
  }
  let wire_text = match WireText::from_bytes(reason) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  ErrorCode::new(code, wire_text)
}

///|
pub fn ErrorCode::reason(self : ErrorCode) -> WireText {
  self.reason
}

///|
pub fn decode_error_code(
  frame : AttributeFrame,
) -> Result[ErrorCode, AttributeValueError] {
  if frame.attribute_type != 0x0009U {
    return Err(UnsupportedErrorAttribute)
  }
  if frame.value.length() < 4 {
    return Err(InvalidErrorCodeLength)
  }
  let class = frame.value[2].to_uint() & 0x07U
  let number = frame.value[3].to_uint()
  if class < 3U || class > 6U || number > 99U {
    return Err(InvalidErrorCode)
  }
  let reason = match WireText::from_bytes(frame.value[4:].to_owned()) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  Ok(ErrorCode::{ code: class * 100U + number, reason, })
}

///|
pub fn encode_error_code(
  error_code : ErrorCode,
) -> Result[AttributeFrame, EncodeError] {
  let output = FixedArray::make(4 + error_code.reason.bytes.length(), b'\x00')
  output[2] = (error_code.code / 100U).to_byte()
  output[3] = (error_code.code % 100U).to_byte()
  output.blit_from_bytes(
    4,
    error_code.reason.bytes,
    0,
    error_code.reason.bytes.length(),
  )
  AttributeFrame::new(0x0009U, Bytes::from_array(output)[:])
}

///|
pub fn UnknownAttributes::new(
  values : ArrayView[UInt32],
) -> Result[UnknownAttributes, EncodeError] {
  for value in values {
    if value > 0xFFFFU {
      return Err(AttributeTypeOutOfRange)
    }
  }
  Ok(UnknownAttributes::{ values: ReadOnlyArray::from_array(values), })
}

///|
pub fn UnknownAttributes::values(
  self : UnknownAttributes,
) -> ReadOnlyArray[UInt32] {
  self.values
}

///|
pub fn decode_unknown_attributes(
  frame : AttributeFrame,
) -> Result[UnknownAttributes, AttributeValueError] {
  if frame.attribute_type != 0x000AU {
    return Err(UnsupportedErrorAttribute)
  }
  if frame.value.length() % 2 != 0 {
    return Err(InvalidUnknownAttributesLength)
  }
  let values : Array[UInt32] = []
  for offset = 0; offset < frame.value.length(); offset = offset + 2 {
    match read_u16(frame.value, offset) {
      Ok(value) => values.push(value)
      Err(_) => return Err(InvalidUnknownAttributesLength)
    }
  }
  Ok(UnknownAttributes::{ values: ReadOnlyArray::from_array(values), })
}

///|
pub fn encode_unknown_attributes(
  unknown : UnknownAttributes,
) -> Result[AttributeFrame, EncodeError] {
  let output = FixedArray::make(unknown.values.length() * 2, b'\x00')
  for i = 0; i < unknown.values.length(); i = i + 1 {
    match write_u16(output, i * 2, unknown.values[i]) {
      Ok(_) => ()
      Err(_) => return Err(AttributeTypeOutOfRange)
    }
  }
  AttributeFrame::new(0x000AU, Bytes::from_array(output)[:])
}
