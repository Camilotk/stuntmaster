///|
#derive(Eq, @debug.Debug)
pub(all) enum FingerprintError {
  InvalidFingerprintLength
  UnsupportedFingerprintAttribute
  InvalidFingerprintMessage(DecodeError)
  InvalidFingerprintMessageLength
  FingerprintMessageTooLarge
  FingerprintAlreadyPresent
  MissingFingerprint
  FingerprintNotLast
  FingerprintMismatch
  InvalidSecurityAttributeOrder(SecurityAttributeOrderError)
}

///|
#derive(Eq, @debug.Debug)
pub struct Fingerprint {
  value : UInt32
}

///|
pub fn Fingerprint::from_bytes(
  bytes : BytesView,
) -> Result[Fingerprint, FingerprintError] {
  if bytes.length() != 4 {
    return Err(InvalidFingerprintLength)
  }
  match read_u32(bytes, 0) {
    Ok(value) => Ok(Fingerprint::{ value, })
    Err(_) => Err(InvalidFingerprintLength)
  }
}

///|
pub fn Fingerprint::value(self : Fingerprint) -> UInt32 {
  self.value
}

///|
pub fn decode_fingerprint(
  frame : AttributeFrame,
) -> Result[Fingerprint, FingerprintError] {
  if frame.attribute_type != 0x8028U {
    return Err(UnsupportedFingerprintAttribute)
  }
  Fingerprint::from_bytes(frame.value)
}

///|
pub fn encode_fingerprint(fingerprint : Fingerprint) -> AttributeFrame {
  let bytes = FixedArray::make(4, b'\x00')
  bytes[0] = (fingerprint.value >> 24).to_byte()
  bytes[1] = (fingerprint.value >> 16).to_byte()
  bytes[2] = (fingerprint.value >> 8).to_byte()
  bytes[3] = fingerprint.value.to_byte()
  AttributeFrame::{
    attribute_type: 0x8028U,
    value: Bytes::from_array(bytes)[:],
  }
}

///|
fn fingerprint_body_end(input : BytesView) -> Result[Int32, FingerprintError] {
  let header = match decode_header(input) {
    Ok(value) => value
    Err(error) => return Err(InvalidFingerprintMessage(error))
  }
  let body_end = header_size + header.body_length
  if input.length() != body_end {
    Err(InvalidFingerprintMessageLength)
  } else {
    Ok(body_end)
  }
}

///|
fn fingerprint_checksum(input : Bytes) -> UInt32 {
  let checksum = @crc32.crc32(input)
  (
    (checksum[0].to_uint() << 24) |
    (checksum[1].to_uint() << 16) |
    (checksum[2].to_uint() << 8) |
    checksum[3].to_uint()
  ) ^
  0x5354554EU
}

///|
fn fingerprint_order_error(
  error : SecurityAttributeOrderError,
) -> FingerprintError {
  match error {
    DuplicateFingerprint => FingerprintAlreadyPresent
    FingerprintNotFinal => FingerprintNotLast
    _ => InvalidSecurityAttributeOrder(error)
  }
}

///|
/// Appends a final FINGERPRINT attribute and adjusts the message length.
pub fn append_fingerprint(input : BytesView) -> Result[Bytes, FingerprintError] {
  let body_end = match fingerprint_body_end(input) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let attributes = match parse_attribute_frames(input[header_size:body_end]) {
    Ok(value) => value
    Err(error) => return Err(InvalidFingerprintMessage(error))
  }
  match validate_appended_security_attribute(attributes[:], 0x8028U) {
    Ok(_) => ()
    Err(error) => return Err(fingerprint_order_error(error))
  }
  let body_length = body_end - header_size
  if body_length > 0xFFFF - 8 {
    return Err(FingerprintMessageTooLarge)
  }
  let covered = FixedArray::make(body_end, b'\x00')
  covered.blit_from_bytesview(0, input)
  match write_u16(covered, 2, (body_length + 8).reinterpret_as_uint()) {
    Ok(_) => ()
    Err(_) => return Err(FingerprintMessageTooLarge)
  }
  let covered = Bytes::from_array(covered)
  let fingerprint = fingerprint_checksum(covered)
  let output = FixedArray::make(body_end + 8, b'\x00')
  output.blit_from_bytes(0, covered, 0, covered.length())
  match write_u16(output, body_end, 0x8028U) {
    Ok(_) => ()
    Err(_) => return Err(FingerprintMessageTooLarge)
  }
  match write_u16(output, body_end + 2, 4U) {
    Ok(_) => ()
    Err(_) => return Err(FingerprintMessageTooLarge)
  }
  match write_u32(output, body_end + 4, fingerprint) {
    Ok(_) => ()
    Err(_) => return Err(FingerprintMessageTooLarge)
  }
  Ok(Bytes::from_array(output))
}

///|
/// Verifies the final FINGERPRINT attribute over all preceding message bytes.
pub fn verify_fingerprint(input : BytesView) -> Result[Unit, FingerprintError] {
  let body_end = match fingerprint_body_end(input) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let attributes = match parse_attribute_frames(input[header_size:body_end]) {
    Ok(value) => value
    Err(error) => return Err(InvalidFingerprintMessage(error))
  }
  match validate_security_attribute_order(attributes[:]) {
    Ok(_) => ()
    Err(error) => return Err(fingerprint_order_error(error))
  }
  let mut offset = header_size
  let mut fingerprint_offset = -1
  while offset < body_end {
    let frame = match parse_attribute_frame(input[offset:body_end]) {
      Ok(value) => value
      Err(error) => return Err(InvalidFingerprintMessage(error))
    }
    let frame_size = 4 + padded_value_length(frame.value.length())
    if frame.attribute_type == 0x8028U {
      if fingerprint_offset >= 0 {
        return Err(FingerprintAlreadyPresent)
      }
      match decode_fingerprint(frame) {
        Ok(_) => ()
        Err(error) => return Err(error)
      }
      if offset + frame_size != body_end {
        return Err(FingerprintNotLast)
      }
      fingerprint_offset = offset
    }
    offset += frame_size
  }
  if fingerprint_offset < 0 {
    return Err(MissingFingerprint)
  }
  let actual = fingerprint_checksum(input[0:fingerprint_offset].to_owned())
  let expected = match read_u32(input, fingerprint_offset + 4) {
    Ok(value) => value
    Err(_) => return Err(InvalidFingerprintLength)
  }
  if actual == expected {
    Ok(())
  } else {
    Err(FingerprintMismatch)
  }
}
