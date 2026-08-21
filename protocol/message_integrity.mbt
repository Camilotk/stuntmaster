///|
pub struct MessageIntegrity {
  bytes : Bytes
} derive(Eq, @debug.Debug)

///|
/// Validates and copies a 20-byte MESSAGE-INTEGRITY value.
pub fn MessageIntegrity::from_bytes(
  bytes : BytesView,
) -> Result[MessageIntegrity, AuthenticationError] {
  if bytes.length() != 20 {
    Err(InvalidIntegrityLength)
  } else {
    Ok(MessageIntegrity::{ bytes: bytes.to_owned() })
  }
}

///|
pub fn MessageIntegrity::bytes(self : MessageIntegrity) -> BytesView {
  self.bytes[:]
}

///|
pub fn decode_message_integrity(
  frame : AttributeFrame,
) -> Result[MessageIntegrity, AuthenticationError] {
  if frame.attribute_type != 0x0008U {
    return Err(UnsupportedIntegrityAttribute)
  }
  MessageIntegrity::from_bytes(frame.value)
}

///|
pub fn encode_message_integrity(integrity : MessageIntegrity) -> AttributeFrame {
  AttributeFrame::{ attribute_type: 0x0008U, value: integrity.bytes[:] }
}

///|
fn authentication_body_end(
  input : BytesView,
) -> Result[Int, AuthenticationError] {
  let header = match decode_header(input) {
    Ok(value) => value
    Err(error) => return Err(InvalidAuthenticationMessage(error))
  }
  let body_end = header_size + header.body_length
  if input.length() != body_end {
    Err(InvalidAuthenticationMessageLength)
  } else {
    Ok(body_end)
  }
}

///|
fn append_message_integrity_with_key(
  input : BytesView,
  key : BytesView,
) -> Result[Bytes, AuthenticationError] {
  let body_end = match authentication_body_end(input) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let attributes = match parse_attribute_frames(input[header_size:body_end]) {
    Ok(value) => value
    Err(error) => return Err(InvalidAuthenticationMessage(error))
  }
  for attribute in attributes {
    if attribute.attribute_type == 0x0008U {
      return Err(MessageIntegrityAlreadyPresent)
    }
  }
  let body_length = body_end - header_size
  if body_length > 0xFFFF - 24 {
    return Err(AuthenticationMessageTooLarge)
  }
  let authenticated = FixedArray::make(body_end, b'\x00')
  authenticated.blit_from_bytesview(0, input)
  match write_u16(authenticated, 2, (body_length + 24).reinterpret_as_uint()) {
    Ok(_) => ()
    Err(_) => return Err(AuthenticationMessageTooLarge)
  }
  let authenticated = Bytes::from_array(authenticated)
  let integrity = hmac_sha1(key, authenticated[:])
  let output = FixedArray::make(body_end + 24, b'\x00')
  output.blit_from_bytes(0, authenticated, 0, authenticated.length())
  match write_u16(output, body_end, 0x0008U) {
    Ok(_) => ()
    Err(_) => return Err(AuthenticationMessageTooLarge)
  }
  match write_u16(output, body_end + 2, 20U) {
    Ok(_) => ()
    Err(_) => return Err(AuthenticationMessageTooLarge)
  }
  output.blit_from_bytes(body_end + 4, integrity, 0, integrity.length())
  Ok(Bytes::from_array(output))
}

///|
fn verify_message_integrity_with_key(
  input : BytesView,
  key : BytesView,
) -> Result[Unit, AuthenticationError] {
  let body_end = match authentication_body_end(input) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let mut offset = header_size
  let mut integrity_offset = -1
  while offset < body_end {
    let frame = match parse_attribute_frame(input[offset:body_end]) {
      Ok(value) => value
      Err(error) => return Err(InvalidAuthenticationMessage(error))
    }
    let frame_size = 4 + padded_value_length(frame.value.length())
    if frame.attribute_type == 0x0008U {
      if integrity_offset >= 0 {
        return Err(MessageIntegrityAlreadyPresent)
      }
      match decode_message_integrity(frame) {
        Ok(_) => integrity_offset = offset
        Err(error) => return Err(error)
      }
    }
    offset += frame_size
  }
  if integrity_offset < 0 {
    return Err(MissingMessageIntegrity)
  }
  let authenticated = FixedArray::make(integrity_offset, b'\x00')
  authenticated.blit_from_bytesview(0, input[0:integrity_offset])
  let adjusted_body_length = integrity_offset - header_size + 24
  match
    write_u16(authenticated, 2, adjusted_body_length.reinterpret_as_uint()) {
    Ok(_) => ()
    Err(_) => return Err(InvalidAuthenticationMessageLength)
  }
  let actual = hmac_sha1(key, Bytes::from_array(authenticated)[:])
  let expected = input[integrity_offset + 4:integrity_offset + 24]
  if constant_time_equal(actual[:], expected) {
    Ok(())
  } else {
    Err(AuthenticationFailed)
  }
}

///|
/// Appends MESSAGE-INTEGRITY using the short-term password as its HMAC key.
pub fn ShortTermCredential::append_message_integrity(
  self : ShortTermCredential,
  input : BytesView,
) -> Result[Bytes, AuthenticationError] {
  append_message_integrity_with_key(input, self.key[:])
}

///|
/// Verifies MESSAGE-INTEGRITY using the short-term password as its HMAC key.
pub fn ShortTermCredential::verify_message_integrity(
  self : ShortTermCredential,
  input : BytesView,
) -> Result[Unit, AuthenticationError] {
  verify_message_integrity_with_key(input, self.key[:])
}

///|
/// Appends MESSAGE-INTEGRITY using a derived long-term credential key.
pub fn LongTermCredentialKey::append_message_integrity(
  self : LongTermCredentialKey,
  input : BytesView,
) -> Result[Bytes, AuthenticationError] {
  append_message_integrity_with_key(input, self.bytes[:])
}

///|
/// Verifies MESSAGE-INTEGRITY using a derived long-term credential key.
pub fn LongTermCredentialKey::verify_message_integrity(
  self : LongTermCredentialKey,
  input : BytesView,
) -> Result[Unit, AuthenticationError] {
  verify_message_integrity_with_key(input, self.bytes[:])
}
