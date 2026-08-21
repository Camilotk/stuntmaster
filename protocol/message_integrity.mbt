///|
pub struct MessageIntegrity {
  bytes : Bytes
} derive(Eq, @debug.Debug)

///|
pub struct MessageIntegritySha256 {
  bytes : Bytes
} derive(Eq, @debug.Debug)

///|
priv enum IntegrityAlgorithm {
  Sha1
  Sha256
}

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
/// Validates and copies a full 32-byte MESSAGE-INTEGRITY-SHA256 value.
pub fn MessageIntegritySha256::from_bytes(
  bytes : BytesView,
) -> Result[MessageIntegritySha256, AuthenticationError] {
  if bytes.length() != 32 {
    Err(InvalidSha256IntegrityLength)
  } else {
    Ok(MessageIntegritySha256::{ bytes: bytes.to_owned() })
  }
}

///|
pub fn MessageIntegritySha256::bytes(
  self : MessageIntegritySha256,
) -> BytesView {
  self.bytes[:]
}

///|
pub fn decode_message_integrity_sha256(
  frame : AttributeFrame,
) -> Result[MessageIntegritySha256, AuthenticationError] {
  if frame.attribute_type != 0x001CU {
    return Err(UnsupportedIntegrityAttribute)
  }
  MessageIntegritySha256::from_bytes(frame.value)
}

///|
pub fn encode_message_integrity_sha256(
  integrity : MessageIntegritySha256,
) -> AttributeFrame {
  AttributeFrame::{ attribute_type: 0x001CU, value: integrity.bytes[:] }
}

///|
fn IntegrityAlgorithm::attribute_type(self : IntegrityAlgorithm) -> UInt {
  match self {
    Sha1 => 0x0008U
    Sha256 => 0x001CU
  }
}

///|
fn IntegrityAlgorithm::digest_length(self : IntegrityAlgorithm) -> Int {
  match self {
    Sha1 => 20
    Sha256 => 32
  }
}

///|
fn IntegrityAlgorithm::digest(
  self : IntegrityAlgorithm,
  key : BytesView,
  message : BytesView,
) -> Bytes {
  match self {
    Sha1 => hmac_sha1(key, message)
    Sha256 => hmac_sha256(key, message)
  }
}

///|
fn IntegrityAlgorithm::length_error(
  self : IntegrityAlgorithm,
) -> AuthenticationError {
  match self {
    Sha1 => InvalidIntegrityLength
    Sha256 => InvalidSha256IntegrityLength
  }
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
fn authentication_order_error(
  error : SecurityAttributeOrderError,
) -> AuthenticationError {
  match error {
    DuplicateMessageIntegrity | DuplicateMessageIntegritySha256 =>
      MessageIntegrityAlreadyPresent
    _ => InvalidSecurityAttributeOrder(error)
  }
}

///|
fn append_integrity_with_key(
  input : BytesView,
  key : BytesView,
  algorithm : IntegrityAlgorithm,
) -> Result[Bytes, AuthenticationError] {
  let body_end = match authentication_body_end(input) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let attributes = match parse_attribute_frames(input[header_size:body_end]) {
    Ok(value) => value
    Err(error) => return Err(InvalidAuthenticationMessage(error))
  }
  match
    validate_appended_security_attribute(
      attributes[:],
      algorithm.attribute_type(),
    ) {
    Ok(_) => ()
    Err(error) => return Err(authentication_order_error(error))
  }
  let body_length = body_end - header_size
  let frame_size = 4 + algorithm.digest_length()
  if body_length > 0xFFFF - frame_size {
    return Err(AuthenticationMessageTooLarge)
  }
  let authenticated = FixedArray::make(body_end, b'\x00')
  authenticated.blit_from_bytesview(0, input)
  match
    write_u16(
      authenticated,
      2,
      (body_length + frame_size).reinterpret_as_uint(),
    ) {
    Ok(_) => ()
    Err(_) => return Err(AuthenticationMessageTooLarge)
  }
  let authenticated = Bytes::from_array(authenticated)
  let integrity = algorithm.digest(key, authenticated[:])
  let output = FixedArray::make(body_end + frame_size, b'\x00')
  output.blit_from_bytes(0, authenticated, 0, authenticated.length())
  match write_u16(output, body_end, algorithm.attribute_type()) {
    Ok(_) => ()
    Err(_) => return Err(AuthenticationMessageTooLarge)
  }
  match
    write_u16(
      output,
      body_end + 2,
      algorithm.digest_length().reinterpret_as_uint(),
    ) {
    Ok(_) => ()
    Err(_) => return Err(AuthenticationMessageTooLarge)
  }
  output.blit_from_bytes(body_end + 4, integrity, 0, integrity.length())
  Ok(Bytes::from_array(output))
}

///|
fn verify_integrity_with_key(
  input : BytesView,
  key : BytesView,
  algorithm : IntegrityAlgorithm,
) -> Result[Unit, AuthenticationError] {
  let body_end = match authentication_body_end(input) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let attributes = match parse_attribute_frames(input[header_size:body_end]) {
    Ok(value) => value
    Err(error) => return Err(InvalidAuthenticationMessage(error))
  }
  match validate_security_attribute_order(attributes[:]) {
    Ok(_) => ()
    Err(error) => return Err(authentication_order_error(error))
  }
  let mut offset = header_size
  let mut integrity_offset = -1
  while offset < body_end {
    let frame = match parse_attribute_frame(input[offset:body_end]) {
      Ok(value) => value
      Err(error) => return Err(InvalidAuthenticationMessage(error))
    }
    let frame_size = 4 + padded_value_length(frame.value.length())
    if frame.attribute_type == algorithm.attribute_type() {
      if integrity_offset >= 0 {
        return Err(MessageIntegrityAlreadyPresent)
      }
      if frame.value.length() != algorithm.digest_length() {
        return Err(algorithm.length_error())
      }
      integrity_offset = offset
    }
    offset += frame_size
  }
  if integrity_offset < 0 {
    return Err(MissingMessageIntegrity)
  }
  let authenticated = FixedArray::make(integrity_offset, b'\x00')
  authenticated.blit_from_bytesview(0, input[0:integrity_offset])
  let adjusted_body_length = integrity_offset -
    header_size +
    4 +
    algorithm.digest_length()
  match
    write_u16(authenticated, 2, adjusted_body_length.reinterpret_as_uint()) {
    Ok(_) => ()
    Err(_) => return Err(InvalidAuthenticationMessageLength)
  }
  let actual = algorithm.digest(key, Bytes::from_array(authenticated)[:])
  let expected = input[integrity_offset + 4:integrity_offset +
    4 +
    algorithm.digest_length()]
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
  append_integrity_with_key(input, self.key[:], Sha1)
}

///|
/// Verifies MESSAGE-INTEGRITY using the short-term password as its HMAC key.
pub fn ShortTermCredential::verify_message_integrity(
  self : ShortTermCredential,
  input : BytesView,
) -> Result[Unit, AuthenticationError] {
  verify_integrity_with_key(input, self.key[:], Sha1)
}

///|
/// Appends MESSAGE-INTEGRITY using a derived long-term credential key.
pub fn LongTermCredentialKey::append_message_integrity(
  self : LongTermCredentialKey,
  input : BytesView,
) -> Result[Bytes, AuthenticationError] {
  append_integrity_with_key(input, self.bytes[:], Sha1)
}

///|
/// Verifies MESSAGE-INTEGRITY using a derived long-term credential key.
pub fn LongTermCredentialKey::verify_message_integrity(
  self : LongTermCredentialKey,
  input : BytesView,
) -> Result[Unit, AuthenticationError] {
  verify_integrity_with_key(input, self.bytes[:], Sha1)
}

///|
/// Appends full-length MESSAGE-INTEGRITY-SHA256 using the short-term password.
pub fn ShortTermCredential::append_message_integrity_sha256(
  self : ShortTermCredential,
  input : BytesView,
) -> Result[Bytes, AuthenticationError] {
  append_integrity_with_key(input, self.key[:], Sha256)
}

///|
/// Verifies full-length MESSAGE-INTEGRITY-SHA256 using the short-term password.
pub fn ShortTermCredential::verify_message_integrity_sha256(
  self : ShortTermCredential,
  input : BytesView,
) -> Result[Unit, AuthenticationError] {
  verify_integrity_with_key(input, self.key[:], Sha256)
}

///|
/// Appends full-length MESSAGE-INTEGRITY-SHA256 using a long-term key.
pub fn LongTermCredentialKey::append_message_integrity_sha256(
  self : LongTermCredentialKey,
  input : BytesView,
) -> Result[Bytes, AuthenticationError] {
  append_integrity_with_key(input, self.bytes[:], Sha256)
}

///|
/// Verifies full-length MESSAGE-INTEGRITY-SHA256 using a long-term key.
pub fn LongTermCredentialKey::verify_message_integrity_sha256(
  self : LongTermCredentialKey,
  input : BytesView,
) -> Result[Unit, AuthenticationError] {
  verify_integrity_with_key(input, self.bytes[:], Sha256)
}
