///|
#derive(Eq, @debug.Debug)
pub struct MessageIntegrity {
  bytes : Bytes
}

///|
#derive(Eq, @debug.Debug)
pub struct MessageIntegritySha256 {
  bytes : Bytes
}

///|
priv enum IntegrityAlgorithm {
  HmacSha1
  HmacSha256
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum VerifiedIntegrityAlgorithm {
  LegacySha1
  Sha256
}

///|
#derive(Eq, @debug.Debug)
pub struct VerifiedMessageIntegrity {
  algorithm : VerifiedIntegrityAlgorithm
  authenticated_attribute_count : Int32
}

///|
pub fn VerifiedMessageIntegrity::algorithm(
  self : VerifiedMessageIntegrity,
) -> VerifiedIntegrityAlgorithm {
  self.algorithm
}

///|
/// Returns the number of attributes preceding the verified integrity attribute.
///
/// Attributes at or after this boundary are not authenticated by the selected HMAC.
pub fn VerifiedMessageIntegrity::authenticated_attribute_count(
  self : VerifiedMessageIntegrity,
) -> Int32 {
  self.authenticated_attribute_count
}

///|
/// Validates and copies a 20-byte MESSAGE-INTEGRITY value.
pub fn MessageIntegrity::from_bytes(
  bytes : BytesView,
) -> Result[MessageIntegrity, AuthenticationError] {
  if bytes.length() != 20 {
    Err(InvalidIntegrityLength)
  } else {
    Ok(MessageIntegrity::{ bytes: bytes.to_owned(), })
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
  AttributeFrame::{ attribute_type: 0x0008U, value: integrity.bytes[:], }
}

///|
/// Whether `length` is a legal wire length for this algorithm's value.
/// RFC 8489 §14.5: MESSAGE-INTEGRITY is always 20 bytes. §14.6:
/// MESSAGE-INTEGRITY-SHA256 "will be at most 32 bytes, but it MUST be at
/// least 16 bytes and MUST be a multiple of 4 bytes" — a truncated value
/// is the leading bytes of the full HMAC.
fn IntegrityAlgorithm::accepts_value_length(
  self : IntegrityAlgorithm,
  length : Int32,
) -> Bool {
  match self {
    HmacSha1 => length == 20
    HmacSha256 => length >= 16 && length <= 32 && length % 4 == 0
  }
}

///|
/// Validates and copies a MESSAGE-INTEGRITY-SHA256 value: 16 to 32 bytes in
/// multiples of 4 (RFC 8489 §14.6). Values shorter than 32 bytes are
/// usage-specific truncations of the full HMAC; this library always *emits*
/// the full 32 bytes.
pub fn MessageIntegritySha256::from_bytes(
  bytes : BytesView,
) -> Result[MessageIntegritySha256, AuthenticationError] {
  if !HmacSha256.accepts_value_length(bytes.length()) {
    Err(InvalidSha256IntegrityLength)
  } else {
    Ok(MessageIntegritySha256::{ bytes: bytes.to_owned(), })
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
  AttributeFrame::{ attribute_type: 0x001CU, value: integrity.bytes[:], }
}

///|
fn IntegrityAlgorithm::attribute_type(self : IntegrityAlgorithm) -> UInt32 {
  match self {
    HmacSha1 => 0x0008U
    HmacSha256 => 0x001CU
  }
}

///|
fn IntegrityAlgorithm::digest_length(self : IntegrityAlgorithm) -> Int32 {
  match self {
    HmacSha1 => 20
    HmacSha256 => 32
  }
}

///|
fn IntegrityAlgorithm::digest(
  self : IntegrityAlgorithm,
  key : BytesView,
  message : BytesView,
) -> Bytes {
  match self {
    HmacSha1 => hmac_sha1(key, message)
    HmacSha256 => hmac_sha256(key, message)
  }
}

///|
fn IntegrityAlgorithm::length_error(
  self : IntegrityAlgorithm,
) -> AuthenticationError {
  match self {
    HmacSha1 => InvalidIntegrityLength
    HmacSha256 => InvalidSha256IntegrityLength
  }
}

///|
fn authentication_body_end(
  input : BytesView,
) -> Result[Int32, AuthenticationError] {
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
/// RFC 8489 §14.6: a MESSAGE-INTEGRITY-SHA256 value "must be the full 32
/// bytes unless the STUN Usage explicitly specifies that truncation is
/// allowed", and never shorter than 16. The caller's minimum is clamped to
/// 16..32 and rounded up to a multiple of 4.
fn effective_minimum_sha256_length(requested : Int32) -> Int32 {
  let clamped = if requested < 16 {
    16
  } else if requested > 32 {
    32
  } else {
    requested
  }
  (clamped + 3) / 4 * 4
}

///|
fn verify_integrity_with_key(
  input : BytesView,
  key : BytesView,
  algorithm : IntegrityAlgorithm,
  minimum_sha256_length : Int32,
) -> Result[Int32, AuthenticationError] {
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
  let mut integrity_length = 0
  let mut attribute_count = 0
  let mut authenticated_attribute_count = -1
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
      if !algorithm.accepts_value_length(frame.value.length()) {
        return Err(algorithm.length_error())
      }
      // RFC 8489 §14.6: truncation only where the usage allows it.
      if algorithm is HmacSha256 &&
        frame.value.length() <
        effective_minimum_sha256_length(minimum_sha256_length) {
        return Err(InvalidSha256IntegrityLength)
      }
      integrity_offset = offset
      integrity_length = frame.value.length()
      authenticated_attribute_count = attribute_count
    }
    offset += frame_size
    attribute_count += 1
  }
  if integrity_offset < 0 {
    return Err(MissingMessageIntegrity)
  }
  // RFC 8489 §14.5/§14.6: the HMAC covers the message up to the integrity
  // attribute, with the header length rewritten to end at that attribute —
  // using the attribute's *actual* (possibly truncated) size.
  let authenticated = FixedArray::make(integrity_offset, b'\x00')
  authenticated.blit_from_bytesview(0, input[0:integrity_offset])
  let adjusted_body_length = integrity_offset -
    header_size +
    4 +
    integrity_length
  match
    write_u16(authenticated, 2, adjusted_body_length.reinterpret_as_uint()) {
    Ok(_) => ()
    Err(_) => return Err(InvalidAuthenticationMessageLength)
  }
  let actual = algorithm.digest(key, Bytes::from_array(authenticated)[:])
  let expected = input[integrity_offset + 4:integrity_offset +
    4 +
    integrity_length]
  if constant_time_equal(actual[0:integrity_length], expected) {
    Ok(authenticated_attribute_count)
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
  append_integrity_with_key(input, self.key[:], HmacSha1)
}

///|
/// Verifies only legacy MESSAGE-INTEGRITY and does not authenticate later attributes.
///
/// Prefer `verify_preferred_message_integrity` when either integrity algorithm may appear.
pub fn ShortTermCredential::verify_message_integrity(
  self : ShortTermCredential,
  input : BytesView,
) -> Result[Unit, AuthenticationError] {
  match verify_integrity_with_key(input, self.key[:], HmacSha1, 32) {
    Ok(_) => Ok(())
    Err(error) => Err(error)
  }
}

///|
/// Appends MESSAGE-INTEGRITY using a derived long-term credential key.
pub fn LongTermCredentialKey::append_message_integrity(
  self : LongTermCredentialKey,
  input : BytesView,
) -> Result[Bytes, AuthenticationError] {
  append_integrity_with_key(input, self.bytes[:], HmacSha1)
}

///|
/// Verifies only legacy MESSAGE-INTEGRITY and does not authenticate later attributes.
///
/// Prefer `verify_preferred_message_integrity` when either integrity algorithm may appear.
pub fn LongTermCredentialKey::verify_message_integrity(
  self : LongTermCredentialKey,
  input : BytesView,
) -> Result[Unit, AuthenticationError] {
  match verify_integrity_with_key(input, self.bytes[:], HmacSha1, 32) {
    Ok(_) => Ok(())
    Err(error) => Err(error)
  }
}

///|
/// Appends full-length MESSAGE-INTEGRITY-SHA256 using the short-term password.
pub fn ShortTermCredential::append_message_integrity_sha256(
  self : ShortTermCredential,
  input : BytesView,
) -> Result[Bytes, AuthenticationError] {
  append_integrity_with_key(input, self.key[:], HmacSha256)
}

///|
/// Verifies MESSAGE-INTEGRITY-SHA256; later attributes remain unauthenticated.
///
/// The value must be the full 32 bytes unless `minimum_sha256_length` allows
/// a truncated one (16–28, multiple of 4) — RFC 8489 §14.6 permits truncation
/// only when the usage says so. The minimum is clamped to 16..32.
pub fn ShortTermCredential::verify_message_integrity_sha256(
  self : ShortTermCredential,
  input : BytesView,
  minimum_sha256_length~ : Int32 = 32,
) -> Result[Unit, AuthenticationError] {
  match
    verify_integrity_with_key(
      input,
      self.key[:],
      HmacSha256,
      minimum_sha256_length,
    ) {
    Ok(_) => Ok(())
    Err(error) => Err(error)
  }
}

///|
/// Appends full-length MESSAGE-INTEGRITY-SHA256 using a long-term key.
pub fn LongTermCredentialKey::append_message_integrity_sha256(
  self : LongTermCredentialKey,
  input : BytesView,
) -> Result[Bytes, AuthenticationError] {
  append_integrity_with_key(input, self.bytes[:], HmacSha256)
}

///|
/// Verifies MESSAGE-INTEGRITY-SHA256; later attributes remain unauthenticated.
///
/// The value must be the full 32 bytes unless `minimum_sha256_length` allows
/// a truncated one (16–28, multiple of 4) — RFC 8489 §14.6 permits truncation
/// only when the usage says so. The minimum is clamped to 16..32.
pub fn LongTermCredentialKey::verify_message_integrity_sha256(
  self : LongTermCredentialKey,
  input : BytesView,
  minimum_sha256_length~ : Int32 = 32,
) -> Result[Unit, AuthenticationError] {
  match
    verify_integrity_with_key(
      input,
      self.bytes[:],
      HmacSha256,
      minimum_sha256_length,
    ) {
    Ok(_) => Ok(())
    Err(error) => Err(error)
  }
}

///|
fn verify_preferred_integrity_with_key(
  input : BytesView,
  key : BytesView,
  minimum_sha256_length : Int32,
) -> Result[VerifiedMessageIntegrity, AuthenticationError] {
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
  let mut has_sha1 = false
  let mut has_sha256 = false
  for attribute in attributes {
    if attribute.attribute_type == 0x001CU {
      has_sha256 = true
    } else if attribute.attribute_type == 0x0008U {
      has_sha1 = true
    }
  }
  let (algorithm, verified_algorithm) = if has_sha256 {
    (HmacSha256, Sha256)
  } else if has_sha1 {
    (HmacSha1, LegacySha1)
  } else {
    return Err(MissingMessageIntegrity)
  }
  let authenticated_attribute_count = match
    verify_integrity_with_key(input, key, algorithm, minimum_sha256_length) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  Ok(VerifiedMessageIntegrity::{
    algorithm: verified_algorithm,
    authenticated_attribute_count,
  })
}

///|
/// Verifies SHA-256 when present, otherwise legacy SHA-1, and reports the authenticated boundary.
///
/// A present invalid SHA-256 attribute is never downgraded to SHA-1.
/// `minimum_sha256_length` (default 32, the full value) is the shortest
/// MESSAGE-INTEGRITY-SHA256 accepted; pass 16–28 only where the usage
/// allows truncation (RFC 8489 §14.6). It is clamped to 16..32.
pub fn ShortTermCredential::verify_preferred_message_integrity(
  self : ShortTermCredential,
  input : BytesView,
  minimum_sha256_length~ : Int32 = 32,
) -> Result[VerifiedMessageIntegrity, AuthenticationError] {
  verify_preferred_integrity_with_key(input, self.key[:], minimum_sha256_length)
}

///|
/// Verifies SHA-256 when present, otherwise legacy SHA-1, and reports the authenticated boundary.
///
/// A present invalid SHA-256 attribute is never downgraded to SHA-1.
/// `minimum_sha256_length` (default 32, the full value) is the shortest
/// MESSAGE-INTEGRITY-SHA256 accepted; pass 16–28 only where the usage
/// allows truncation (RFC 8489 §14.6). It is clamped to 16..32.
pub fn LongTermCredentialKey::verify_preferred_message_integrity(
  self : LongTermCredentialKey,
  input : BytesView,
  minimum_sha256_length~ : Int32 = 32,
) -> Result[VerifiedMessageIntegrity, AuthenticationError] {
  verify_preferred_integrity_with_key(
    input,
    self.bytes[:],
    minimum_sha256_length,
  )
}
