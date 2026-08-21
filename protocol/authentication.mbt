///|
pub(all) enum AuthenticationError {
  InvalidIntegrityLength
  InvalidSha256IntegrityLength
  AuthenticationFailed
  UnsupportedIntegrityAttribute
  InvalidAuthenticationMessage(DecodeError)
  InvalidAuthenticationMessageLength
  AuthenticationMessageTooLarge
  MessageIntegrityAlreadyPresent
  MissingMessageIntegrity
  InvalidSecurityAttributeOrder(SecurityAttributeOrderError)
} derive(Eq, @debug.Debug)

///|
pub struct ShortTermCredential {
  key : Bytes
}

///|
pub struct LongTermCredentialKey {
  bytes : Bytes
}

///|
/// Creates a short-term credential by copying caller-preprocessed password bytes.
pub fn ShortTermCredential::new(password : BytesView) -> ShortTermCredential {
  ShortTermCredential::{ key: password.to_owned() }
}

///|
/// Computes the 20-byte HMAC-SHA1 value for the supplied covered bytes.
pub fn ShortTermCredential::sign(
  self : ShortTermCredential,
  message : BytesView,
) -> Bytes {
  hmac_sha1(self.key[:], message)
}

///|
fn constant_time_equal(left : BytesView, right : BytesView) -> Bool {
  if left.length() != right.length() {
    return false
  }
  let mut difference = 0U
  for i = 0; i < left.length(); i = i + 1 {
    difference = difference | (left[i].to_uint() ^ right[i].to_uint())
  }
  difference == 0U
}

///|
/// Verifies a 20-byte HMAC-SHA1 value without data-dependent byte comparison exits.
pub fn ShortTermCredential::verify(
  self : ShortTermCredential,
  message : BytesView,
  expected : BytesView,
) -> Result[Unit, AuthenticationError] {
  if expected.length() != 20 {
    return Err(InvalidIntegrityLength)
  }
  let actual = self.sign(message)
  if constant_time_equal(actual[:], expected) {
    Ok(())
  } else {
    Err(AuthenticationFailed)
  }
}

///|
/// Derives the legacy MD5 long-term key from caller-preprocessed UTF-8 fields.
///
/// This function does not apply OpaqueString, SASLprep, or password-algorithm negotiation.
pub fn LongTermCredentialKey::from_credentials(
  username : StringView,
  realm : StringView,
  password : StringView,
) -> LongTermCredentialKey {
  let username_bytes = @utf8.encode(username)
  let realm_bytes = @utf8.encode(realm)
  let password_bytes = @utf8.encode(password)
  let output = FixedArray::make(
    username_bytes.length() + realm_bytes.length() + password_bytes.length() + 2,
    b'\x00',
  )
  let realm_offset = username_bytes.length() + 1
  let password_offset = realm_offset + realm_bytes.length() + 1
  output.blit_from_bytes(0, username_bytes, 0, username_bytes.length())
  output[realm_offset - 1] = b':'
  output.blit_from_bytes(realm_offset, realm_bytes, 0, realm_bytes.length())
  output[password_offset - 1] = b':'
  output.blit_from_bytes(
    password_offset,
    password_bytes,
    0,
    password_bytes.length(),
  )
  LongTermCredentialKey::{ bytes: md5_digest(Bytes::from_array(output)[:]) }
}

///|
/// Returns the sensitive 16-byte MD5 key derived from the credential fields.
pub fn LongTermCredentialKey::bytes(self : LongTermCredentialKey) -> BytesView {
  self.bytes[:]
}
