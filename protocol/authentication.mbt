///|
#derive(Eq, @debug.Debug)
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
  UnsupportedPasswordAlgorithm(UInt32)
  CredentialPreparationFailed(PrecisError)
}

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
  ShortTermCredential::{ key: password.to_owned(), }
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
/// Compares two byte strings in time that depends only on their lengths,
/// for checking MACs without leaking how many leading bytes matched.
pub fn constant_time_equal(left : BytesView, right : BytesView) -> Bool {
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
/// RFC 8489 §9.2.2 hashes the username and realm "with any quotes and
/// trailing nulls removed" and the password "with any trailing nulls
/// removed" (a legacy of SIP digest, where the realm arrives as a quoted
/// string). "Quotes" is read as the quoting: one surrounding pair of
/// double quotes (U+0022) is removed when `remove_quotes`; a quote inside
/// the value is part of it, as peers that hash values unchanged see it.
/// Trailing NULs (U+0000) always go. Idempotent for unquoted values.
fn strip_credential_field(field : StringView, remove_quotes~ : Bool) -> String {
  let chars = field.iter().to_array()
  while chars.last() is Some('\u{0}') {
    let _ = chars.pop()
  }
  if remove_quotes &&
    chars.length() >= 2 &&
    chars[0] == '"' &&
    chars[chars.length() - 1] == '"' {
    String::from_array(chars[1:chars.length() - 1])
  } else {
    String::from_array(chars)
  }
}

///|
/// Serialises `username ":" realm ":" password` as UTF-8, the input every
/// long-term key derivation hashes (RFC 8489 §9.2.2), after removing the
/// quotes and trailing nulls the RFC excludes from it.
fn long_term_key_input(
  username : StringView,
  realm : StringView,
  password : StringView,
) -> Bytes {
  let username_bytes = @utf8.encode(
    strip_credential_field(username, remove_quotes=true),
  )
  let realm_bytes = @utf8.encode(
    strip_credential_field(realm, remove_quotes=true),
  )
  let password_bytes = @utf8.encode(
    strip_credential_field(password, remove_quotes=false),
  )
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
  Bytes::from_array(output)
}

///|
/// Derives the legacy MD5 long-term key from caller-preprocessed UTF-8 fields.
///
/// This function does not apply OpaqueString, SASLprep, or password-algorithm
/// negotiation (it does drop the quotes and trailing nulls RFC 8489 §9.2.2
/// excludes from the key, as every constructor does); it is equivalent to `from_credentials_with_algorithm` with
/// `PasswordAlgorithm::md5()`.
pub fn LongTermCredentialKey::from_credentials(
  username : StringView,
  realm : StringView,
  password : StringView,
) -> LongTermCredentialKey {
  LongTermCredentialKey::{
    bytes: md5_digest(long_term_key_input(username, realm, password)[:]),
  }
}

///|
/// Derives the long-term key selected by a PASSWORD-ALGORITHM (RFC 8489
/// §9.2.2): `key = H(username ":" realm ":" password)` where H is MD5
/// (16-byte key) or SHA-256 (32-byte key). The resulting key is the HMAC key
/// for whichever integrity attribute the message carries.
///
/// Fields must already be preprocessed (OpaqueString for realm and
/// password). Unregistered algorithms, and registered ones with non-empty
/// parameters (§18.5.1 defines both with none), fail closed with
/// `UnsupportedPasswordAlgorithm`.
pub fn LongTermCredentialKey::from_credentials_with_algorithm(
  username : StringView,
  realm : StringView,
  password : StringView,
  algorithm : PasswordAlgorithm,
) -> Result[LongTermCredentialKey, AuthenticationError] {
  if algorithm.parameters().length() != 0 {
    return Err(UnsupportedPasswordAlgorithm(algorithm.algorithm()))
  }
  let input = long_term_key_input(username, realm, password)
  if algorithm.algorithm() == password_algorithm_md5 {
    Ok(LongTermCredentialKey::{ bytes: md5_digest(input[:]), })
  } else if algorithm.algorithm() == password_algorithm_sha256 {
    Ok(LongTermCredentialKey::{ bytes: sha256_digest(input[:]), })
  } else {
    Err(UnsupportedPasswordAlgorithm(algorithm.algorithm()))
  }
}

///|
/// Like `from_credentials_with_algorithm` (MD5 when `algorithm` is omitted),
/// but first prepares `username`, `realm` and `password` with
/// `prepare_opaque_string` (RFC 8489 §9.2.2, §14.3). Input outside that
/// function's fail-closed subset is refused with
/// `CredentialPreparationFailed` rather than hashed unprepared.
pub fn LongTermCredentialKey::from_raw_credentials(
  username : StringView,
  realm : StringView,
  password : StringView,
  algorithm~ : PasswordAlgorithm = PasswordAlgorithm::md5(),
) -> Result[LongTermCredentialKey, AuthenticationError] {
  // Quotes and trailing nulls go first: OpaqueString refuses NUL as a
  // control character (RFC 8489 §9.2.2 strips, then processes).
  let stripped = [
    strip_credential_field(username, remove_quotes=true),
    strip_credential_field(realm, remove_quotes=true),
    strip_credential_field(password, remove_quotes=false),
  ]
  let prepared : Array[String] = []
  for field in stripped {
    match prepare_opaque_string(field) {
      Ok(value) => prepared.push(value)
      Err(error) => return Err(CredentialPreparationFailed(error))
    }
  }
  LongTermCredentialKey::from_credentials_with_algorithm(
    prepared[0],
    prepared[1],
    prepared[2],
    algorithm,
  )
}

///|
/// Returns the sensitive key derived from the credential fields: 16 bytes for
/// MD5, 32 bytes for SHA-256.
pub fn LongTermCredentialKey::bytes(self : LongTermCredentialKey) -> BytesView {
  self.bytes[:]
}
