///|
pub(all) enum AuthenticationError {
  InvalidIntegrityLength
  AuthenticationFailed
} derive(Eq, @debug.Debug)

///|
pub struct ShortTermCredential {
  key : Bytes
}

///|
/// Creates a short-term credential by copying the password bytes used as the HMAC key.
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
