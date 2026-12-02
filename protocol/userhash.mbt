///|
/// USERHASH (RFC 8489 §14.4): a 32-byte SHA-256 that lets a client identify
/// itself without sending USERNAME in the clear when the server advertises
/// username anonymity in its NONCE cookie (§9.2.5).
#derive(Eq, @debug.Debug)
pub struct Userhash {
  bytes : Bytes
}

///|
pub let userhash_size : Int32 = 32

///|
pub fn Userhash::from_bytes(
  bytes : BytesView,
) -> Result[Userhash, AttributeValueError] {
  if bytes.length() != userhash_size {
    Err(InvalidUserhashLength)
  } else {
    Ok(Userhash::{ bytes: bytes.to_owned(), })
  }
}

///|
pub fn Userhash::bytes(self : Userhash) -> BytesView {
  self.bytes[:]
}

///|
/// `userhash = SHA-256(OpaqueString(username) ":" OpaqueString(realm))`
/// (RFC 8489 §14.4). Like `LongTermCredentialKey::from_credentials`, this
/// hashes the exact UTF-8 bytes it is given; callers apply OpaqueString
/// (RFC 8265) beforehand.
pub fn Userhash::compute(username : StringView, realm : StringView) -> Userhash {
  let username_bytes = @utf8.encode(username)
  let realm_bytes = @utf8.encode(realm)
  let input = FixedArray::make(
    username_bytes.length() + 1 + realm_bytes.length(),
    b':',
  )
  input.blit_from_bytes(0, username_bytes, 0, username_bytes.length())
  input.blit_from_bytes(
    username_bytes.length() + 1,
    realm_bytes,
    0,
    realm_bytes.length(),
  )
  Userhash::{ bytes: sha256_digest(Bytes::from_array(input)[:]), }
}

///|
/// Constant-time equality, for matching a received USERHASH against the
/// hashes of known users without leaking which prefix matched.
pub fn Userhash::matches(self : Userhash, other : Userhash) -> Bool {
  constant_time_equal(self.bytes[:], other.bytes[:])
}

///|
pub fn decode_userhash(
  frame : AttributeFrame,
) -> Result[Userhash, AttributeValueError] {
  if frame.attribute_type != attribute_userhash {
    return Err(UnexpectedAttributeType)
  }
  Userhash::from_bytes(frame.value)
}

///|
pub fn encode_userhash(userhash : Userhash) -> AttributeFrame {
  AttributeFrame::{
    attribute_type: attribute_userhash,
    value: userhash.bytes[:],
  }
}
