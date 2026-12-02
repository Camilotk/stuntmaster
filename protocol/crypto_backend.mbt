///|
priv struct Sha1Hasher {
  data : Array[Byte]
}

///|
fn Sha1Hasher::new() -> Sha1Hasher {
  Sha1Hasher::{ data: [], }
}

///|
impl @crypto.CryptoHasher for Sha1Hasher with fn size(_self : Sha1Hasher) -> Int32 {
  20
}

///|
impl @crypto.CryptoHasher for Sha1Hasher with fn block_size(_self : Sha1Hasher) -> Int32 {
  64
}

///|
impl @crypto.CryptoHasher for Sha1Hasher with fn reset(self : Sha1Hasher) -> Unit {
  for i = 0; i < self.data.length(); i = i + 1 {
    self.data[i] = b'\x00'
  }
  self.data.clear()
}

///|
impl @crypto.CryptoHasher for Sha1Hasher with fn update(
  self : Sha1Hasher,
  data : BytesView,
) -> Unit {
  for byte in data {
    self.data.push(byte)
  }
}

///|
impl @crypto.CryptoHasher for Sha1Hasher with fn finalize_into(
  self : Sha1Hasher,
  output : FixedArray[Byte],
  offset~ : Int32,
) -> Unit {
  let digest = Bytes::from_array(@crypto.sha1(Bytes::from_array(self.data)))
  output.blit_from_bytes(offset, digest, 0, digest.length())
}

///|
fn md5_digest(data : BytesView) -> Bytes {
  Bytes::from_array(@crypto.md5(data))
}

///|
fn sha256_digest(data : BytesView) -> Bytes {
  Bytes::from_array(@crypto.sha256(data))
}

///|
fn hmac_sha1(key : BytesView, message : BytesView) -> Bytes {
  Bytes::from_array(@crypto.hmac(Sha1Hasher::new(), key, message))
}

///|
/// HMAC-SHA256 (RFC 2104 with SHA-256), exposed for usage-level needs that
/// must stay inside this module's single crypto adapter — `server`'s
/// stateless nonces, for one. Not for authenticating STUN messages: use
/// `LongTermCredentialKey`/`ShortTermCredential`, which apply RFC 8489's
/// message rules.
pub fn hmac_sha256(key : BytesView, message : BytesView) -> Bytes {
  Bytes::from_array(@crypto.hmac(@crypto.SHA256::new(), key, message))
}
