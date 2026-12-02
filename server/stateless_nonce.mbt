///|
/// Issues and checks long-term NONCE values without server state, after RFC
/// 7616 §5's recommendations (RFC 8489 §16: the long-term mechanism "MUST
/// follow the recommendations in Section 5 of [RFC7616]"): a nonce carries
/// its own expiry and a MAC, under a server secret, over that expiry and the
/// client's source address and port.
///
/// - Unpredictable without the secret, and unforgeable: a nonce is accepted
///   only if its MAC verifies (in constant time).
/// - Bound to one source: RFC 8489 §9.2.4 forbids giving the same NONCE to
///   two requests "unless they have the same source IP address and port".
/// - Time-limited: past its expiry it is stale, so the server answers 438
///   and the client retries with a new one (§9.2.5).
///
/// Use it for `LongTermAuthentication`'s `issue_nonce` and `nonce_is_fresh`.
/// Nothing here reads a clock or makes randomness: `now` and `secret` are
/// injected. Draw the secret from a CSPRNG; every server instance that must
/// accept the others' nonces shares it.
///
/// Wire form: 48 lowercase hex digits — the expiry (milliseconds, 8 bytes,
/// big endian) then the first 16 bytes of HMAC-SHA256(secret, label ‖
/// expiry ‖ address family ‖ IP ‖ port). The nonce cookie (§9.2.1) is
/// prepended by the server.
pub struct StatelessNonces {
  priv secret : Bytes
  priv now : () -> Int64
  priv lifetime_ms : Int64
}

///|
/// Why `StatelessNonces::new` refused its arguments.
#derive(Eq, Debug)
pub(all) enum StatelessNonceError {
  /// The secret is shorter than 16 bytes (128 bits).
  SecretTooShort
  NonPositiveLifetime
}

///|
/// The default nonce lifetime: ten minutes.
pub let default_nonce_lifetime_ms : Int64 = 600_000L

///|
/// Nonces under `secret` (at least 16 bytes; 32 random bytes recommended),
/// valid for `lifetime_ms` after issue, with `now` giving the current time
/// in milliseconds.
pub fn StatelessNonces::new(
  secret : Bytes,
  now : () -> Int64,
  lifetime_ms~ : Int64 = default_nonce_lifetime_ms,
) -> Result[StatelessNonces, StatelessNonceError] {
  if secret.length() < 16 {
    return Err(SecretTooShort)
  }
  if lifetime_ms <= 0L {
    return Err(NonPositiveLifetime)
  }
  Ok({ secret, now, lifetime_ms, })
}

///|
/// A nonce for requests from `source`, valid until `now() + lifetime_ms`.
pub fn StatelessNonces::issue(
  self : StatelessNonces,
  source : @protocol.TransportAddress,
) -> String {
  let expiry = int64_bytes((self.now)() + self.lifetime_ms)
  to_hex(concat(expiry, self.mac(expiry, source)))
}

///|
/// Whether `nonce` (the NONCE value after its cookie) was issued by these
/// nonces for `source` and has not expired.
pub fn StatelessNonces::is_fresh(
  self : StatelessNonces,
  nonce : @protocol.WireText,
  source : @protocol.TransportAddress,
) -> Bool {
  guard from_hex(nonce.bytes()) is Some(decoded) && decoded.length() == 24 else {
    return false
  }
  let expiry = decoded[0:8].to_owned()
  @protocol.constant_time_equal(decoded[8:24], self.mac(expiry, source)[:]) &&
  bytes_int64(expiry) > (self.now)()
}

///|
/// Domain separation for the MAC input.
let nonce_mac_label : Bytes = b"stuntmaster stateless nonce v1"

///|
fn StatelessNonces::mac(
  self : StatelessNonces,
  expiry : Bytes,
  source : @protocol.TransportAddress,
) -> Bytes {
  let (family, ip) = match source.ip() {
    Ipv4(address) => (b"\x01", address.bytes())
    Ipv6(address) => (b"\x02", address.bytes())
  }
  let port = source.port().value()
  let port_bytes = Bytes::makei(2, i => (port >> (8 * (1 - i))).to_byte())
  let input = concat(
    concat(concat(nonce_mac_label, expiry), concat(family, ip)),
    port_bytes,
  )
  @protocol.hmac_sha256(self.secret[:], input[:])[0:16].to_owned()
}

///|
fn concat(a : Bytes, b : Bytes) -> Bytes {
  Bytes::makei(a.length() + b.length(), i => {
    if i < a.length() {
      a[i]
    } else {
      b[i - a.length()]
    }
  })
}

///|
fn int64_bytes(value : Int64) -> Bytes {
  Bytes::makei(8, i => (value >> (8 * (7 - i))).to_byte())
}

///|
fn bytes_int64(bytes : Bytes) -> Int64 {
  let mut value = 0L
  for byte in bytes {
    value = (value << 8) | byte.to_int64()
  }
  value
}

///|
let hex_digits : Bytes = b"0123456789abcdef"

///|
fn to_hex(bytes : Bytes) -> String {
  let builder = StringBuilder()
  for byte in bytes {
    builder.write_char(hex_digits[byte.to_int() >> 4].to_char())
    builder.write_char(hex_digits[byte.to_int() & 15].to_char())
  }
  builder.to_string()
}

///|
/// Decodes lowercase hex, as `to_hex` writes it; anything else is `None`.
fn from_hex(text : Bytes) -> Bytes? {
  guard text.length() % 2 == 0 else { return None }
  let digit = (byte : Byte) => {
    match byte {
      b'0'..<=b'9' => Some(byte.to_int() - '0'.to_int())
      b'a'..<=b'f' => Some(byte.to_int() - 'a'.to_int() + 10)
      _ => None
    }
  }
  let out = FixedArray::make(text.length() / 2, b'\x00')
  for i in 0..<out.length() {
    guard digit(text[2 * i]) is Some(high) &&
      digit(text[2 * i + 1]) is Some(low) else {
      return None
    }
    out[i] = ((high << 4) | low).to_byte()
  }
  Some(Bytes::from_array(out[:]))
}
