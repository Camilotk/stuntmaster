///|
/// Vendored IEEE CRC-32 (poly 0xEDB88320 reflected) for FINGERPRINT.
/// Isolated so the STUN protocol package can drop this provider without
/// touching protocol code. Verified against Python `zlib.crc32`.
let table : Array[UInt32] = (fn() {
  let t = Array::make(256, 0U)
  for i in 0..<256 {
    let mut c = i.reinterpret_as_uint()
    for _ in 0..<8 {
      c = if (c & 1U) != 0U { (c >> 1) ^ 0xEDB88320U } else { c >> 1 }
    }
    t[i] = c
  }
  t
})()

///|
pub fn crc32(data : Bytes) -> Bytes {
  let mut crc = 0xFFFFFFFFU
  for i in 0..<data.length() {
    let idx = ((crc ^ data[i].to_uint()) & 0xFFU).reinterpret_as_int()
    crc = (crc >> 8) ^ table[idx]
  }
  crc = crc ^ 0xFFFFFFFFU
  let out = Array::make(4, b'\x00')
  out[0] = ((crc >> 24) & 0xFFU).to_byte()
  out[1] = ((crc >> 16) & 0xFFU).to_byte()
  out[2] = ((crc >> 8) & 0xFFU).to_byte()
  out[3] = (crc & 0xFFU).to_byte()
  Bytes::from_array(out[:])
}
