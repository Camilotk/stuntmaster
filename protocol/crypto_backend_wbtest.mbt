///|
fn hex(bytes : Bytes) -> String {
  let digits = "0123456789abcdef"
  let builder = StringBuilder::new()
  for byte in bytes {
    let value = byte.to_int()
    builder.write_char(digits[value >> 4].unsafe_to_char())
    builder.write_char(digits[value & 0x0F].unsafe_to_char())
  }
  builder.to_string()
}

///|
fn repeat_byte(byte : Byte, count : Int) -> Bytes {
  Bytes::from_array(FixedArray::make(count, byte))
}

///|
fn sha1_via_adapter(input : BytesView) -> Bytes {
  let hasher = Sha1Hasher::new()
  @crypto.CryptoHasher::update(hasher, input)
  let output = FixedArray::make(20, b'\x00')
  @crypto.CryptoHasher::finalize_into(hasher, output, offset=0)
  Bytes::from_array(output)
}

///|
test "crypto backend delegates required STUN primitives" {
  @test.assert_eq(
    md5_digest(b"abc"[:]),
    b"\x90\x01\x50\x98\x3C\xD2\x4F\xB0\xD6\x96\x3F\x7D\x28\xE1\x7F\x72",
  )
  @test.assert_eq(
    hmac_sha1(b"key"[:], b"The quick brown fox jumps over the lazy dog"[:]),
    b"\xDE\x7C\x9B\x85\xB8\xB7\x8A\xA6\xBC\x8A\x7A\x36\xF7\x0A\x90\x70\x1C\x9D\xB4\xD9",
  )
  @test.assert_eq(
    hmac_sha256(b"key"[:], b"The quick brown fox jumps over the lazy dog"[:]),
    b"\xF7\xBC\x83\xF4\x30\x53\x84\x24\xB1\x32\x98\xE6\xAA\x6F\xB1\x43\xEF\x4D\x59\xA1\x49\x46\x17\x59\x97\x47\x9D\xBC\x2D\x1A\x3C\xD8",
  )
}

///|
/// RFC 1321 appendix A.5. Guards the pinned `moonbitlang/x` provider: a bump
/// that changes MD5 output would break long-term credential keys silently
/// otherwise.
test "MD5 known answers (RFC 1321 A.5)" {
  @test.assert_eq(hex(md5_digest(b""[:])), "d41d8cd98f00b204e9800998ecf8427e")
  @test.assert_eq(hex(md5_digest(b"a"[:])), "0cc175b9c0f1b6a831c399e269772661")
  @test.assert_eq(
    hex(md5_digest(b"message digest"[:])),
    "f96b697d7cb7938d525a2f31aaf161d0",
  )
  @test.assert_eq(
    hex(md5_digest(b"abcdefghijklmnopqrstuvwxyz"[:])),
    "c3fcd3d76192e4007dfb496cca67e13b",
  )
  @test.assert_eq(
    hex(
      md5_digest(
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[:],
      ),
    ),
    "d174ab98d277d9f5a5611c2c9f419d9f",
  )
  @test.assert_eq(
    hex(
      md5_digest(
        b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"[:],
      ),
    ),
    "57edf4a22be3c955ac49da2e2107b67a",
  )
}

///|
/// FIPS 180-4 vectors through the buffering `Sha1Hasher` adapter that HMAC
/// uses, including a split update and the 55/56/64-byte padding boundaries.
test "SHA-1 adapter known answers (FIPS 180-4)" {
  @test.assert_eq(
    hex(sha1_via_adapter(b""[:])),
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
  )
  @test.assert_eq(
    hex(sha1_via_adapter(b"abc"[:])),
    "a9993e364706816aba3e25717850c26c9cd0d89d",
  )
  @test.assert_eq(
    hex(
      sha1_via_adapter(
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"[:],
      ),
    ),
    "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
  )
  let split = Sha1Hasher::new()
  @crypto.CryptoHasher::update(split, b"ab"[:])
  @crypto.CryptoHasher::update(split, b"c"[:])
  let output = FixedArray::make(20, b'\x00')
  @crypto.CryptoHasher::finalize_into(split, output, offset=0)
  @test.assert_eq(
    hex(Bytes::from_array(output)),
    "a9993e364706816aba3e25717850c26c9cd0d89d",
  )
  for length in [55, 56, 63, 64, 65] {
    let input = repeat_byte(b'x', length)
    @test.assert_eq(
      sha1_via_adapter(input[:]),
      Bytes::from_array(@crypto.sha1(input)),
    )
  }
}

///|
test "SHA-256 provider known answers (FIPS 180-4)" {
  @test.assert_eq(
    hex(Bytes::from_array(@crypto.sha256(b""))),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
  @test.assert_eq(
    hex(Bytes::from_array(@crypto.sha256(b"abc"))),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
  @test.assert_eq(
    hex(
      Bytes::from_array(
        @crypto.sha256(
          b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        ),
      ),
    ),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  )
}

///|
fn ascending_key(count : Int) -> Bytes {
  let output = FixedArray::make(count, b'\x00')
  for i in 0..<count {
    output[i] = (i + 1).to_byte()
  }
  Bytes::from_array(output)
}

///|
test "HMAC-SHA1 known answers (RFC 2202 cases 1-7)" {
  @test.assert_eq(
    hex(hmac_sha1(repeat_byte(b'\x0b', 20)[:], b"Hi There"[:])),
    "b617318655057264e28bc0b6fb378c8ef146be00",
  )
  @test.assert_eq(
    hex(hmac_sha1(b"Jefe"[:], b"what do ya want for nothing?"[:])),
    "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
  )
  @test.assert_eq(
    hex(hmac_sha1(repeat_byte(b'\xaa', 20)[:], repeat_byte(b'\xdd', 50)[:])),
    "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
  )
  @test.assert_eq(
    hex(hmac_sha1(ascending_key(25)[:], repeat_byte(b'\xcd', 50)[:])),
    "4c9007f4026250c6bc8414f9bf50c86c2d7235da",
  )
  @test.assert_eq(
    hex(hmac_sha1(repeat_byte(b'\x0c', 20)[:], b"Test With Truncation"[:])),
    "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04",
  )
  @test.assert_eq(
    hex(
      hmac_sha1(
        repeat_byte(b'\xaa', 80)[:],
        b"Test Using Larger Than Block-Size Key - Hash Key First"[:],
      ),
    ),
    "aa4ae5e15272d00e95705637ce8a3b55ed402112",
  )
  @test.assert_eq(
    hex(
      hmac_sha1(
        repeat_byte(b'\xaa', 80)[:],
        b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"[:],
      ),
    ),
    "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
  )
}

///|
test "HMAC-SHA256 known answers (RFC 4231 cases 1-4, 6, 7)" {
  @test.assert_eq(
    hex(hmac_sha256(repeat_byte(b'\x0b', 20)[:], b"Hi There"[:])),
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
  )
  @test.assert_eq(
    hex(hmac_sha256(b"Jefe"[:], b"what do ya want for nothing?"[:])),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
  )
  @test.assert_eq(
    hex(hmac_sha256(repeat_byte(b'\xaa', 20)[:], repeat_byte(b'\xdd', 50)[:])),
    "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
  )
  @test.assert_eq(
    hex(hmac_sha256(ascending_key(25)[:], repeat_byte(b'\xcd', 50)[:])),
    "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
  )
  @test.assert_eq(
    hex(
      hmac_sha256(
        repeat_byte(b'\xaa', 131)[:],
        b"Test Using Larger Than Block-Size Key - Hash Key First"[:],
      ),
    ),
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
  )
  @test.assert_eq(
    hex(
      hmac_sha256(
        repeat_byte(b'\xaa', 131)[:],
        b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."[:],
      ),
    ),
    "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
  )
}
