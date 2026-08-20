///|
test "read_u16 checks bounds and reads network byte order" {
  @test.assert_eq(read_u16(b"\x12\x34"[:], 0), Ok(0x1234U))
  @test.assert_eq(read_u16(b"\x00\xAB\xCD"[:], 1), Ok(0xABCDU))
  @test.assert_eq(read_u16(b"\xFF\xFF"[:], 0), Ok(0xFFFFU))
  @test.assert_eq(read_u16(b"\x12\x34"[:], -1), Err(InsufficientBytes))
  @test.assert_eq(read_u16(b"\x12"[:], 0), Err(InsufficientBytes))
  @test.assert_eq(read_u16(b"\x12\x34"[:], 1), Err(InsufficientBytes))
}

///|
test "read_u32 checks bounds and reads network byte order" {
  @test.assert_eq(read_u32(b"\x12\x34\x56\x78"[:], 0), Ok(0x12345678U))
  @test.assert_eq(read_u32(b"\x00\x89\xAB\xCD\xEF"[:], 1), Ok(0x89ABCDEFU))
  @test.assert_eq(read_u32(b"\xFF\xFF\xFF\xFF"[:], 0), Ok(0xFFFFFFFFU))
  @test.assert_eq(read_u32(b"\x00\x01\x02\x03"[:], -1), Err(InsufficientBytes))
  @test.assert_eq(read_u32(b"\x00\x01\x02"[:], 0), Err(InsufficientBytes))
  @test.assert_eq(read_u32(b"\x00\x01\x02\x03"[:], 1), Err(InsufficientBytes))
}
