///|
enum WireError {
  InsufficientBytes
} derive(Eq, @debug.Debug)

///|
#warnings("-unused_value")
fn read_u16(input : BytesView, offset : Int) -> Result[UInt, WireError] {
  if offset < 0 || offset > input.length() - 2 {
    Err(InsufficientBytes)
  } else {
    Ok((input[offset].to_uint() << 8) | input[offset + 1].to_uint())
  }
}

///|
#warnings("-unused_value")
fn read_u32(input : BytesView, offset : Int) -> Result[UInt, WireError] {
  if offset < 0 || offset > input.length() - 4 {
    Err(InsufficientBytes)
  } else {
    Ok(
      (input[offset].to_uint() << 24) |
      (input[offset + 1].to_uint() << 16) |
      (input[offset + 2].to_uint() << 8) |
      input[offset + 3].to_uint(),
    )
  }
}
