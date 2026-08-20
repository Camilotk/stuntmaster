///|
enum WireError {
  InsufficientBytes
  ValueOutOfRange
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

///|
#warnings("-unused_value")
fn write_u16(
  output : FixedArray[Byte],
  offset : Int,
  value : UInt,
) -> Result[Unit, WireError] {
  if value > 0xFFFFU {
    Err(ValueOutOfRange)
  } else if offset < 0 || offset > output.length() - 2 {
    Err(InsufficientBytes)
  } else {
    output[offset] = (value >> 8).to_byte()
    output[offset + 1] = value.to_byte()
    Ok(())
  }
}

///|
#warnings("-unused_value")
fn write_u32(
  output : FixedArray[Byte],
  offset : Int,
  value : UInt,
) -> Result[Unit, WireError] {
  if offset < 0 || offset > output.length() - 4 {
    Err(InsufficientBytes)
  } else {
    output[offset] = (value >> 24).to_byte()
    output[offset + 1] = (value >> 16).to_byte()
    output[offset + 2] = (value >> 8).to_byte()
    output[offset + 3] = value.to_byte()
    Ok(())
  }
}
