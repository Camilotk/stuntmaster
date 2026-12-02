///|
#derive(Eq, @debug.Debug)
pub struct AttributeFrame {
  attribute_type : UInt32
  value : BytesView
}

///|
pub fn AttributeFrame::attribute_type(self : AttributeFrame) -> UInt32 {
  self.attribute_type
}

///|
pub fn AttributeFrame::value(self : AttributeFrame) -> BytesView {
  self.value
}

///|
pub fn AttributeFrame::new(
  attribute_type : UInt32,
  value : BytesView,
) -> Result[AttributeFrame, EncodeError] {
  if attribute_type > 0xFFFFU {
    Err(AttributeTypeOutOfRange)
  } else if value.length() > 0xFFFF {
    Err(AttributeValueTooLong)
  } else {
    Ok(AttributeFrame::{ attribute_type, value, })
  }
}

///|
fn padded_value_length(value_length : Int32) -> Int32 {
  (value_length + 3) / 4 * 4
}

///|
pub fn parse_attribute_frame(
  input : BytesView,
) -> Result[AttributeFrame, DecodeError] {
  if input.length() < 4 {
    return Err(TruncatedAttributeHeader)
  }
  let attribute_type = match read_u16(input, 0) {
    Ok(value) => value
    Err(_) => return Err(TruncatedAttributeHeader)
  }
  let value_length = match read_u16(input, 2) {
    Ok(value) => value.reinterpret_as_int()
    Err(_) => return Err(TruncatedAttributeHeader)
  }
  let available = input.length() - 4
  if available < value_length {
    return Err(TruncatedAttributeValue)
  }
  if available < padded_value_length(value_length) {
    return Err(TruncatedAttributePadding)
  }
  Ok(AttributeFrame::{ attribute_type, value: input[4:4 + value_length], })
}

///|
pub fn parse_attribute_frames(
  body : BytesView,
) -> Result[Array[AttributeFrame], DecodeError] {
  let frames : Array[AttributeFrame] = []
  let mut offset = 0
  while offset < body.length() {
    let remaining = body[offset:]
    let frame = match parse_attribute_frame(remaining) {
      Ok(value) => value
      Err(error) => return Err(error)
    }
    let frame_size = 4 + padded_value_length(frame.value.length())
    frames.push(frame)
    offset += frame_size
  }
  Ok(frames)
}
