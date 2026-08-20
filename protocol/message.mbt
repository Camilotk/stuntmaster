///|
pub struct Message {
  header : Header
  attributes : ReadOnlyArray[AttributeFrame]
} derive(Eq, @debug.Debug)

///|
pub fn Message::header(self : Message) -> Header {
  self.header
}

///|
pub fn Message::attributes(self : Message) -> ReadOnlyArray[AttributeFrame] {
  self.attributes
}

///|
pub fn decode_message(input : BytesView) -> Result[Message, DecodeError] {
  let header = match decode_header(input) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let body_end = header_size + header.body_length
  let attributes = match parse_attribute_frames(input[header_size:body_end]) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  Ok(Message::{ header, attributes: ReadOnlyArray::from_array(attributes) })
}
