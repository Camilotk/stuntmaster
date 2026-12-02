///|
#derive(Eq, @debug.Debug)
pub struct Message {
  header : Header
  attributes : ReadOnlyArray[AttributeFrame]
}

///|
pub fn Message::header(self : Message) -> Header {
  self.header
}

///|
pub fn Message::attributes(self : Message) -> ReadOnlyArray[AttributeFrame] {
  self.attributes
}

///|
/// The first attribute of `attribute_type`, if any. RFC 8489 §6.3: when a
/// message contains more than one instance of an attribute, only the first
/// is processed — every lookup in this library goes through this helper so
/// that rule is applied uniformly.
pub fn Message::find_attribute(
  self : Message,
  attribute_type : UInt32,
) -> AttributeFrame? {
  for attribute in self.attributes {
    if attribute.attribute_type == attribute_type {
      return Some(attribute)
    }
  }
  None
}

///|
/// Every attribute of `attribute_type`, in wire order. Intended for
/// diagnostics and duplicate detection; protocol processing should use
/// `find_attribute`.
pub fn Message::find_attributes(
  self : Message,
  attribute_type : UInt32,
) -> Array[AttributeFrame] {
  let matches : Array[AttributeFrame] = []
  for attribute in self.attributes {
    if attribute.attribute_type == attribute_type {
      matches.push(attribute)
    }
  }
  matches
}

///|
/// The message as an agent must process it (RFC 8489 §9): "agents MUST
/// ignore all attributes that follow MESSAGE-INTEGRITY, with the exception
/// of the MESSAGE-INTEGRITY-SHA256 and FINGERPRINT attributes. Similarly,
/// agents MUST ignore all attributes that follow the
/// MESSAGE-INTEGRITY-SHA256 attribute if the MESSAGE-INTEGRITY attribute is
/// not present, with the exception of the FINGERPRINT attribute."
///
/// Everything up to and including the first integrity attribute of either
/// type is kept. After a MESSAGE-INTEGRITY, only MESSAGE-INTEGRITY-SHA256
/// and FINGERPRINT remain; after a leading MESSAGE-INTEGRITY-SHA256, only
/// FINGERPRINT remains. The header's body length is recomputed, so the
/// view is a self-consistent message. Use it for every processing decision
/// (lookups, unknown-attribute checks). Integrity and FINGERPRINT
/// verification still run over the received bytes. `decode_message` itself
/// keeps every attribute.
pub fn Message::processing_view(self : Message) -> Message {
  // The boundary is the *first* integrity attribute of either type. Picking
  // MESSAGE-INTEGRITY whenever one exists anywhere would let an attacker
  // append `[X, MESSAGE-INTEGRITY]` to a SHA-256-only message and bring X
  // back into the view.
  let kept : Array[AttributeFrame] = []
  let mut boundary : UInt32? = None
  for attribute in self.attributes {
    let attribute_type = attribute.attribute_type
    match boundary {
      None => {
        kept.push(attribute)
        if attribute_type == attribute_message_integrity ||
          attribute_type == attribute_message_integrity_sha256 {
          boundary = Some(attribute_type)
        }
      }
      Some(boundary_type) =>
        if attribute_type == attribute_fingerprint ||
          (
            boundary_type == attribute_message_integrity &&
            attribute_type == attribute_message_integrity_sha256
          ) {
          kept.push(attribute)
        }
    }
  }
  if kept.length() == self.attributes.length() {
    return self
  }
  let attributes = ReadOnlyArray::from_array(kept)
  match encoded_body_length(attributes) {
    Ok(body_length) =>
      Message::{ header: Header::{ ..self.header, body_length, }, attributes, }
    // Unreachable: the kept frames are a subset of a message that already
    // fit, so their total length fits too. Should it ever happen, still drop
    // the ignored attributes (fail closed) rather than abort or return them.
    Err(_) => Message::{ header: self.header, attributes, }
  }
}

///|
fn encoded_body_length(
  attributes : ReadOnlyArray[AttributeFrame],
) -> Result[Int32, EncodeError] {
  let mut body_length = 0
  for attribute in attributes {
    if attribute.attribute_type > 0xFFFFU {
      return Err(AttributeTypeOutOfRange)
    }
    let value_length = attribute.value.length()
    if value_length > 0xFFFF {
      return Err(AttributeValueTooLong)
    }
    let frame_size = 4 + padded_value_length(value_length)
    if frame_size > 0xFFFF - body_length {
      return Err(MessageTooLarge)
    }
    body_length += frame_size
  }
  Ok(body_length)
}

///|
pub fn Message::new(
  stun_method : Method,
  message_class : MessageClass,
  transaction_id : TransactionId,
  attributes : ArrayView[AttributeFrame],
) -> Result[Message, EncodeError] {
  match encode_message_type(stun_method, message_class) {
    Ok(_) => ()
    Err(error) => return Err(InvalidMessageType(error))
  }
  let attributes = ReadOnlyArray::from_array(attributes)
  let body_length = match encoded_body_length(attributes) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // Canonicalise so `Unknown(1)` and `Binding` yield identical headers;
  // the wire codec would already encode them identically.
  let stun_method = Method::from_number(method_number(stun_method))
  Ok(Message::{
    header: Header::{ stun_method, message_class, body_length, transaction_id, },
    attributes,
  })
}

///|
/// Decodes the message declared by the STUN header; bytes beyond its declared length are ignored.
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
  Ok(Message::{ header, attributes: ReadOnlyArray::from_array(attributes), })
}

///|
/// Encodes attributes with zero padding; existing integrity and fingerprint values are not recomputed.
pub fn encode_message(message : Message) -> Result[Bytes, EncodeError] {
  let body_length = match encoded_body_length(message.attributes) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let header = Header::{
    stun_method: message.header.stun_method,
    message_class: message.header.message_class,
    body_length,
    transaction_id: message.header.transaction_id,
  }
  let encoded_header = match encode_header(header) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let output = FixedArray::make(header_size + body_length, b'\x00')
  output.blit_from_bytes(0, encoded_header, 0, header_size)
  let mut offset = header_size
  for attribute in message.attributes {
    let value_length = attribute.value.length()
    match write_u16(output, offset, attribute.attribute_type) {
      Ok(_) => ()
      Err(_) => return Err(AttributeTypeOutOfRange)
    }
    match write_u16(output, offset + 2, value_length.reinterpret_as_uint()) {
      Ok(_) => ()
      Err(_) => return Err(AttributeValueTooLong)
    }
    output.blit_from_bytesview(offset + 4, attribute.value)
    offset += 4 + padded_value_length(value_length)
  }
  Ok(Bytes::from_array(output))
}
