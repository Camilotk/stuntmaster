///|
/// Whether `datagram` is a well-formed RFC 3489 ("classic STUN") Binding
/// request: a 20-byte header of type 0x0001 whose bytes 4–7 are not RFC
/// 8489's magic cookie (RFC 5389 §12.2: that is how "a STUN server can
/// detect when a given Binding request message was sent from an RFC 3489
/// client"), a 4-byte-aligned length that fits the datagram, and attributes
/// that tile the body exactly. Kept apart from the RFC 8489 decoder, which
/// stays strict.
pub fn is_rfc3489_binding_request(datagram : BytesView) -> Bool {
  legacy_attribute_types(datagram) is Some(_)
}

///|
/// The attribute types of an RFC 3489 Binding request, or `None` if
/// `datagram` is not one (see `is_rfc3489_binding_request`).
fn legacy_attribute_types(datagram : BytesView) -> Array[UInt32]? {
  guard datagram.length() >= 20 &&
    datagram[0] == b'\x00' &&
    datagram[1] == b'\x01' else {
    return None
  }
  let cookie = (datagram[4].to_uint() << 24) |
    (datagram[5].to_uint() << 16) |
    (datagram[6].to_uint() << 8) |
    datagram[7].to_uint()
  let length = (datagram[2].to_int() << 8) | datagram[3].to_int()
  guard cookie != @protocol.magic_cookie &&
    length % 4 == 0 &&
    20 + length <= datagram.length() else {
    return None
  }
  let types = []
  let mut offset = 20
  while offset < 20 + length {
    guard offset + 4 <= 20 + length else { return None }
    let attribute_type = (datagram[offset].to_uint() << 8) |
      datagram[offset + 1].to_uint()
    let value_length = (datagram[offset + 2].to_int() << 8) |
      datagram[offset + 3].to_int()
    let next = offset + 4 + (value_length + 3) / 4 * 4
    guard next <= 20 + length else { return None }
    types.push(attribute_type)
    offset = next
  }
  Some(types)
}

///|
/// The RFC 5389 §12.2 answer to an RFC 3489 Binding request: a Binding
/// response that copies the request's whole 16-byte transaction id (magic
/// cookie field included) and carries MAPPED-ADDRESS (not XOR-MAPPED-
/// ADDRESS) and the configured SOFTWARE. RFC 3489 knows neither FINGERPRINT
/// nor RFC 8489's integrity, so neither is added; its shared-secret
/// authentication is not supported, so this path is unauthenticated.
///
/// Comprehension-required attributes (below 0x8000) — RESPONSE-ADDRESS and
/// CHANGE-REQUEST in practice — get a 420 (Unknown Attribute) listing them,
/// as RFC 5389 §12.2 accepts. RFC 3489 §11.2.11: an odd-length list
/// repeats an entry.
fn legacy_binding_response(
  datagram : BytesView,
  source : @protocol.TransportAddress,
  config : ServerConfig,
) -> ServerOutcome {
  guard legacy_attribute_types(datagram) is Some(types) else {
    return Drop(Undecodable(@protocol.InvalidMagicCookie))
  }
  let unknown = types.filter(t => t < 0x8000)
  let id = datagram[4:20]
  if unknown.is_empty() {
    guard @protocol.encode_mapped_address_attribute(source) is Ok(mapped) else {
      return Drop(ResponseEncodingFailed)
    }
    let attributes = [mapped]
    attributes.append(software_attributes(config))
    Respond(legacy_message(0x0101, id, attributes))
  } else {
    let listed = unknown.copy()
    if listed.length() % 2 == 1 {
      listed.push(listed[listed.length() - 1])
    }
    let list_value = Bytes::makei(2 * listed.length(), i => {
      (listed[i / 2] >> (if i % 2 == 0 { 8 } else { 0 })).to_byte()
    })
    guard @protocol.ErrorCode::standard(@protocol.error_unknown_attribute)
      is Ok(code) &&
      @protocol.encode_error_code(code) is Ok(error_frame) &&
      @protocol.AttributeFrame::new(
        @protocol.attribute_unknown_attributes,
        list_value[:],
      )
      is Ok(unknown_frame) else {
      return Drop(ResponseEncodingFailed)
    }
    let attributes = [error_frame, unknown_frame]
    attributes.append(software_attributes(config))
    Respond(legacy_message(0x0111, id, attributes))
  }
}

///|
/// An RFC 3489 message: type, length, the 16-byte transaction id, then the
/// attributes, each padded to 4 bytes.
fn legacy_message(
  message_type : UInt32,
  id : BytesView,
  attributes : Array[@protocol.AttributeFrame],
) -> Bytes {
  let body = []
  for attribute in attributes {
    let value = attribute.value()
    body.push((attribute.attribute_type() >> 8).to_byte())
    body.push(attribute.attribute_type().to_byte())
    body.push((value.length() >> 8).to_byte())
    body.push(value.length().to_byte())
    for byte in value {
      body.push(byte)
    }
    while body.length() % 4 != 0 {
      body.push(b'\x00')
    }
  }
  let message = [
    (message_type >> 8).to_byte(),
    message_type.to_byte(),
    (body.length() >> 8).to_byte(),
    body.length().to_byte(),
  ]
  for byte in id {
    message.push(byte)
  }
  message.append(body)
  Bytes::from_array(message[:])
}
