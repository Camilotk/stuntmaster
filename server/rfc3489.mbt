///|
/// Whether `datagram` is a well-formed RFC 3489 ("classic STUN") Binding
/// request: a 20-byte header of type 0x0001 whose bytes 4–7 are not RFC
/// 8489's magic cookie (RFC 5389 §12.2: that is how "a STUN server can
/// detect when a given Binding request message was sent from an RFC 3489
/// client"), a 4-byte-aligned length that fits the datagram, and attributes
/// that tile the body exactly. Kept apart from the RFC 8489 decoder, which
/// stays strict.
pub fn is_rfc3489_binding_request(datagram : BytesView) -> Bool {
  legacy_attributes(datagram) is Some(_)
}

///|
/// The attributes (type and value) of an RFC 3489 Binding request, or
/// `None` if `datagram` is not one (see `is_rfc3489_binding_request`).
fn legacy_attributes(datagram : BytesView) -> Array[(UInt32, BytesView)]? {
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
    types.push((attribute_type, datagram[offset + 4:offset + 4 + value_length]))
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
/// RFC 3489 §11.1 also listed SOURCE-ADDRESS and CHANGED-ADDRESS as
/// mandatory; RFC 5389 §12.2 asks only for MAPPED-ADDRESS, and this server
/// has no alternate address to report, so both are left out. Only IPv4
/// sources are answered (RFC 3489's MAPPED-ADDRESS is IPv4-only), and not
/// when the server requires FINGERPRINT.
///
/// Comprehension-required attributes (below 0x8000) — RESPONSE-ADDRESS and
/// CHANGE-REQUEST in practice — get a 420 (Unknown Attribute) listing them,
/// as RFC 5389 §12.2 accepts. RFC 3489 §11.2.11: an odd-length list
/// repeats an entry.
fn legacy_binding_response(
  datagram : BytesView,
  attributes : Array[(UInt32, BytesView)],
  source : @protocol.TransportAddress,
  config : ServerConfig,
) -> ServerOutcome {
  let unknown = attributes
    .iter()
    .filter(attribute => {
      attribute.0 < 0x8000 && !is_noop_change_request(attribute)
    })
    .map(attribute => attribute.0)
    .to_array()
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
/// CHANGE-REQUEST (0x0003) with both the change-IP and change-port flags
/// clear asks for nothing (RFC 3489 §11.2.4; "test I" of classic NAT
/// discovery sends it), so it is answered as if absent. A real change
/// request still gets a 420: this server has no alternate address.
fn is_noop_change_request(attribute : (UInt32, BytesView)) -> Bool {
  let (attribute_type, value) = attribute
  attribute_type == 0x0003 &&
  value.length() == 4 &&
  value[0] == b'\x00' &&
  value[1] == b'\x00' &&
  value[2] == b'\x00' &&
  (value[3] & b'\x06') == b'\x00'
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
