///|
fn generated_message(
  value : Bytes,
  method_number : UInt32,
  class_number : UInt32,
  attribute_seed : UInt32,
) -> @protocol.Message {
  let number = method_number & 0x0FFFU
  let stun_method = if number == 1U {
    @protocol.Binding
  } else {
    @protocol.Unknown(number)
  }
  let message_class = match class_number & 3U {
    0U => @protocol.Request
    1U => @protocol.Indication
    2U => @protocol.SuccessResponse
    _ => @protocol.ErrorResponse
  }
  let transaction_id = @protocol.TransactionId::from_bytes(
    b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B",
  ).unwrap()
  let attributes : Array[@protocol.AttributeFrame] = []
  let attribute_count = (attribute_seed & 3U).reinterpret_as_int()
  for i = 0; i < attribute_count; i = i + 1 {
    attributes.push(
      @protocol.AttributeFrame::new(
        (attribute_seed + i.reinterpret_as_uint()) & 0xFFFFU,
        value[:],
      ).unwrap(),
    )
  }
  @protocol.Message::new(
    stun_method,
    message_class,
    transaction_id,
    attributes[:],
  ).unwrap()
}

///|
test "property: bounded arbitrary input never crashes decoder" {
  @quickcheck.check(
    (input : Bytes) => {
      ignore(@protocol.decode_message(input[:]))
      true
    },
    count=256,
    max_size=256,
    seed=8489,
  )
}

///|
test "property: valid generated messages round trip" {
  @quickcheck.check(
    (input : (Bytes, UInt32, UInt32, UInt32)) => {
      let (value, method_number, class_number, attribute_seed) = input
      let message = generated_message(
        value, method_number, class_number, attribute_seed,
      )
      let encoded = @protocol.encode_message(message).unwrap()
      @protocol.decode_message(encoded[:]) == Ok(message)
    },
    count=256,
    max_size=64,
    seed=5769,
  )
}

///|
test "property: attribute traversal stays bounded" {
  @quickcheck.check(
    (body : Bytes) => {
      match @protocol.parse_attribute_frames(body[:]) {
        Ok(frames) => frames.length() <= body.length() / 4
        Err(_) => true
      }
    },
    count=256,
    max_size=256,
    seed=7983,
  )
}

///|
test "property: encoded length matches body size" {
  @quickcheck.check(
    (input : (Bytes, UInt32, UInt32, UInt32)) => {
      let (value, method_number, class_number, attribute_seed) = input
      let message = generated_message(
        value, method_number, class_number, attribute_seed,
      )
      let encoded = @protocol.encode_message(message).unwrap()
      let decoded_header = @protocol.decode_header(encoded[:]).unwrap()
      encoded.length() - @protocol.header_size == decoded_header.body_length()
    },
    count=256,
    max_size=64,
    seed=5780,
  )
}
