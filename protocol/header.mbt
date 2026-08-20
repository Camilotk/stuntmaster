///|
pub struct Header {
  stun_method : Method
  message_class : MessageClass
  body_length : Int
  transaction_id : TransactionId
} derive(Eq, @debug.Debug)

///|
pub(all) enum DecodeError {
  HeaderTooShort
  InvalidMessageType(MessageTypeError)
  InvalidMagicCookie
  MisalignedBodyLength
  TruncatedBody
} derive(Eq, @debug.Debug)

///|
pub fn Header::stun_method(self : Header) -> Method {
  self.stun_method
}

///|
pub fn Header::message_class(self : Header) -> MessageClass {
  self.message_class
}

///|
pub fn Header::body_length(self : Header) -> Int {
  self.body_length
}

///|
pub fn Header::transaction_id(self : Header) -> TransactionId {
  self.transaction_id
}

///|
pub fn decode_header(input : BytesView) -> Result[Header, DecodeError] {
  if input.length() < header_size {
    return Err(HeaderTooShort)
  }
  let encoded_type = match read_u16(input, 0) {
    Ok(value) => value
    Err(_) => return Err(HeaderTooShort)
  }
  let (stun_method, message_class) = match decode_message_type(encoded_type) {
    Ok(message_type) => message_type
    Err(error) => return Err(InvalidMessageType(error))
  }
  let encoded_cookie = match read_u32(input, 4) {
    Ok(value) => value
    Err(_) => return Err(HeaderTooShort)
  }
  if encoded_cookie != magic_cookie {
    return Err(InvalidMagicCookie)
  }
  let body_length = match read_u16(input, 2) {
    Ok(value) => value.reinterpret_as_int()
    Err(_) => return Err(HeaderTooShort)
  }
  if (body_length & 3) != 0 {
    return Err(MisalignedBodyLength)
  }
  if input.length() - header_size < body_length {
    return Err(TruncatedBody)
  }
  let transaction_id = TransactionId::{ bytes: input[8:20].to_owned() }
  Ok(Header::{ stun_method, message_class, body_length, transaction_id })
}
