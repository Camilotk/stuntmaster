///|
pub struct ProtocolPackage {}

///|
let _protocol_package : ProtocolPackage = ProtocolPackage::{ }

///|
pub let header_size = 20

///|
pub let transaction_id_size = 12

///|
pub let magic_cookie : UInt32 = 0x2112A442U

///|
#derive(Eq, @debug.Debug)
pub(all) enum MessageClass {
  Request
  Indication
  SuccessResponse
  ErrorResponse
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum Method {
  Binding
  Unknown(UInt32)
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum MessageTypeError {
  InvalidLeadingBits
  MethodOutOfRange
}

///|
fn method_number(stun_method : Method) -> UInt32 {
  match stun_method {
    Binding => 1U
    Unknown(number) => number
  }
}

///|
/// The 12-bit method number (RFC 8489 §5, §18.2). `Binding` is `0x001`.
pub fn Method::number(self : Method) -> UInt32 {
  method_number(self)
}

///|
/// Canonical constructor: maps known numbers to their named variant so that
/// `Method::from_number(1) == Binding` rather than `Unknown(1)`. Numbers
/// above the 12-bit range are preserved and rejected later by the codec
/// (`MethodOutOfRange`).
pub fn Method::from_number(number : UInt32) -> Method {
  if number == 1U {
    Binding
  } else {
    Unknown(number)
  }
}

///|
pub fn encode_message_type(
  stun_method : Method,
  message_class : MessageClass,
) -> Result[UInt32, MessageTypeError] {
  let number = method_number(stun_method)
  if number > 0x0FFFU {
    Err(MethodOutOfRange)
  } else {
    let class_bits = match message_class {
      Request => 0U
      Indication => 1U
      SuccessResponse => 2U
      ErrorResponse => 3U
    }
    Ok(
      (number & 0x000FU) |
      ((class_bits & 0x0001U) << 4) |
      ((number & 0x0070U) << 1) |
      ((class_bits & 0x0002U) << 7) |
      ((number & 0x0F80U) << 2),
    )
  }
}

///|
pub fn decode_message_type(
  encoded : UInt32,
) -> Result[(Method, MessageClass), MessageTypeError] {
  if (encoded & 0xC000U) != 0U {
    Err(InvalidLeadingBits)
  } else {
    let number = (encoded & 0x000FU) |
      ((encoded & 0x00E0U) >> 1) |
      ((encoded & 0x3E00U) >> 2)
    let stun_method = Method::from_number(number)
    let message_class = match
      ((encoded >> 4) & 0x0001U) | ((encoded >> 7) & 0x0002U) {
      0U => Request
      1U => Indication
      2U => SuccessResponse
      _ => ErrorResponse
    }
    Ok((stun_method, message_class))
  }
}

///|
#derive(Eq, @debug.Debug)
pub struct TransactionId {
  bytes : Bytes
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum TransactionIdError {
  InvalidLength
}

///|
pub fn TransactionId::from_bytes(
  bytes : Bytes,
) -> Result[TransactionId, TransactionIdError] {
  if bytes.length() != transaction_id_size {
    Err(InvalidLength)
  } else {
    Ok(TransactionId::{ bytes, })
  }
}
