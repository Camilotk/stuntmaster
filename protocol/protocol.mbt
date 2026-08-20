///|
pub struct ProtocolPackage {}

///|
let _protocol_package : ProtocolPackage = ProtocolPackage::{  }

///|
pub let header_size = 20

///|
pub let transaction_id_size = 12

///|
pub let magic_cookie : UInt = 0x2112A442U

///|
pub(all) enum MessageClass {
  Request
  Indication
  SuccessResponse
  ErrorResponse
} derive(Eq, @debug.Debug)

///|
pub(all) enum Method {
  Binding
  Unknown(UInt)
} derive(Eq, @debug.Debug)
