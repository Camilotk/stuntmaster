///|
/// The transport protocol of a 5-tuple. Only `Udp` is driven today; `Tcp`
/// and `Tls` are reserved for the stream transports.
#derive(Eq, Debug)
pub(all) enum TransportProtocol {
  Udp
  Tcp
  Tls
}

///|
/// One received datagram with its 5-tuple: `source` (the remote address),
/// `local_address` (the address the socket is bound to) and `protocol`.
///
/// `local_address` is the bound address. A socket bound to a wildcard address
/// (`0.0.0.0`, `::`) reports the wildcard, because the socket layer does not
/// expose the per-datagram destination address. Bind a specific address when
/// the exact 5-tuple matters, as it does for a TURN allocation.
#derive(Debug)
pub struct Datagram {
  data : Bytes
  source : @protocol.TransportAddress
  local_address : @protocol.TransportAddress
  protocol : TransportProtocol
  /// The socket's own view of `source`, IPv6 zone included, so a reply
  /// reaches a link-local peer even though `source` cannot carry the zone.
  priv reply_to : @socket.Addr
}

///|
pub fn Datagram::data(self : Datagram) -> Bytes {
  self.data
}

///|
pub fn Datagram::source(self : Datagram) -> @protocol.TransportAddress {
  self.source
}

///|
pub fn Datagram::local_address(self : Datagram) -> @protocol.TransportAddress {
  self.local_address
}

///|
pub fn Datagram::protocol(self : Datagram) -> TransportProtocol {
  self.protocol
}

///|
/// A STUN response that completed a transaction, with the 5-tuple it
/// arrived on. ICE compares `source` with the request's destination (the
/// RFC 8445 §7.2.5.2.1 symmetry check) and learns peer-reflexive candidates
/// from it.
#derive(Debug)
pub struct Response {
  message : @protocol.Message
  source : @protocol.TransportAddress
  local_address : @protocol.TransportAddress
}

///|
/// The response's processing view (RFC 8489 §9; see
/// `@protocol.Message::processing_view`).
pub fn Response::message(self : Response) -> @protocol.Message {
  self.message
}

///|
pub fn Response::source(self : Response) -> @protocol.TransportAddress {
  self.source
}

///|
pub fn Response::local_address(self : Response) -> @protocol.TransportAddress {
  self.local_address
}
