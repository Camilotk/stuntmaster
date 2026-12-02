///|
/// Where a `300 Try Alternate` response redirects the client (RFC 8489 §10):
/// the ALTERNATE-SERVER addresses plus, for (D)TLS, the ALTERNATE-DOMAIN the
/// client must authenticate the alternate server's certificate against.
#derive(Eq, @debug.Debug)
pub struct AlternateServer {
  address : @protocol.TransportAddress
  addresses : Array[@protocol.TransportAddress]
  domain : @protocol.AlternateDomain?
}

///|
/// The first ALTERNATE-SERVER: the mandatory one, of the request's address
/// family (RFC 8489 §10).
pub fn AlternateServer::address(
  self : AlternateServer,
) -> @protocol.TransportAddress {
  self.address
}

///|
/// Every ALTERNATE-SERVER in the response, in order: the mandatory one
/// first, then any the server added — RFC 8489 §10 suggests one of the
/// other address family — so the client can pick the family it can reach.
pub fn AlternateServer::addresses(
  self : AlternateServer,
) -> Array[@protocol.TransportAddress] {
  self.addresses.copy()
}

///|
pub fn AlternateServer::domain(
  self : AlternateServer,
) -> @protocol.AlternateDomain? {
  self.domain
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum AlternateServerError {
  /// The message is not an error response with code 300.
  NotTryAlternate
  /// A 300 response without ALTERNATE-SERVER.
  MissingAlternateServer
  AlternateServerDecodeFailed(@protocol.AddressError)
  AlternateDomainDecodeFailed(@protocol.AttributeValueError)
}

///|
/// Reads the redirect target out of a `300 Try Alternate` error response.
/// This is a parser only: RFC 8489 §14.8 requires the 300's integrity to be
/// validated before redirecting, so apply it only to an authenticated
/// response. The engine never follows a redirect itself (it holds no
/// defaults and starts no transactions on its own); it reports an
/// authenticated, well-formed 300 as `ProtocolErrorReason::TryAlternate`,
/// and the caller decides whether to start a new transaction toward
/// `AlternateServer::address`.
pub fn extract_alternate_server(
  message : @protocol.Message,
) -> Result[AlternateServer, AlternateServerError] {
  if message.header().message_class() != @protocol.ErrorResponse {
    return Err(NotTryAlternate)
  }
  match find_error_code(message) {
    Some(error_code) if error_code.code() == @protocol.error_try_alternate => ()
    _ => return Err(NotTryAlternate)
  }
  let addresses = []
  for frame in message.attributes() {
    if frame.attribute_type() == @protocol.attribute_alternate_server {
      match @protocol.decode_alternate_server(frame) {
        Ok(value) => addresses.push(value)
        // A 300 is authenticated before it is acted on, so a malformed
        // address is the server's error, not noise to skip.
        Err(error) => return Err(AlternateServerDecodeFailed(error))
      }
    }
  }
  guard addresses is [address, ..] else { return Err(MissingAlternateServer) }
  let domain = match
    message.find_attribute(@protocol.attribute_alternate_domain) {
    None => None
    Some(frame) =>
      match @protocol.decode_alternate_domain(frame) {
        Ok(value) => Some(value)
        Err(error) => return Err(AlternateDomainDecodeFailed(error))
      }
  }
  Ok(AlternateServer::{ address, addresses, domain, })
}
