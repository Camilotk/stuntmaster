///|
/// When the server appends FINGERPRINT to what it sends. RFC 8489 leaves
/// the choice to the usage (§7); a basic server may use it but must not
/// require it (§12).
pub(all) enum FingerprintPolicy {
  /// Never append FINGERPRINT.
  NeverFingerprint
  /// Append FINGERPRINT exactly when the request carried one (default).
  MirrorRequest
  /// Always append FINGERPRINT (e.g. when multiplexed with other protocols).
  AlwaysFingerprint
} derive(Eq, @debug.Debug)

///|
/// Per-server response settings. Holds no credential store and no
/// randomness; authentication is configured separately.
pub struct ServerConfig {
  software : @protocol.WireText?
  fingerprint : FingerprintPolicy
} derive(Eq, @debug.Debug)

///|
/// `software` becomes the SOFTWARE attribute on every response (§6.3.1.1
/// says the server SHOULD add one).
pub fn ServerConfig::new(
  software? : @protocol.WireText,
  fingerprint? : FingerprintPolicy = MirrorRequest,
) -> ServerConfig {
  ServerConfig::{ software, fingerprint }
}

///|
pub fn ServerConfig::software(self : ServerConfig) -> @protocol.WireText? {
  self.software
}

///|
pub fn ServerConfig::fingerprint(self : ServerConfig) -> FingerprintPolicy {
  self.fingerprint
}

///|
/// The server's verdict for one datagram.
pub(all) enum ServerOutcome {
  /// Send these bytes back to the request's source (UDP) or on the same
  /// connection (TCP/TLS), per §6.3.1.2.
  Respond(Bytes)
  /// Send nothing.
  Drop(IgnoreReason)
} derive(Eq, @debug.Debug)

///|
/// Processes one inbound datagram as an unauthenticated Binding server
/// (RFC 8489 §6.3.1, §12). `source` is the request's source transport
/// address as observed by the server.
///
/// - A valid Binding request is answered with a success response whose
///   XOR-MAPPED-ADDRESS is `source` (no legacy MAPPED-ADDRESS, §14.1).
/// - A request with unknown comprehension-required attributes is answered
///   with 420 listing all of them in UNKNOWN-ATTRIBUTES.
/// - Indications and every `Ignore` case of `classify_inbound` send nothing.
///
/// Responses keep the request's method and transaction id, carry SOFTWARE
/// when configured and FINGERPRINT per `FingerprintPolicy`. If a response
/// cannot be encoded the server falls back to a 500 (Server Error).
pub fn process_binding_request(
  datagram : BytesView,
  source : @protocol.TransportAddress,
  config : ServerConfig,
) -> ServerOutcome {
  match classify_inbound(datagram) {
    Ignore(reason) => Drop(reason)
    ProcessIndication(_) => Drop(IndicationReceived)
    ProcessRequest(request) => {
      let id = request.header().transaction_id()
      let built = @protocol.build_binding_success_response(
        id,
        source,
        software_attributes(config),
      )
      finish_response(request, built, config)
    }
    RejectUnknownAttributes(request, unknown) => {
      let attributes = software_attributes(config)
      match @protocol.UnknownAttributes::new(unknown) {
        Ok(value) =>
          match @protocol.encode_unknown_attributes(value) {
            Ok(frame) => attributes.insert(0, frame)
            Err(_) => return server_error(request, config)
          }
        Err(_) => return server_error(request, config)
      }
      error_response(
        request, @protocol.error_unknown_attribute, attributes, config,
      )
    }
  }
}

///|
fn software_attributes(
  config : ServerConfig,
) -> Array[@protocol.AttributeFrame] {
  match config.software {
    None => []
    Some(text) =>
      match @protocol.encode_text_attribute(@protocol.Software(text)) {
        Ok(frame) => [frame]
        // A configured SOFTWARE that cannot be encoded is left out rather
        // than failing every response.
        Err(_) => []
      }
  }
}

///|
/// An error response with the standard reason phrase for `code`.
fn error_response(
  request : @protocol.Message,
  code : UInt,
  attributes : Array[@protocol.AttributeFrame],
  config : ServerConfig,
) -> ServerOutcome {
  let error_code = match @protocol.ErrorCode::standard(code) {
    Ok(value) => value
    Err(_) => return Drop(ResponseEncodingFailed)
  }
  let built = @protocol.build_binding_error_response(
    request.header().transaction_id(),
    error_code,
    attributes,
  )
  finish_response(request, built, config)
}

///|
/// 500 (Server Error): the fallback when the intended response cannot be
/// built. If even that fails, nothing is sent.
fn server_error(
  request : @protocol.Message,
  config : ServerConfig,
) -> ServerOutcome {
  let error_code = match
    @protocol.ErrorCode::standard(@protocol.error_server_error) {
    Ok(value) => value
    Err(_) => return Drop(ResponseEncodingFailed)
  }
  match
    @protocol.build_binding_error_response(
      request.header().transaction_id(),
      error_code,
      [],
    ) {
    Ok(message) =>
      match encode_with_fingerprint(request, message, config) {
        Some(bytes) => Respond(bytes)
        None => Drop(ResponseEncodingFailed)
      }
    Err(_) => Drop(ResponseEncodingFailed)
  }
}

///|
fn finish_response(
  request : @protocol.Message,
  built : Result[@protocol.Message, @protocol.BindingBuildError],
  config : ServerConfig,
) -> ServerOutcome {
  match built {
    Err(_) => server_error(request, config)
    Ok(message) =>
      match encode_with_fingerprint(request, message, config) {
        Some(bytes) => Respond(bytes)
        None => server_error(request, config)
      }
  }
}

///|
fn encode_with_fingerprint(
  request : @protocol.Message,
  response : @protocol.Message,
  config : ServerConfig,
) -> Bytes? {
  let bytes = match @protocol.encode_message(response) {
    Ok(value) => value
    Err(_) => return None
  }
  let wants_fingerprint = match config.fingerprint {
    NeverFingerprint => false
    AlwaysFingerprint => true
    MirrorRequest =>
      request.find_attribute(@protocol.attribute_fingerprint) is Some(_)
  }
  if !wants_fingerprint {
    return Some(bytes)
  }
  match @protocol.append_fingerprint(bytes[:]) {
    Ok(value) => Some(value)
    Err(_) => None
  }
}
