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
      finish_response(request, built, config, Unsigned)
    }
    RejectUnknownAttributes(request, unknown) =>
      unknown_attributes_response(request, unknown, config, Unsigned)
  }
}

///|
/// 420 (Unknown Attribute) listing every unknown comprehension-required
/// type in UNKNOWN-ATTRIBUTES (§6.3.1).
fn unknown_attributes_response(
  request : @protocol.Message,
  unknown : Array[UInt],
  config : ServerConfig,
  signer : ResponseSigner,
) -> ServerOutcome {
  let attributes = software_attributes(config)
  match @protocol.UnknownAttributes::new(unknown) {
    Ok(value) =>
      match @protocol.encode_unknown_attributes(value) {
        Ok(frame) => attributes.insert(0, frame)
        Err(_) => return server_error(request, config, signer)
      }
    Err(_) => return server_error(request, config, signer)
  }
  error_response(
    request, @protocol.error_unknown_attribute, attributes, config, signer,
  )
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
  signer : ResponseSigner,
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
  finish_response(request, built, config, signer)
}

///|
/// 500 (Server Error): the fallback when the intended response cannot be
/// built. If even that fails, nothing is sent.
fn server_error(
  request : @protocol.Message,
  config : ServerConfig,
  signer : ResponseSigner,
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
      match encode_response(request, message, config, signer) {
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
  signer : ResponseSigner,
) -> ServerOutcome {
  match built {
    Err(_) => server_error(request, config, signer)
    Ok(message) =>
      match encode_response(request, message, config, signer) {
        Some(bytes) => Respond(bytes)
        None => server_error(request, config, signer)
      }
  }
}

///|
/// Encodes `response`, appends its integrity attribute per `signer`, then
/// FINGERPRINT per the policy — in the order §6.3 requires.
fn encode_response(
  request : @protocol.Message,
  response : @protocol.Message,
  config : ServerConfig,
  signer : ResponseSigner,
) -> Bytes? {
  let encoded = match @protocol.encode_message(response) {
    Ok(value) => value
    Err(_) => return None
  }
  let bytes = match signer.sign(encoded) {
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

///|
/// How a response is authenticated: not at all, or with the same integrity
/// algorithm and key that authenticated the request (§9.1.3, §9.2.4).
priv enum ResponseSigner {
  Unsigned
  ShortTermSha1(@protocol.ShortTermCredential)
  ShortTermSha256(@protocol.ShortTermCredential)
  LongTermSha1(@protocol.LongTermCredentialKey)
  LongTermSha256(@protocol.LongTermCredentialKey)
}

///|
fn ResponseSigner::sign(
  self : ResponseSigner,
  encoded : Bytes,
) -> Result[Bytes, @protocol.AuthenticationError] {
  match self {
    Unsigned => Ok(encoded)
    ShortTermSha1(credential) => credential.append_message_integrity(encoded[:])
    ShortTermSha256(credential) =>
      credential.append_message_integrity_sha256(encoded[:])
    LongTermSha1(key) => key.append_message_integrity(encoded[:])
    LongTermSha256(key) => key.append_message_integrity_sha256(encoded[:])
  }
}
