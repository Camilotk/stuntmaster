///|
/// What a server should do with one inbound datagram, decided before any
/// method-specific processing (RFC 8489 §6.3, §6.3.1, §6.3.2).
#derive(Eq, @debug.Debug)
pub(all) enum Inbound {
  /// A request for a supported method with no unknown
  /// comprehension-required attributes; carries the message's processing
  /// view (`Message::processing_view`, RFC 8489 §9).
  ProcessRequest(@protocol.Message)
  /// An indication for a supported method that passed every check. It is
  /// never answered.
  ProcessIndication(@protocol.Message)
  /// A request carrying comprehension-required attributes the server does
  /// not understand: answer 420 with these types in UNKNOWN-ATTRIBUTES
  /// (§6.3.1), in first-occurrence order.
  RejectUnknownAttributes(@protocol.Message, Array[UInt32])
  /// Silently discard: nothing is sent back.
  Ignore(IgnoreReason)
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum IgnoreReason {
  /// Not a well-formed STUN message (§6.3).
  Undecodable(@protocol.DecodeError)
  /// A success or error response; a server keeps no client transactions.
  UnexpectedResponse
  /// The method is not one the server supports (§6.3 discards these
  /// silently — no error code is defined for an unknown method).
  UnsupportedMethod(@protocol.Method)
  /// A FINGERPRINT is present but does not verify, or is absent while
  /// `ServerConfig` requires one (§6.3, §7).
  BadFingerprint
  /// An indication with unknown comprehension-required attributes
  /// (§6.3.2: discarded and processing ceases).
  UnknownAttributesInIndication(Array[UInt32])
  /// A valid indication: indications are never answered (§6.3.2).
  IndicationReceived
  /// No response, not even a 500, could be encoded.
  ResponseEncodingFailed
  /// An indication failed the short-term credential checks and is silently
  /// discarded (RFC 8489 §9.1.3).
  UnauthenticatedIndication
  /// A usage handler passed an attribute the server adds itself (USERNAME,
  /// USERHASH, MESSAGE-INTEGRITY(-SHA256), FINGERPRINT) to
  /// `AdmittedRequest::respond_success`/`respond_error`; nothing is sent.
  ReservedResponseAttribute(UInt32)
}

///|
/// Methods this server processes. Only Binding is defined by RFC 8489.
pub let supported_methods : ReadOnlyArray[@protocol.Method] = ReadOnlyArray::from_array([
    @protocol.Binding,
  ],
)

///|
/// Classifies `datagram` per RFC 8489 §6.3: undecodable messages, responses,
/// unsupported methods and bad FINGERPRINTs are discarded; a request with
/// unknown comprehension-required attributes must be answered with 420; an
/// indication with them is discarded. Supported methods and understood
/// attribute types are RFC 8489's plus those `config` declares
/// (`ServerConfig::new`'s `additional_*`). FINGERPRINT is checked when present, and required only
/// when `config` says so (`require_fingerprint`, for a usage that uses the
/// mechanism, §7; a server that must serve RFC 3489 clients cannot, §12). The returned message is the
/// processing view (`Message::processing_view`): attributes after the
/// integrity attribute, other than the §9 exceptions, are already gone.
pub fn classify_inbound(
  datagram : BytesView,
  config~ : ServerConfig = ServerConfig::new(),
) -> Inbound {
  let message = match @protocol.decode_message(datagram) {
    // RFC 8489 §9: attributes after the integrity attribute are ignored,
    // so classification and all later processing use the processing view.
    Ok(value) => value.processing_view()
    Err(error) => return Ignore(Undecodable(error))
  }
  let header = message.header()
  match header.message_class() {
    @protocol.SuccessResponse | @protocol.ErrorResponse =>
      return Ignore(UnexpectedResponse)
    _ => ()
  }
  if !config.methods.contains(header.stun_method()) {
    return Ignore(UnsupportedMethod(header.stun_method()))
  }
  match message.find_attribute(@protocol.attribute_fingerprint) {
    Some(_) if @protocol.verify_fingerprint(datagram) is Err(_) =>
      return Ignore(BadFingerprint)
    None if config.require_fingerprint => return Ignore(BadFingerprint)
    _ => ()
  }
  let unknown = message.unknown_comprehension_required(config.known_attributes)
  match (header.message_class(), unknown) {
    (@protocol.Request, []) => ProcessRequest(message)
    (@protocol.Request, _) => RejectUnknownAttributes(message, unknown)
    (_, []) => ProcessIndication(message)
    (_, _) => Ignore(UnknownAttributesInIndication(unknown))
  }
}
