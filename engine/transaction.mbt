///|
/// Identifies a transaction started with `start_transaction` (or the
/// Binding wrappers) so a caller can tell which transaction a later `Effect`
/// refers to. It holds the transaction's stable logical id, which survives
/// challenge retries.
#derive(Eq, @debug.Debug)
pub struct TransactionHandle {
  transaction_id : @protocol.TransactionId
}

///|
pub fn TransactionHandle::transaction_id(
  self : TransactionHandle,
) -> @protocol.TransactionId {
  self.transaction_id
}

///|
/// The handle `start_binding`/`start_authenticated_binding` return.
pub type BindingHandle = TransactionHandle

///|
#derive(Eq, @debug.Debug)
pub(all) enum StartTransactionError {
  EncodeFailed(@protocol.EncodeError)
  AuthenticationSetupFailed(@protocol.AuthenticationError)
  /// The request's own attributes include one the engine adds itself
  /// (`engine_owned_attribute_types`).
  ReservedAttribute(UInt32)
  /// One of the transaction's ids is already held by a tracked transaction;
  /// nothing was sent.
  DuplicateTransactionId
  /// FINGERPRINT could not be appended (for example, the caller's
  /// attributes already end in one).
  FingerprintFailed(@protocol.FingerprintError)
}

///|
/// Attributes the engine adds to requests itself and so refuses in a
/// caller's request attributes: the credential attributes (RFC 8489
/// §9.1.2, §9.2.5) and FINGERPRINT, which must come after them (§14.7).
let engine_owned_attribute_types : ReadOnlyArray[UInt32] = ReadOnlyArray::from_array([
    @protocol.attribute_username, @protocol.attribute_userhash, @protocol.attribute_realm,
    @protocol.attribute_nonce, @protocol.attribute_password_algorithm, @protocol.attribute_password_algorithms,
    @protocol.attribute_message_integrity, @protocol.attribute_message_integrity_sha256,
    @protocol.attribute_fingerprint,
  ],
)

///|
/// Whether the engine adds attributes of this type itself and so refuses
/// them from a caller (`ReservedAttribute`): the credential attributes and
/// FINGERPRINT. A driver building messages around the engine applies the
/// same rule.
pub fn is_engine_owned_attribute(attribute_type : UInt32) -> Bool {
  engine_owned_attribute_types.contains(attribute_type)
}

///|
/// Encodes a request (or indication) of `stun_method` carrying
/// `attributes`, in order.
fn build_request(
  stun_method : @protocol.Method,
  message_class : @protocol.MessageClass,
  transaction_id : @protocol.TransactionId,
  attributes : ArrayView[@protocol.AttributeFrame],
) -> Result[Bytes, @protocol.EncodeError] {
  match
    @protocol.Message::new(
      stun_method, message_class, transaction_id, attributes,
    ) {
    Ok(message) => @protocol.encode_message(message)
    Err(error) => Err(error)
  }
}

///|
/// Starts a request/response transaction of any method — Binding, or a
/// method a usage defines (TURN's Allocate, Refresh, ...). `attributes` are
/// the request's own attributes; the engine adds the credential attributes
/// after them and signs (RFC 8489 §9.1.2), and for a long-term credential
/// every challenge retry re-sends *this* request — same method, same
/// attributes — with fresh credentials (§9.2.5). Credential attributes and
/// FINGERPRINT are refused here (`ReservedAttribute`): the engine owns them.
///
/// Responses are correlated by transaction id and method; declare any
/// attribute types the usage's responses carry with
/// `Engine::new(additional_known_attributes~)`.
///
/// `reliability` says whether `destination` is reached over UDP/DTLS
/// (`Unreliable`, the default) or TCP/TLS (`Reliable`; pair it with
/// `reliable_transport_policy`). `fingerprint` appends FINGERPRINT to every
/// request sent, retries included (RFC 8489 §7). For `LongTerm`, `generate_id` is called
/// `1 + default_max_challenge_retries + default_max_stale_nonce_retries`
/// times, once per request that may be sent (RFC 8489 §5: every request
/// needs a new id); `DuplicateTransactionId` is returned if any is already
/// held by a tracked transaction.
pub fn start_transaction(
  engine : Engine,
  generate_id : TransactionIdSource,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
  policy : RetransmissionPolicy,
  credential : CredentialConfig,
  reliability~ : TransportReliability = Unreliable,
  fingerprint~ : Bool = false,
  session? : LongTermSession,
) -> Result[(TransactionHandle, Array[Effect]), StartTransactionError] {
  for attribute in attributes {
    if engine_owned_attribute_types.contains(attribute.attribute_type()) {
      return Err(ReservedAttribute(attribute.attribute_type()))
    }
  }
  let transaction_id = generate_id()
  // RFC 8489 §9.2.3.2: with an established session the request carries the
  // cached credentials from the start; without one the first request goes
  // out bare (§9.2.3.1).
  let session = match session {
    Some(session) if session.matches(credential) => Some(session)
    _ => None
  }
  let signed = match credential {
    LongTerm(username, password) if session is Some(session) =>
      match
        sign_long_term_request(
          stun_method,
          transaction_id,
          attributes,
          username,
          password,
          session.realm,
          session.nonce,
          session.negotiated,
          false,
        ) {
        Ok(value) => value
        Err(error) => return Err(error)
      }
    NoCredential | LongTerm(_, _) =>
      match build_request(stun_method, Request, transaction_id, attributes) {
        Ok(value) => value
        Err(error) => return Err(EncodeFailed(error))
      }
    ShortTermWithUsername(username, password) =>
      match
        sign_short_term_with_username(
          stun_method, transaction_id, attributes, username, password,
        ) {
        Ok(value) => value
        Err(error) => return Err(error)
      }
    ShortTerm(password) => {
      let encoded = match
        build_request(stun_method, Request, transaction_id, attributes) {
        Ok(value) => value
        Err(error) => return Err(EncodeFailed(error))
      }
      match
        @protocol.ShortTermCredential::new(password[:]).append_message_integrity(
          encoded[:],
        ) {
        Ok(value) => value
        Err(error) => return Err(AuthenticationSetupFailed(error))
      }
    }
  }
  let signed = if fingerprint {
    match @protocol.append_fingerprint(signed[:]) {
      Ok(value) => value
      Err(error) => return Err(FingerprintFailed(error))
    }
  } else {
    signed
  }
  // Every challenge retry needs its own transaction id (RFC 8489 §5); the
  // engine has no randomness, so draw them now. Only long-term credentials
  // are ever challenged.
  let retry_ids : Array[@protocol.TransactionId] = match credential {
    LongTerm(_, _) =>
      Array::makei(
        default_max_challenge_retries + default_max_stale_nonce_retries,
        fn(_) { generate_id() },
      )
    NoCredential | ShortTerm(_) | ShortTermWithUsername(_, _) => []
  }
  let challenge_retry_limit = match credential {
    LongTerm(_, _) => default_max_challenge_retries
    NoCredential | ShortTerm(_) | ShortTermWithUsername(_, _) => 0
  }
  let request = OutboundRequest::new(
      transaction_id, stun_method, destination, signed, policy, credential, challenge_retry_limit,
    )
    .with_request_attributes(attributes)
    .with_retry_transaction_ids(retry_ids)
    .with_transport_reliability(reliability)
    .with_fingerprint(fingerprint)
  let request = match session {
    Some(session) => request.with_long_term_session(session)
    None => request
  }
  let effects = engine.handle(SendRequested(request))
  if effects.is_empty() {
    Err(DuplicateTransactionId)
  } else {
    Ok((TransactionHandle::{ transaction_id, }, effects))
  }
}

///|
/// Builds an indication of any method (Binding keepalives, a usage's own
/// indications such as TURN's Send) toward `destination`. Indications are
/// fire-and-forget (RFC 8489 §6.2.1: never retransmitted, never answered),
/// so nothing is tracked: the result is the single `SendDatagram` to
/// execute, and no engine state is touched.
pub fn send_indication(
  generate_id : TransactionIdSource,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
) -> Result[Array[Effect], @protocol.EncodeError] {
  match build_request(stun_method, Indication, generate_id(), attributes) {
    Ok(bytes) => Ok([SendDatagram(bytes, destination)])
    Err(error) => Err(error)
  }
}

///|
/// Builds an indication protected by the short-term credential mechanism
/// (RFC 8489 §9.1.2: "For a request or indication message, the agent MUST
/// include the USERNAME, MESSAGE-INTEGRITY-SHA256, and MESSAGE-INTEGRITY
/// attributes"): the caller's attributes, then USERNAME, MESSAGE-INTEGRITY
/// and MESSAGE-INTEGRITY-SHA256, then FINGERPRINT when `fingerprint` is set
/// (§7). Like `start_transaction`, it refuses caller attributes the engine
/// owns. Long-term credentials cannot protect indications (§9.2), so there
/// is no long-term counterpart.
pub fn send_short_term_indication(
  generate_id : TransactionIdSource,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
  username : String,
  password : Bytes,
  fingerprint~ : Bool = false,
) -> Result[Array[Effect], StartTransactionError] {
  for attribute in attributes {
    if engine_owned_attribute_types.contains(attribute.attribute_type()) {
      return Err(ReservedAttribute(attribute.attribute_type()))
    }
  }
  let signed = match
    sign_short_term_with_username(
      message_class=Indication,
      stun_method,
      generate_id(),
      attributes,
      username,
      password,
    ) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let sent = if fingerprint {
    match @protocol.append_fingerprint(signed[:]) {
      Ok(value) => value
      Err(error) => return Err(FingerprintFailed(error))
    }
  } else {
    signed
  }
  Ok([SendDatagram(sent, destination)])
}
