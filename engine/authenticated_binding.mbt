///|
/// Credential input for a Binding transaction, modeled as engine
/// configuration passed per-transaction (not global state) so multiple
/// concurrent transactions can use different credentials.
pub(all) enum CredentialConfig {
  /// No authentication: the plain unauthenticated Binding flow.
  NoCredential
  /// Short-term credential: `MESSAGE-INTEGRITY` is attached to the request
  /// up front, since the key (the password) needs no realm/nonce from a
  /// challenge round trip.
  ShortTerm(Bytes)
  /// Long-term credential (username, password): the initial request is
  /// sent unauthenticated, and a `401`/`438` challenge is answered with a
  /// signed retry carrying the server's `REALM`/`NONCE`.
  ///
  /// `username`/`password` are used as given — this does not apply
  /// OpaqueString or legacy SASLprep processing, matching
  /// `protocol.LongTermCredentialKey::from_credentials`'s own documented
  /// constraint. Callers needing that normalization must apply it before
  /// constructing this variant.
  LongTerm(String, String)
} derive(Eq, @debug.Debug)

///|
/// How many times a long-term-credential transaction will answer a
/// `401`/`438` challenge with a retry before treating it as a hard
/// authentication failure. Bounds the classic stale-nonce ping-pong.
pub let default_max_challenge_retries : Int = 1

///|
pub(all) enum AuthenticatedBindingError {
  EncodeFailed(@protocol.EncodeError)
  AuthenticationSetupFailed(@protocol.AuthenticationError)
  /// See `StartBindingError::DuplicateTransactionId`.
  DuplicateTransactionId
} derive(Eq, @debug.Debug)

///|
/// Starts a Binding transaction carrying `credential`. For `ShortTerm`,
/// `MESSAGE-INTEGRITY` is attached immediately. For `LongTerm`, the initial
/// request is sent bare, expecting a challenge (`Engine::handle_message_received`
/// -> `maybe_retry_challenge` handles the retry when it arrives).
pub fn start_authenticated_binding(
  engine : Engine,
  generate_id : TransactionIdSource,
  destination : @protocol.TransportAddress,
  policy : RetransmissionPolicy,
  credential : CredentialConfig,
) -> Result[(BindingHandle, Array[Effect]), AuthenticatedBindingError] {
  let transaction_id = generate_id()
  let empty_attributes : Array[@protocol.AttributeFrame] = []
  let encoded = match
    build_binding_request(transaction_id, empty_attributes[:]) {
    Ok(value) => value
    Err(error) => return Err(EncodeFailed(error))
  }
  let signed = match credential {
    NoCredential => encoded
    LongTerm(_, _) => encoded
    ShortTerm(password) => {
      let short_term_credential = @protocol.ShortTermCredential::new(
        password[:],
      )
      match short_term_credential.append_message_integrity(encoded[:]) {
        Ok(value) => value
        Err(error) => return Err(AuthenticationSetupFailed(error))
      }
    }
  }
  let request = OutboundRequest::new(
    transaction_id,
    Binding,
    destination,
    signed,
    policy,
    credential,
    default_max_challenge_retries,
  )
  let effects = engine.handle(SendRequested(request))
  if effects.is_empty() {
    Err(DuplicateTransactionId)
  } else {
    Ok((BindingHandle::{ transaction_id, }, effects))
  }
}

///|
/// Whether a correlated response may be treated as genuine given
/// `transaction`'s credential. `NoCredential` has nothing to check and
/// always passes. `ShortTerm` verifies every response from the start (the
/// key is known immediately, no challenge round trip). `LongTerm` verifies
/// once a key has been established (`transaction.realm` set by a prior
/// `retry_with_challenge`); the very first `401`/`438`, before any key
/// exists, is necessarily unauthenticated per RFC 8489 §9.2 and passes
/// through unverified. A response that fails verification is silently
/// dropped by the caller rather than failing the transaction — an attacker
/// who cannot forge a valid MESSAGE-INTEGRITY gets no leverage over an
/// authenticated transaction's outcome (spoofed success, spoofed failure,
/// or draining the challenge-retry budget).
fn verify_response_integrity(
  transaction : Transaction,
  raw_bytes : Bytes,
) -> Bool {
  match transaction.credential {
    NoCredential => true
    ShortTerm(password) => {
      let credential = @protocol.ShortTermCredential::new(password[:])
      match credential.verify_preferred_message_integrity(raw_bytes[:]) {
        Ok(_) => true
        Err(_) => false
      }
    }
    LongTerm(_, _) =>
      match established_long_term_key(transaction) {
        None => true
        Some(key) =>
          match key.verify_preferred_message_integrity(raw_bytes[:]) {
            Ok(_) => true
            Err(_) => false
          }
      }
  }
}

///|
/// Recomputes the long-term key from `transaction.credential` and the realm
/// a prior challenge established, rather than caching the derived
/// `LongTermCredentialKey` itself (which carries no `Eq`/`Debug`, unlike
/// every other `Transaction` field). Returns `None` before any challenge
/// has been answered.
fn established_long_term_key(
  transaction : Transaction,
) -> @protocol.LongTermCredentialKey? {
  let (username, password) = match transaction.credential {
    LongTerm(username, password) => (username, password)
    NoCredential | ShortTerm(_) => return None
  }
  match transaction.realm {
    None => None
    Some(realm_wire) =>
      match decode_utf8(realm_wire.bytes()) {
        Err(_) => None
        Ok(realm_string) =>
          Some(
            @protocol.LongTermCredentialKey::from_credentials(
              username, realm_string, password,
            ),
          )
      }
  }
}

///|
/// Extension point called from `binding.mbt::handle_error_response` for
/// every correlated STUN error response. Returns `None` (defer to the
/// plain failure path) unless `transaction` carries a `LongTerm` credential
/// and `message` is a fresh, retryable `401`/`438` challenge.
fn maybe_retry_challenge(
  transaction : Transaction,
  message : @protocol.Message,
) -> Array[Effect]? {
  let (username, password) = match transaction.credential {
    LongTerm(username, password) => (username, password)
    NoCredential | ShortTerm(_) => return None
  }
  let error_code = match find_error_code(message) {
    Some(value) => value
    None => return None
  }
  if error_code.code() != @protocol.error_unauthenticated &&
    error_code.code() != @protocol.error_stale_nonce {
    return None
  }
  if transaction.challenge_retries >= transaction.challenge_retry_limit {
    let cancel = transaction.cancel_current_timer()
    transaction.state = Failed
    return Some(
      cancel.add([
        EmitProtocolError(transaction.transaction_id, AuthenticationFailed),
      ]),
    )
  }
  match retry_with_challenge(transaction, message, username, password) {
    Err(_) => None
    Ok(effects) => Some(effects)
  }
}

///|
fn decode_utf8(bytes : Bytes) -> Result[String, Unit] {
  try @utf8.decode(bytes[:]) catch {
    _ => Err(())
  } noraise {
    value => Ok(value)
  }
}

///|
fn find_text_value(
  message : @protocol.Message,
  attribute_type : UInt,
) -> @protocol.WireText? {
  match message.find_attribute(attribute_type) {
    Some(attribute) =>
      match @protocol.WireText::from_bytes(attribute.value().to_owned()) {
        Ok(text) => Some(text)
        Err(_) => None
      }
    None => None
  }
}

///|
fn build_challenge_attributes(
  username : @protocol.WireText,
  realm : @protocol.WireText,
  nonce : @protocol.WireText,
) -> Result[Array[@protocol.AttributeFrame], @protocol.EncodeError] {
  let attributes : Array[@protocol.AttributeFrame] = []
  match @protocol.encode_text_attribute(Username(username)) {
    Ok(frame) => attributes.push(frame)
    Err(error) => return Err(error)
  }
  match @protocol.encode_text_attribute(Realm(realm)) {
    Ok(frame) => attributes.push(frame)
    Err(error) => return Err(error)
  }
  match @protocol.encode_text_attribute(Nonce(nonce)) {
    Ok(frame) => attributes.push(frame)
    Err(error) => return Err(error)
  }
  Ok(attributes)
}

///|
/// Rebuilds and resends `transaction`'s request with `USERNAME`, `REALM`,
/// `NONCE`, and `MESSAGE-INTEGRITY` derived from the challenge, reusing the
/// same transaction id and record (see `timer_guard.mbt` on why the
/// generation bump keeps this safe against the superseded pre-challenge
/// timer). `Err` signals a malformed challenge (missing/undecodable
/// `REALM`/`NONCE`), which the caller treats as non-retryable.
fn retry_with_challenge(
  transaction : Transaction,
  message : @protocol.Message,
  username : String,
  password : String,
) -> Result[Array[Effect], Unit] {
  let realm_wire = match find_text_value(message, 0x0014U) {
    Some(value) => value
    None => return Err(())
  }
  let nonce_wire = match find_text_value(message, 0x0015U) {
    Some(value) => value
    None => return Err(())
  }
  let realm_string = match decode_utf8(realm_wire.bytes()) {
    Ok(value) => value
    Err(_) => return Err(())
  }
  let key = @protocol.LongTermCredentialKey::from_credentials(
    username, realm_string, password,
  )
  let username_wire = match
    @protocol.WireText::from_bytes(@utf8.encode(username)) {
    Ok(value) => value
    Err(_) => return Err(())
  }
  let attributes = match
    build_challenge_attributes(username_wire, realm_wire, nonce_wire) {
    Ok(value) => value
    Err(_) => return Err(())
  }
  let encoded = match
    build_binding_request(transaction.transaction_id, attributes[:]) {
    Ok(value) => value
    Err(_) => return Err(())
  }
  let signed = match key.append_message_integrity(encoded[:]) {
    Ok(value) => value
    Err(_) => return Err(())
  }
  transaction.request = signed
  transaction.retransmit_count = 0
  transaction.challenge_retries = transaction.challenge_retries + 1
  transaction.realm = Some(realm_wire)
  let cancel = transaction.cancel_current_timer()
  Ok(cancel.add(start_transmission(transaction)))
}
