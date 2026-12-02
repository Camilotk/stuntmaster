///|
/// Credential input for a Binding transaction, modeled as engine
/// configuration passed per-transaction (not global state) so multiple
/// concurrent transactions can use different credentials.
#derive(Eq, @debug.Debug)
pub(all) enum CredentialConfig {
  /// No authentication: the plain unauthenticated Binding flow.
  NoCredential
  /// **Deprecated — use `ShortTermWithUsername`.** Kept only for source
  /// compatibility and scheduled for removal before 1.0. The request
  /// carries only MESSAGE-INTEGRITY and no USERNAME, so an RFC 8489
  /// server rejects it with 400 (§9.1.2 requires USERNAME,
  /// MESSAGE-INTEGRITY and MESSAGE-INTEGRITY-SHA256). The toolchain cannot
  /// mark an enum variant `#deprecated`, so this comment is the notice.
  ShortTerm(Bytes)
  /// Short-term credential (username, password) as RFC 8489 §9.1.2 requires
  /// it: the request carries USERNAME, MESSAGE-INTEGRITY and
  /// MESSAGE-INTEGRITY-SHA256, so a server may verify either. Prefer this
  /// over `ShortTerm`, which sends no USERNAME and only MESSAGE-INTEGRITY.
  ShortTermWithUsername(String, Bytes)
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
}

///|
/// How many times a long-term-credential transaction will answer a
/// `401`/`438` challenge with a retry before treating it as a hard
/// authentication failure. Bounds the classic stale-nonce ping-pong.
pub let default_max_challenge_retries : Int32 = 1

///|
/// How many `438 (Stale Nonce)` responses a long-term-credential
/// transaction answers with a retry. RFC 8489 §9.2.5 says the client "MUST
/// retry" on 438, so this budget is separate from the 401 one: a 401 → retry
/// → 438 sequence must be retried, not failed. Bounded so a server that
/// keeps declaring every nonce stale cannot loop the client forever.
pub let default_max_stale_nonce_retries : Int32 = 2

///|
#derive(Eq, @debug.Debug)
pub(all) enum AuthenticatedBindingError {
  EncodeFailed(@protocol.EncodeError)
  AuthenticationSetupFailed(@protocol.AuthenticationError)
  /// See `StartBindingError::DuplicateTransactionId`.
  DuplicateTransactionId
}

///|
/// Starts a Binding transaction carrying `credential`. For `ShortTerm`,
/// `MESSAGE-INTEGRITY` is attached immediately. For `LongTerm`, the initial
/// request is sent bare, expecting a challenge (`Engine::handle_message_received`
/// -> `maybe_retry_challenge` handles the retry when it arrives).
///
/// `reliability` is as for `start_binding`; it decides how a response that
/// fails its integrity check is handled (RFC 8489 §9.1.4, §9.2.5).
///
/// For `LongTerm`, `generate_id` is called
/// `1 + default_max_challenge_retries + default_max_stale_nonce_retries`
/// times: once for the request and once per possible retry, because every
/// retry needs a fresh transaction id (RFC 8489 §5) and the engine draws no
/// randomness itself. `DuplicateTransactionId` is returned if any of those
/// ids is already held by a tracked transaction — with a cryptographically
/// random source this does not happen in practice.
pub fn start_authenticated_binding(
  engine : Engine,
  generate_id : TransactionIdSource,
  destination : @protocol.TransportAddress,
  policy : RetransmissionPolicy,
  credential : CredentialConfig,
  reliability~ : TransportReliability = Unreliable,
) -> Result[(BindingHandle, Array[Effect]), AuthenticatedBindingError] {
  match
    start_transaction(
      engine,
      generate_id,
      destination,
      Binding,
      [],
      policy,
      credential,
      reliability~,
    ) {
    Ok(value) => Ok(value)
    Err(DuplicateTransactionId) => Err(DuplicateTransactionId)
    Err(EncodeFailed(error)) => Err(EncodeFailed(error))
    Err(AuthenticationSetupFailed(error)) =>
      Err(AuthenticationSetupFailed(error))
    // Unreachable: a Binding started here carries no attributes of its own
    // and no FINGERPRINT.
    Err(ReservedAttribute(_)) | Err(FingerprintFailed(_)) =>
      Err(EncodeFailed(@protocol.MessageTooLarge))
  }
}

///|
/// The outcome of checking a correlated response against its transaction's
/// credential. Decided in exactly one place (`verify_response_integrity`) so
/// that "was this response authenticated?" cannot drift between callers.
#derive(Eq)
priv enum ResponseIntegrity {
  /// Integrity was required and failed: drop the response.
  Rejected
  /// No key exists yet (no credential, or a long-term transaction before
  /// its first challenge): accepted, but carries no authentication.
  Unauthenticated
  /// Integrity was required and verified.
  Authenticated
}

///|
/// Checks a correlated response against `transaction`'s credential.
/// `NoCredential` has nothing to check: `Unauthenticated`. Short-term
/// credentials verify every response from the start (the key is known
/// immediately): `Authenticated` or `Rejected`. `LongTerm` verifies once a
/// key has been established (`transaction.realm` set by a prior
/// `retry_with_challenge`); the very first `401`/`438`, before any key
/// exists, is necessarily unauthenticated per RFC 8489 §9.2 and is
/// `Unauthenticated`, and so — even after the key exists — is a 400/401/438
/// error carrying no integrity attribute at all
/// (`expected_unsigned_long_term_error`), which the RFC lets servers send
/// unsigned.
///
/// Over an unreliable transport a `Rejected` response is discarded
/// (`binding.mbt::integrity_rejected`) rather than failing the transaction,
/// so an attacker who cannot forge a valid MESSAGE-INTEGRITY cannot spoof a
/// success; at worst the eventual timeout is reported as
/// `IntegrityViolation`. Over a reliable transport RFC 8489 §9.1.4/§9.2.5
/// require ending the transaction at once with `IntegrityViolation` —
/// injecting into a TCP stream needs an on-path attacker, and TLS rules it
/// out. Unsigned 401/438 are then constrained by `maybe_retry_challenge`
/// (no key change, no early end over UDP). Residual exposure the RFC
/// accepts (§16.1.1: authentication-related errors "cannot be protected by
/// MESSAGE-INTEGRITY"): forged unsigned 438s under the same realm can spend
/// the stale-nonce budget, and over TCP/TLS a forged unsigned 401 can end
/// the transaction.
fn verify_response_integrity(
  transaction : Transaction,
  message : @protocol.Message,
  raw_bytes : Bytes,
) -> ResponseIntegrity {
  match transaction.credential {
    NoCredential => Unauthenticated
    ShortTerm(password) | ShortTermWithUsername(_, password) => {
      let credential = @protocol.ShortTermCredential::new(password[:])
      verified_or_rejected(
        credential.verify_preferred_message_integrity(raw_bytes[:]) is Ok(_),
      )
    }
    LongTerm(_, _) =>
      if transaction.realm is None {
        // Before the first challenge is answered no key exists (§9.2).
        Unauthenticated
      } else if expected_unsigned_long_term_error(message) {
        // §9.2.4 lets the server send these without integrity, and §9.2.5
        // handles them (401/438 challenge rules, 400 discard) before its
        // integrity rule; they continue as unauthenticated.
        Unauthenticated
      } else {
        // Once a key exists, failing to rebuild it must fail closed.
        match established_long_term_key(transaction) {
          None => Rejected
          Some(key) =>
            verified_or_rejected(
              match transaction.password_algorithm {
                // §9.2.5: after PASSWORD-ALGORITHMS, SHA-256 integrity only —
                // a SHA-1-only response is a downgrade and is rejected.
                Some(_) =>
                  key.verify_message_integrity_sha256(raw_bytes[:]) is Ok(_)
                None =>
                  key.verify_preferred_message_integrity(raw_bytes[:]) is Ok(_)
              },
            )
        }
      }
  }
}

///|
/// A 400, 401 or 438 error response carrying neither MESSAGE-INTEGRITY nor
/// MESSAGE-INTEGRITY-SHA256. Under the long-term mechanism these may
/// legitimately arrive unsigned even after credentials were sent: a 401 or
/// 438 "MAY include" integrity (RFC 8489 §9.2.4) and for a 400 the client
/// "MUST NOT expect" it (§14.8). §9.2.5 deals with them through its 401/438
/// and 400 rules, ahead of its general integrity rule. A present but wrong
/// integrity attribute is still a failure.
fn expected_unsigned_long_term_error(message : @protocol.Message) -> Bool {
  if message.header().message_class() != @protocol.ErrorResponse {
    return false
  }
  let has_integrity = message.find_attribute(
      @protocol.attribute_message_integrity,
    )
    is Some(_) ||
    message.find_attribute(@protocol.attribute_message_integrity_sha256)
    is Some(_)
  if has_integrity {
    return false
  }
  match find_error_code(message) {
    Some(error_code) =>
      error_code.code() == @protocol.error_bad_request ||
      error_code.code() == @protocol.error_unauthenticated ||
      error_code.code() == @protocol.error_stale_nonce
    None => false
  }
}

///|
fn verified_or_rejected(verified : Bool) -> ResponseIntegrity {
  if verified {
    Authenticated
  } else {
    Rejected
  }
}

///|
/// The long-term mechanism's discard rules for a response that passed the
/// integrity check (RFC 8489 §9.2.5). The response is dropped as if never
/// received — retransmissions continue — when it is:
/// - a 400 error response that "does not contain either the
///   MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 attribute" — it "MUST be
///   discarded, as if it were never received" (the RFC notes this ends in a
///   timeout). Before the first challenge this is literally attribute
///   absence: nothing can be verified then, so a forger could fake any
///   response anyway and a stricter test would add no protection. After
///   it, an unsigned 400 reaches here as `Unauthenticated`
///   (`expected_unsigned_long_term_error`) and is discarded, while one with
///   a wrong integrity value was already `Rejected` upstream.
/// - any response other than 401/438 whose NONCE cookie has the "Password
///   algorithms" bit set while PASSWORD-ALGORITHMS is absent ("MUST be
///   ignored").
/// Only `LongTerm` transactions are affected.
fn long_term_response_ignored(
  transaction : Transaction,
  message : @protocol.Message,
) -> Bool {
  if !(transaction.credential is LongTerm(_, _)) {
    return false
  }
  let code = match find_error_code(message) {
    Some(error_code) => Some(error_code.code())
    None => None
  }
  let has_integrity = message.find_attribute(
      @protocol.attribute_message_integrity,
    )
    is Some(_) ||
    message.find_attribute(@protocol.attribute_message_integrity_sha256)
    is Some(_)
  if message.header().message_class() == @protocol.ErrorResponse &&
    code == Some(@protocol.error_bad_request) &&
    !has_integrity {
    return true
  }
  if code == Some(@protocol.error_unauthenticated) ||
    code == Some(@protocol.error_stale_nonce) {
    return false
  }
  let advertises_algorithms = match
    find_text_value(message, @protocol.attribute_nonce) {
    Some(nonce) =>
      match @protocol.parse_nonce_cookie(nonce) {
        Some(features) => features.password_algorithms()
        None => false
      }
    None => false
  }
  advertises_algorithms &&
  message.find_attribute(@protocol.attribute_password_algorithms) is None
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
    NoCredential | ShortTerm(_) | ShortTermWithUsername(_, _) => return None
  }
  match transaction.realm {
    None => None
    Some(realm_wire) =>
      match decode_utf8(realm_wire.bytes()) {
        Err(_) => None
        Ok(realm_string) =>
          match
            derive_long_term_key(
              username,
              realm_string,
              password,
              transaction.password_algorithm,
            ) {
            Ok(key) => Some(key)
            Err(_) => None
          }
      }
  }
}

///|
/// The legacy MD5 key when no algorithm was negotiated, otherwise the key
/// the negotiated PASSWORD-ALGORITHM selects (RFC 8489 §9.2.2).
fn derive_long_term_key(
  username : String,
  realm : String,
  password : String,
  algorithm : @protocol.PasswordAlgorithm?,
) -> Result[@protocol.LongTermCredentialKey, @protocol.AuthenticationError] {
  match algorithm {
    None =>
      Ok(
        @protocol.LongTermCredentialKey::from_credentials(
          username, realm, password,
        ),
      )
    Some(algorithm) =>
      @protocol.LongTermCredentialKey::from_credentials_with_algorithm(
        username, realm, password, algorithm,
      )
  }
}

///|
/// RFC 8489 §9.2.5: the first entry of the server's PASSWORD-ALGORITHMS
/// that this stack supports (MD5 or SHA-256, both parameterless), in the
/// server's order.
fn first_supported_algorithm(
  offered : @protocol.PasswordAlgorithms,
) -> @protocol.PasswordAlgorithm? {
  for algorithm in offered.entries() {
    let number = algorithm.algorithm()
    if algorithm.parameters().length() == 0 &&
      (
        number == @protocol.password_algorithm_md5 ||
        number == @protocol.password_algorithm_sha256
      ) {
      return Some(algorithm)
    }
  }
  None
}

///|
/// Extension point called from `binding.mbt::handle_error_response` for
/// every correlated STUN error response. Returns `None` (defer to the
/// plain failure path) unless `transaction` carries a `LongTerm` credential
/// and `message` is a `401`/`438` challenge; `Some(effects)` otherwise —
/// a retry, a terminal `AuthenticationFailed`, or `[]` when the challenge is
/// discarded. `authenticated` says whether the response's integrity was
/// verified (`ResponseIntegrity::Authenticated`).
///
/// RFC 8489 lets a server send 401/438 unsigned (§9.2.4), and
/// `verify_response_integrity` lets them through. Without a check of its
/// own, though, an unsigned challenge could be forged to change the outcome.
/// So once a key exists, an *unauthenticated* challenge may only bring a
/// new NONCE under the same REALM and password algorithm:
/// - one that would change the realm or the algorithm — and so the key — is
///   discarded; only a signed challenge may do that;
/// - a 401 under unchanged credentials means they were rejected (§9.2.5
///   forbids retrying it). Over a reliable transport that ends the
///   transaction with `AuthenticationFailed`. Over an unreliable one it is
///   remembered rather than acted on, so a forged 401 cannot pre-empt a
///   genuine success; if nothing better arrives, the timeout is reported as
///   `AuthenticationFailed`;
/// - a 438 is retried with the new NONCE ("MUST retry", within its budget).
/// Over an unreliable transport no unprotected challenge ever ends the
/// transaction — not even when the budget is spent or the challenge is
/// malformed — and its retry does not clear what the attempt has recorded.
fn maybe_retry_challenge(
  transaction : Transaction,
  message : @protocol.Message,
  authenticated : Bool,
) -> Array[Effect]? {
  let (username, password) = match transaction.credential {
    LongTerm(username, password) => (username, password)
    NoCredential | ShortTerm(_) | ShortTermWithUsername(_, _) => return None
  }
  let error_code = match find_error_code(message) {
    Some(value) => value
    None => return None
  }
  if error_code.code() != @protocol.error_unauthenticated &&
    error_code.code() != @protocol.error_stale_nonce {
    return None
  }
  let stale_nonce = error_code.code() == @protocol.error_stale_nonce
  let key_exists = transaction.realm is Some(_)
  // RFC 8489 §9.2.5: a 401 "MUST NOT" be retried "if it is not changing the
  // USERNAME, USERHASH, REALM, or its associated password from the previous
  // attempt". Username and password are fixed for the transaction, so the
  // only possible changes are the REALM and the password algorithm (which
  // changes the derived key).
  let same_credentials = key_exists &&
    challenge_keeps_credentials(transaction, message)
  // An unsigned challenge while a key exists could be forged. It may bring
  // a new NONCE, but over an unreliable transport it must never be the
  // reason a transaction ends: every terminal path below discards it
  // instead (`may_end` is false).
  let unprotected = key_exists && !authenticated
  let may_end = !(unprotected && transaction.transport_reliability == Unreliable)
  // An unprotected challenge that would change the key (REALM, password
  // algorithm or security features) cannot be trusted: it is an integrity
  // failure — ending a TCP/TLS transaction at once, recorded for the
  // timeout over UDP (§9.1.4, §9.2.5).
  if unprotected && !same_credentials {
    if may_end {
      return Some(fail_transaction(transaction, IntegrityViolation))
    }
    transaction.integrity_failure_seen = true
    return Some([])
  }
  if !stale_nonce && same_credentials {
    if !may_end {
      transaction.authentication_rejection_seen = true
      return Some([])
    }
    return Some(fail_transaction(transaction, AuthenticationFailed))
  }
  let budget_spent = if stale_nonce {
    transaction.stale_nonce_retries >= transaction.stale_nonce_retry_limit
  } else {
    transaction.challenge_retries >= transaction.challenge_retry_limit
  }
  // Running out of spare transaction ids also spends the budget: RFC 8489
  // §5 forbids reusing the current one.
  if budget_spent || transaction.next_spare_transaction_id() is None {
    if !may_end {
      return Some([])
    }
    return Some(fail_transaction(transaction, AuthenticationFailed))
  }
  // A retry answering an unprotected challenge keeps what the attempt has
  // recorded; only a trusted challenge starts a clean attempt.
  match
    retry_with_challenge(
      transaction,
      message,
      username,
      password,
      clear_attempt_record=!unprotected,
    ) {
    // A challenge too malformed to answer (e.g. no NONCE).
    Err(_) => if may_end { None } else { Some([]) }
    Ok(effects) => {
      // Each budget counts only its own retries.
      if stale_nonce {
        transaction.stale_nonce_retries = transaction.stale_nonce_retries + 1
      } else {
        transaction.challenge_retries = transaction.challenge_retries + 1
      }
      Some(effects)
    }
  }
}

///|
/// The security-feature bits of `message`'s NONCE cookie, `None` without one.
fn challenge_security_features(message : @protocol.Message) -> UInt32? {
  match find_text_value(message, @protocol.attribute_nonce) {
    Some(nonce) =>
      match @protocol.parse_nonce_cookie(nonce) {
        Some(features) => Some(features.bits())
        None => None
      }
    None => None
  }
}

///|
/// Whether `message`'s REALM, the password algorithm it would negotiate and
/// its NONCE cookie's security features all match the ones the
/// transaction's current key was derived from. Comparing the whole feature
/// field keeps a forged challenge from clearing "username anonymity" (and
/// so making the client send USERNAME in clear) or any later feature bit.
fn challenge_keeps_credentials(
  transaction : Transaction,
  message : @protocol.Message,
) -> Bool {
  match
    (transaction.realm, find_text_value(message, @protocol.attribute_realm)) {
    (Some(previous), Some(offered)) =>
      previous == offered &&
      (match challenge_negotiation(message) {
        Ok(Some((_, chosen))) => transaction.password_algorithm == Some(chosen)
        Ok(None) => transaction.password_algorithm is None
        Err(_) => false
      }) &&
      challenge_security_features(message) == transaction.security_features
    _ => false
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
  attribute_type : UInt32,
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
  identity : @protocol.AttributeFrame,
  realm : @protocol.WireText,
  nonce : @protocol.WireText,
  negotiated : (@protocol.PasswordAlgorithms, @protocol.PasswordAlgorithm)?,
) -> Result[Array[@protocol.AttributeFrame], @protocol.EncodeError] {
  let attributes : Array[@protocol.AttributeFrame] = [identity]
  match @protocol.encode_text_attribute(Realm(realm)) {
    Ok(frame) => attributes.push(frame)
    Err(error) => return Err(error)
  }
  match @protocol.encode_text_attribute(Nonce(nonce)) {
    Ok(frame) => attributes.push(frame)
    Err(error) => return Err(error)
  }
  match negotiated {
    None => ()
    Some((offered, chosen)) => {
      match @protocol.encode_password_algorithms(offered) {
        Ok(frame) => attributes.push(frame)
        Err(error) => return Err(error)
      }
      match @protocol.encode_password_algorithm(chosen) {
        Ok(frame) => attributes.push(frame)
        Err(error) => return Err(error)
      }
    }
  }
  Ok(attributes)
}

///|
/// The password algorithm a 401/438 challenge selects (RFC 8489 §9.2.5):
/// `Ok(None)` for the legacy MD5 mode (no PASSWORD-ALGORITHMS offered),
/// `Ok(Some((offered, chosen)))` with the first supported entry, and `Err`
/// when the challenge must not be retried — the nonce cookie advertises
/// password algorithms but none are listed, the list does not decode, or no
/// offered algorithm is supported.
fn challenge_negotiation(
  message : @protocol.Message,
) -> Result[(@protocol.PasswordAlgorithms, @protocol.PasswordAlgorithm)?, Unit] {
  let features = match find_text_value(message, @protocol.attribute_nonce) {
    Some(nonce) => @protocol.parse_nonce_cookie(nonce)
    None => None
  }
  let offered = match
    message.find_attribute(@protocol.attribute_password_algorithms) {
    None => None
    Some(frame) =>
      match @protocol.decode_password_algorithms(frame) {
        Ok(value) => Some(value)
        Err(_) => return Err(())
      }
  }
  match (features, offered) {
    (Some(advertised), None) if advertised.password_algorithms() => Err(())
    (_, Some(list)) =>
      match first_supported_algorithm(list) {
        Some(chosen) => Ok(Some((list, chosen)))
        None => Err(())
      }
    _ => Ok(None)
  }
}

///|
/// Rebuilds and resends `transaction`'s request answering the challenge in
/// `message` (RFC 8489 §9.2.5) under a fresh wire transaction id — the next
/// spare id — while keeping the same record and logical id (see
/// `timer_guard.mbt` on why the generation bump keeps this safe against the
/// superseded pre-challenge timer). RFC 8489 §5 requires a new id for every
/// new request, and a server may cache responses by id (§6.3.1).
///
/// The NONCE cookie and PASSWORD-ALGORITHMS select the mode. Legacy
/// challenges (no cookie, no list) get USERNAME, REALM, NONCE and
/// MESSAGE-INTEGRITY under the MD5 key, exactly as before. When the server
/// offers PASSWORD-ALGORITHMS, the retry echoes it, adds PASSWORD-ALGORITHM
/// set to the first supported entry, and signs with MESSAGE-INTEGRITY-SHA256
/// only. The "username anonymity" bit swaps USERNAME for USERHASH.
///
/// `Err` means "do not retry": no spare transaction id left,
/// missing/undecodable REALM or NONCE, a cookie advertising password
/// algorithms without PASSWORD-ALGORITHMS, or no supported algorithm on
/// offer. The caller treats it as a plain failure.
fn retry_with_challenge(
  transaction : Transaction,
  message : @protocol.Message,
  username : String,
  password : String,
  clear_attempt_record~ : Bool,
) -> Result[Array[Effect], Unit] {
  let retry_id = match transaction.next_spare_transaction_id() {
    Some(next) => next
    None => return Err(())
  }
  let realm_wire = match find_text_value(message, @protocol.attribute_realm) {
    Some(value) => value
    None => return Err(())
  }
  let nonce_wire = match find_text_value(message, @protocol.attribute_nonce) {
    Some(value) => value
    None => return Err(())
  }
  let realm_string = match decode_utf8(realm_wire.bytes()) {
    Ok(value) => value
    Err(_) => return Err(())
  }
  let features = @protocol.parse_nonce_cookie(nonce_wire)
  let negotiated = match challenge_negotiation(message) {
    Ok(value) => value
    Err(_) => return Err(())
  }
  let password_algorithm = match negotiated {
    Some((_, chosen)) => Some(chosen)
    None => None
  }
  let key = match
    derive_long_term_key(username, realm_string, password, password_algorithm) {
    Ok(value) => value
    Err(_) => return Err(())
  }
  let anonymous = match features {
    Some(advertised) => advertised.username_anonymity()
    None => false
  }
  let identity = if anonymous {
    @protocol.encode_userhash(
      @protocol.Userhash::compute(username, realm_string),
    )
  } else {
    let username_wire = match
      @protocol.WireText::from_bytes(@utf8.encode(username)) {
      Ok(value) => value
      Err(_) => return Err(())
    }
    match @protocol.encode_text_attribute(Username(username_wire)) {
      Ok(frame) => frame
      Err(_) => return Err(())
    }
  }
  let attributes = match
    build_challenge_attributes(identity, realm_wire, nonce_wire, negotiated) {
    Ok(value) => value
    Err(_) => return Err(())
  }
  // Re-send the caller's own request — same method, same attributes — with
  // the credential attributes after them (RFC 8489 §9.2.5).
  let all = transaction.request_attributes.copy()
  all.append(attributes)
  let encoded = match
    build_request(transaction.stun_method, Request, retry_id, all[:]) {
    Ok(value) => value
    Err(_) => return Err(())
  }
  let signed = match password_algorithm {
    None => key.append_message_integrity(encoded[:])
    Some(_) => key.append_message_integrity_sha256(encoded[:])
  }
  let signed = match signed {
    Ok(value) => value
    Err(_) => return Err(())
  }
  let signed = if transaction.fingerprint {
    match @protocol.append_fingerprint(signed[:]) {
      Ok(value) => value
      Err(_) => return Err(())
    }
  } else {
    signed
  }
  // Commit: the spare id becomes the wire id; the old one is retired, so a
  // late response to it no longer correlates.
  transaction.rotate_wire_transaction_id()
  transaction.request = signed
  transaction.retransmit_count = 0
  // A new request is a new attempt: what the old one heard no longer counts
  // — unless the retry answers an unprotected challenge, which must not be
  // able to wipe a recorded integrity failure or rejection.
  if clear_attempt_record {
    transaction.integrity_failure_seen = false
    transaction.authentication_rejection_seen = false
  }
  transaction.realm = Some(realm_wire)
  transaction.password_algorithm = password_algorithm
  transaction.security_features = match features {
    Some(advertised) => Some(advertised.bits())
    None => None
  }
  let cancel = transaction.cancel_current_timer()
  Ok(cancel.add(start_transmission(transaction)))
}

///|
/// A request (or, with `message_class`, an indication) of `stun_method`
/// carrying the caller's `attributes`, then USERNAME, then
/// MESSAGE-INTEGRITY, then MESSAGE-INTEGRITY-SHA256 (the order
/// `security_order.mbt` requires: no MESSAGE-INTEGRITY after -SHA256), per
/// RFC 8489 §9.1.2.
fn sign_short_term_with_username(
  message_class~ : @protocol.MessageClass = Request,
  stun_method : @protocol.Method,
  transaction_id : @protocol.TransactionId,
  attributes : ArrayView[@protocol.AttributeFrame],
  username : String,
  password : Bytes,
) -> Result[Bytes, StartTransactionError] {
  let username_wire = match
    @protocol.WireText::from_bytes(@utf8.encode(username)) {
    Ok(value) => value
    Err(_) => return Err(EncodeFailed(@protocol.AttributeValueTooLong))
  }
  let username_frame = match
    @protocol.encode_text_attribute(Username(username_wire)) {
    Ok(frame) => frame
    Err(error) => return Err(EncodeFailed(error))
  }
  let all = attributes.to_owned()
  all.push(username_frame)
  let encoded = match
    build_request(stun_method, message_class, transaction_id, all[:]) {
    Ok(value) => value
    Err(error) => return Err(EncodeFailed(error))
  }
  let credential = @protocol.ShortTermCredential::new(password[:])
  let with_sha1 = match credential.append_message_integrity(encoded[:]) {
    Ok(value) => value
    Err(error) => return Err(AuthenticationSetupFailed(error))
  }
  match credential.append_message_integrity_sha256(with_sha1[:]) {
    Ok(value) => Ok(value)
    Err(error) => Err(AuthenticationSetupFailed(error))
  }
}
