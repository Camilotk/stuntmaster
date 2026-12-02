///|
/// What a client keeps from a completed long-term-credential transaction
/// with a server (RFC 8489 §9.2.3.2: "The client SHOULD cache the username,
/// password, realm, and nonce for subsequent communications with the
/// server"), so its next request is authenticated from the start instead of
/// costing a 401 round trip: the username and password, the REALM and NONCE
/// (whose cookie carries the security features, e.g. username anonymity),
/// and the negotiated PASSWORD-ALGORITHMS/PASSWORD-ALGORITHM, which also
/// fix the integrity attribute (§9.1.5).
///
/// A plain value the caller owns — the engine keeps no session state. Get
/// one from `Engine::long_term_session` after a success and pass it to
/// `start_transaction(session~)` for the next request to the same server
/// (§9.1.5: same IP address and port). After every success take the
/// session again: a 438 may have replaced the nonce.
#derive(Eq, Debug)
pub struct LongTermSession {
  priv username : String
  priv password : String
  priv realm : @protocol.WireText
  priv nonce : @protocol.WireText
  priv negotiated : (@protocol.PasswordAlgorithms, @protocol.PasswordAlgorithm)?
}

///|
pub fn LongTermSession::username(self : LongTermSession) -> String {
  self.username
}

///|
pub fn LongTermSession::realm(self : LongTermSession) -> @protocol.WireText {
  self.realm
}

///|
pub fn LongTermSession::nonce(self : LongTermSession) -> @protocol.WireText {
  self.nonce
}

///|
/// The negotiated password algorithm; `None` for the legacy MD5 mode
/// (MESSAGE-INTEGRITY).
pub fn LongTermSession::password_algorithm(
  self : LongTermSession,
) -> @protocol.PasswordAlgorithm? {
  self.negotiated.map(pair => pair.1)
}

///|
/// The session a completed long-term transaction established: `Some` once
/// transaction `id` (its logical id) has succeeded under a `LongTerm`
/// credential after answering a challenge, `None` otherwise. Call it before
/// the driver removes the transaction.
pub fn Engine::long_term_session(
  self : Engine,
  id : @protocol.TransactionId,
) -> LongTermSession? {
  guard self.transactions.find(id) is Some(transaction) &&
    transaction.state == Completed &&
    transaction.credential is LongTerm(username, password) &&
    transaction.realm is Some(realm) &&
    transaction.nonce is Some(nonce) else {
    return None
  }
  let negotiated = match
    (transaction.offered_algorithms, transaction.password_algorithm) {
    (Some(offered), Some(chosen)) => Some((offered, chosen))
    _ => None
  }
  Some({ username, password, realm, nonce, negotiated, })
}

///|
/// Whether the session was made with this credential.
fn LongTermSession::matches(
  self : LongTermSession,
  credential : CredentialConfig,
) -> Bool {
  credential is LongTerm(username, password) &&
  username == self.username &&
  password == self.password
}

///|
/// Starts `transaction` with the session's key established, as if its
/// challenge had just been answered.
fn LongTermSession::establish(
  self : LongTermSession,
  transaction : Transaction,
) -> Unit {
  transaction.realm = Some(self.realm)
  transaction.nonce = Some(self.nonce)
  transaction.password_algorithm = self.password_algorithm()
  transaction.offered_algorithms = self.negotiated.map(pair => pair.0)
  transaction.security_features = @protocol.parse_nonce_cookie(self.nonce).map(features => {
    features.bits()
  })
}

///|
/// A request carrying `attributes` and then the long-term credential
/// attributes, signed (RFC 8489 §9.2.3.2, §9.2.5): USERHASH when the NONCE
/// cookie sets "username anonymity", USERNAME otherwise; REALM; NONCE;
/// PASSWORD-ALGORITHMS and PASSWORD-ALGORITHM when negotiated; then
/// MESSAGE-INTEGRITY-SHA256 under the negotiated key, or MESSAGE-INTEGRITY
/// under the MD5 key in the legacy mode; FINGERPRINT last when asked.
fn sign_long_term_request(
  stun_method : @protocol.Method,
  transaction_id : @protocol.TransactionId,
  attributes : ArrayView[@protocol.AttributeFrame],
  username : String,
  password : String,
  realm : @protocol.WireText,
  nonce : @protocol.WireText,
  negotiated : (@protocol.PasswordAlgorithms, @protocol.PasswordAlgorithm)?,
  fingerprint : Bool,
) -> Result[Bytes, StartTransactionError] {
  let realm_string = match decode_utf8(realm.bytes()) {
    Ok(value) => value
    Err(_) => return Err(EncodeFailed(@protocol.AttributeValueTooLong))
  }
  let password_algorithm = negotiated.map(pair => pair.1)
  let key = match
    derive_long_term_key(username, realm_string, password, password_algorithm) {
    Ok(value) => value
    Err(error) => return Err(AuthenticationSetupFailed(error))
  }
  let anonymous = match @protocol.parse_nonce_cookie(nonce) {
    Some(features) => features.username_anonymity()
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
      Err(_) => return Err(EncodeFailed(@protocol.AttributeValueTooLong))
    }
    match @protocol.encode_text_attribute(Username(username_wire)) {
      Ok(frame) => frame
      Err(error) => return Err(EncodeFailed(error))
    }
  }
  let credentials = match
    build_challenge_attributes(identity, realm, nonce, negotiated) {
    Ok(value) => value
    Err(error) => return Err(EncodeFailed(error))
  }
  let all = attributes.to_owned()
  all.append(credentials)
  let encoded = match
    build_request(stun_method, Request, transaction_id, all[:]) {
    Ok(value) => value
    Err(error) => return Err(EncodeFailed(error))
  }
  let signed = match password_algorithm {
    None => key.append_message_integrity(encoded[:])
    Some(_) => key.append_message_integrity_sha256(encoded[:])
  }
  let signed = match signed {
    Ok(value) => value
    Err(error) => return Err(AuthenticationSetupFailed(error))
  }
  if fingerprint {
    match @protocol.append_fingerprint(signed[:]) {
      Ok(value) => Ok(value)
      Err(error) => Err(FingerprintFailed(error))
    }
  } else {
    Ok(signed)
  }
}
