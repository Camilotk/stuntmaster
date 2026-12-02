///|
/// A transaction's lifecycle. Kept explicit (rather than inferring "done"
/// from removal out of the map) because correlation (`correlate`) and timer
/// handling (`Engine::handle_timer_fired`) both need to distinguish "still
/// pending" from "already finished" for a transaction id that is still
/// present.
#derive(Eq, @debug.Debug)
pub(all) enum TransactionState {
  Pending
  Completed
  Failed
  Cancelled
}

///|
/// One tracked STUN transaction. Fields are mutable in place — the engine
/// mutates the `Transaction` returned by `TransactionMap::find` directly
/// rather than re-inserting a copy, so a `Transaction` handle always
/// reflects the map's current view of it.
#derive(Eq, @debug.Debug)
pub struct Transaction {
  /// The stable *logical* id: what `BindingHandle`, effects, `TimerId` and
  /// `TransactionMap::find` use. It is the id of the first request.
  transaction_id : @protocol.TransactionId
  /// The id currently on the wire, which correlation matches. It starts
  /// equal to `transaction_id` and changes with every challenge retry
  /// (RFC 8489 §5: a new request needs a new transaction id).
  priv mut wire_transaction_id : @protocol.TransactionId
  /// Unused ids for future challenge retries, consumed in order.
  priv mut spare_transaction_ids : Array[@protocol.TransactionId]
  /// Wire ids this transaction used before its current one. They stay
  /// reserved, so a late response to an old request can never correlate to
  /// a newer transaction that happened to reuse the id.
  priv retired_transaction_ids : Array[@protocol.TransactionId]
  stun_method : @protocol.Method
  destination : @protocol.TransportAddress
  mut request : Bytes
  mut state : TransactionState
  mut generation : Int32
  mut retransmit_count : Int32
  mut current_timer : TimerId?
  policy : RetransmissionPolicy
  credential : CredentialConfig
  challenge_retry_limit : Int32
  mut challenge_retries : Int32
  /// 438 retries allowed and used; separate from the 401 budget above
  /// (RFC 8489 §9.2.5 requires 438 to be retried).
  priv mut stale_nonce_retry_limit : Int32
  priv mut stale_nonce_retries : Int32
  priv mut transport_reliability : TransportReliability
  /// Whether the current attempt has discarded a response for failing its
  /// integrity check (unreliable transports; RFC 8489 §9.1.4, §9.2.5).
  priv mut integrity_failure_seen : Bool
  /// Whether the current attempt received an unsigned 401 rejecting the
  /// unchanged long-term credentials over an unreliable transport; reported
  /// as `AuthenticationFailed` if the attempt then times out.
  priv mut authentication_rejection_seen : Bool
  /// The request's own attributes (see `OutboundRequest::with_request_attributes`).
  priv mut request_attributes : Array[@protocol.AttributeFrame]
  /// Append FINGERPRINT to every request sent (RFC 8489 §7).
  priv mut fingerprint : Bool
  /// The 24-bit STUN Security Features of the NONCE cookie the current key
  /// was answered under (`None`: no cookie). An unprotected challenge must
  /// keep it, so a forged one cannot drop a feature (RFC 8489 §16.1.3).
  priv mut security_features : UInt32?
  /// The `REALM` a long-term-credential challenge established, if any.
  /// `None` until the first challenge is answered; once set, it doubles as
  /// "a shared key now exists" — see
  /// `authenticated_binding.mbt::established_long_term_key`, which recomputes
  /// the key from this plus `credential` rather than caching the (non-`Eq`,
  /// non-`Debug`) `LongTermCredentialKey` itself.
  mut realm : @protocol.WireText?
  /// The PASSWORD-ALGORITHM the last answered challenge negotiated
  /// (RFC 8489 §9.2.5). `None` means the legacy RFC 5389 mode: MD5 key and
  /// MESSAGE-INTEGRITY; `Some` means the algorithm-selected key and
  /// MESSAGE-INTEGRITY-SHA256 only, in both directions.
  mut password_algorithm : @protocol.PasswordAlgorithm?
  /// The NONCE the current key was answered under, and the server's
  /// PASSWORD-ALGORITHMS list, kept for `Engine::long_term_session`.
  priv mut nonce : @protocol.WireText?
  priv mut offered_algorithms : @protocol.PasswordAlgorithms?
}

///|
pub fn Transaction::new(
  transaction_id : @protocol.TransactionId,
  stun_method : @protocol.Method,
  destination : @protocol.TransportAddress,
  request : Bytes,
  policy : RetransmissionPolicy,
  credential : CredentialConfig,
  challenge_retry_limit : Int32,
) -> Transaction {
  Transaction::{
    transaction_id,
    wire_transaction_id: transaction_id,
    spare_transaction_ids: [],
    retired_transaction_ids: [],
    stun_method,
    destination,
    request,
    state: Pending,
    generation: 0,
    retransmit_count: 0,
    current_timer: None,
    policy,
    credential,
    challenge_retry_limit,
    challenge_retries: 0,
    stale_nonce_retry_limit: default_max_stale_nonce_retries,
    stale_nonce_retries: 0,
    transport_reliability: Unreliable,
    integrity_failure_seen: false,
    authentication_rejection_seen: false,
    request_attributes: [],
    fingerprint: false,
    security_features: None,
    realm: None,
    password_algorithm: None,
    nonce: None,
    offered_algorithms: None,
  }
}

///|
pub fn Transaction::transaction_id(
  self : Transaction,
) -> @protocol.TransactionId {
  self.transaction_id
}

///|
/// The id the transaction's current request carries on the wire. Equal to
/// `transaction_id()` until a challenge retry moves it to a fresh id.
pub fn Transaction::wire_transaction_id(
  self : Transaction,
) -> @protocol.TransactionId {
  self.wire_transaction_id
}

///|
/// The next spare id a challenge retry would use, without consuming it.
fn Transaction::next_spare_transaction_id(
  self : Transaction,
) -> @protocol.TransactionId? {
  match self.spare_transaction_ids {
    [] => None
    [next, ..] => Some(next)
  }
}

///|
/// Moves the transaction onto its next spare id: the current wire id is
/// retired (kept reserved) and the spare becomes the wire id. No-op when no
/// spare is left.
fn Transaction::rotate_wire_transaction_id(self : Transaction) -> Unit {
  if self.spare_transaction_ids.is_empty() {
    return
  }
  self.retired_transaction_ids.push(self.wire_transaction_id)
  self.wire_transaction_id = self.spare_transaction_ids.remove(0)
}

///|
/// Every id this transaction holds: logical, current wire, spares and
/// retired wire ids.
fn Transaction::uses_transaction_id(
  self : Transaction,
  id : @protocol.TransactionId,
) -> Bool {
  self.transaction_id == id ||
  self.wire_transaction_id == id ||
  self.spare_transaction_ids.contains(id) ||
  self.retired_transaction_ids.contains(id)
}

///|
pub fn Transaction::stun_method(self : Transaction) -> @protocol.Method {
  self.stun_method
}

///|
pub fn Transaction::destination(
  self : Transaction,
) -> @protocol.TransportAddress {
  self.destination
}

///|
pub fn Transaction::state(self : Transaction) -> TransactionState {
  self.state
}

///|
pub fn Transaction::generation(self : Transaction) -> Int32 {
  self.generation
}

///|
pub fn Transaction::retransmit_count(self : Transaction) -> Int32 {
  self.retransmit_count
}

///|
/// Tracks live transactions by `TransactionId`. Backed by a linear scan
/// rather than a hash map: `protocol.TransactionId` intentionally exposes no
/// public accessor for its raw bytes (every other wire type in `protocol`
/// follows the same encapsulation pattern), so `engine` has no way to
/// implement `Hash` for it — and MoonBit's orphan rule blocks implementing a
/// foreign trait for a foreign type from a third package anyway. Equality
/// (derived on `TransactionId`) is enough for STUN's expected transaction
/// concurrency, so a scan is the pragmatic choice over widening
/// `protocol`'s public surface just for this.
pub struct TransactionMap {
  entries : Array[Transaction]
}

///|
pub fn TransactionMap::new() -> TransactionMap {
  TransactionMap::{ entries: [], }
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum InsertOutcome {
  Inserted
  DuplicateRejected
}

///|
/// Inserting a transaction that shares any id — logical, wire, spare or
/// retired — with a tracked transaction (in any lifecycle state), or whose
/// own ids are not all distinct, is a documented no-op: the existing
/// entries are left completely untouched and `DuplicateRejected` is
/// returned rather than raising an error or overwriting anything. Keeping
/// every id distinct by construction means a wire id always correlates to
/// exactly one transaction and is never reused (RFC 8489 §5), even after
/// retries move to their spare ids.
pub fn TransactionMap::insert(
  self : TransactionMap,
  transaction : Transaction,
) -> InsertOutcome {
  let ids = [transaction.transaction_id]
  if transaction.wire_transaction_id != transaction.transaction_id {
    ids.push(transaction.wire_transaction_id)
  }
  for id in transaction.spare_transaction_ids {
    if ids.contains(id) {
      return DuplicateRejected
    }
    ids.push(id)
  }
  for existing in self.entries {
    for id in ids {
      if existing.uses_transaction_id(id) {
        return DuplicateRejected
      }
    }
  }
  self.entries.push(transaction)
  Inserted
}

///|
pub fn TransactionMap::find(
  self : TransactionMap,
  transaction_id : @protocol.TransactionId,
) -> Transaction? {
  for existing in self.entries {
    if existing.transaction_id == transaction_id {
      return Some(existing)
    }
  }
  None
}

///|
/// The transaction whose *current wire* id is `transaction_id` — what an
/// inbound response is correlated by. A retired wire id matches nothing.
fn TransactionMap::find_by_wire_id(
  self : TransactionMap,
  transaction_id : @protocol.TransactionId,
) -> Transaction? {
  for existing in self.entries {
    if existing.wire_transaction_id == transaction_id {
      return Some(existing)
    }
  }
  None
}

///|
pub fn TransactionMap::remove(
  self : TransactionMap,
  transaction_id : @protocol.TransactionId,
) -> Unit {
  self.entries.retain(fn(existing) { existing.transaction_id != transaction_id })
}

///|
pub fn TransactionMap::length(self : TransactionMap) -> Int32 {
  self.entries.length()
}
