///|
/// A transaction's lifecycle. Kept explicit (rather than inferring "done"
/// from removal out of the map) because correlation (`correlate`) and timer
/// handling (`Engine::handle_timer_fired`) both need to distinguish "still
/// pending" from "already finished" for a transaction id that is still
/// present.
pub(all) enum TransactionState {
  Pending
  Completed
  Failed
  Cancelled
} derive(Eq, @debug.Debug)

///|
/// One tracked STUN transaction. Fields are mutable in place — the engine
/// mutates the `Transaction` returned by `TransactionMap::find` directly
/// rather than re-inserting a copy, so a `Transaction` handle always
/// reflects the map's current view of it.
pub struct Transaction {
  transaction_id : @protocol.TransactionId
  stun_method : @protocol.Method
  destination : @protocol.TransportAddress
  mut request : Bytes
  mut state : TransactionState
  mut generation : Int
  mut retransmit_count : Int
  mut current_timer : TimerId?
  policy : RetransmissionPolicy
  credential : CredentialConfig
  challenge_retry_limit : Int
  mut challenge_retries : Int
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
} derive(Eq, @debug.Debug)

///|
pub fn Transaction::new(
  transaction_id : @protocol.TransactionId,
  stun_method : @protocol.Method,
  destination : @protocol.TransportAddress,
  request : Bytes,
  policy : RetransmissionPolicy,
  credential : CredentialConfig,
  challenge_retry_limit : Int,
) -> Transaction {
  Transaction::{
    transaction_id,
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
    realm: None,
    password_algorithm: None,
  }
}

///|
pub fn Transaction::transaction_id(
  self : Transaction,
) -> @protocol.TransactionId {
  self.transaction_id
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
pub fn Transaction::generation(self : Transaction) -> Int {
  self.generation
}

///|
pub fn Transaction::retransmit_count(self : Transaction) -> Int {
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
  TransactionMap::{ entries: [] }
}

///|
pub(all) enum InsertOutcome {
  Inserted
  DuplicateRejected
} derive(Eq, @debug.Debug)

///|
/// Inserting a transaction id already tracked — in any lifecycle state — is
/// a documented no-op: the existing entry is left completely untouched and
/// `DuplicateRejected` is returned rather than raising an error or
/// overwriting it. This keeps a racing duplicate start from clobbering
/// in-flight (or just-completed, still-referenced-for-correlation) state.
pub fn TransactionMap::insert(
  self : TransactionMap,
  transaction : Transaction,
) -> InsertOutcome {
  for existing in self.entries {
    if existing.transaction_id == transaction.transaction_id {
      return DuplicateRejected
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
pub fn TransactionMap::remove(
  self : TransactionMap,
  transaction_id : @protocol.TransactionId,
) -> Unit {
  self.entries.retain(fn(existing) { existing.transaction_id != transaction_id })
}

///|
pub fn TransactionMap::length(self : TransactionMap) -> Int {
  self.entries.length()
}
