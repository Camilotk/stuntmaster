///|
/// A source of fresh `TransactionId`s for outbound requests. The engine
/// never picks a transaction id itself — every entry point that starts a
/// transaction (`binding.mbt::start_binding`,
/// `authenticated_binding.mbt::start_authenticated_binding`) takes one of
/// these and calls it exactly once per new transaction.
///
/// Production callers use a cryptographically secure source. Tests use
/// `sequential_transaction_id_source` below.
pub type TransactionIdSource = () -> @protocol.TransactionId

///|
/// Deterministic, non-cryptographic id source: increments a counter and
/// packs it big-endian into the low 4 bytes of the 96-bit transaction id
/// (the leading 8 bytes stay zero). Reproducible across a full flow driven
/// by synthetic events, which is exactly what engine/binding-flow unit
/// tests need — and exactly why it must never be used in production.
pub fn sequential_transaction_id_source(seed : UInt32) -> TransactionIdSource {
  let counter = @ref.Ref::Ref(seed)
  fn() -> @protocol.TransactionId {
    counter.val = counter.val + 1U
    let value = counter.val
    let bytes = FixedArray::make(@protocol.transaction_id_size, b'\x00')
    let last = @protocol.transaction_id_size - 1
    bytes[last - 3] = (value >> 24).to_byte()
    bytes[last - 2] = (value >> 16).to_byte()
    bytes[last - 1] = (value >> 8).to_byte()
    bytes[last] = value.to_byte()
    // The only failure mode of `from_bytes` is a wrong length, and the
    // buffer is sized from `transaction_id_size` itself, so this is the one
    // `unwrap` permitted in `engine` (and it lives in a test-only source).
    @protocol.TransactionId::from_bytes(Bytes::from_array(bytes)).unwrap()
  }
}
