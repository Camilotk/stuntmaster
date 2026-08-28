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
pub fn sequential_transaction_id_source(seed : UInt) -> TransactionIdSource {
  let counter = @ref.Ref::Ref(seed)
  fn() -> @protocol.TransactionId {
    counter.val = counter.val + 1U
    let value = counter.val
    let bytes = FixedArray::make(12, b'\x00')
    bytes[8] = (value >> 24).to_byte()
    bytes[9] = (value >> 16).to_byte()
    bytes[10] = (value >> 8).to_byte()
    bytes[11] = value.to_byte()
    @protocol.TransactionId::from_bytes(Bytes::from_array(bytes)).unwrap()
  }
}
