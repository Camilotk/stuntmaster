///|
/// Production `@engine.TransactionIdSource`, sourced from the OS's
/// cryptographically secure RNG (`/dev/urandom`) via `moonbitlang/async/fs`.
///
/// This lives in `cmd/main`, not `engine`, even though Prompt 48 of the
/// roadmap suggested `engine/transaction_id_source.mbt` (extended) or a new
/// `engine/secure_transaction_id.mbt`: `engine` is documented (see
/// `CLAUDE.md`) to stay I/O-free, clock-free, and randomness-free, and
/// Prompt 47 explicitly established that the `moonbitlang/async` dependency
/// "should not leak into `protocol`/`engine`, only into the future
/// `transport`/`net` packages". `cmd/main` is the reserved native entry
/// point (see Prompt 47's async smoke test), so it is the right home for
/// this seam's one production implementation until a dedicated
/// `transport`/`net` package exists to take it over.
///
/// `@async.tls.rand_bytes` was evaluated first, since it directly wraps
/// OpenSSL's `RAND_bytes` — but it is annotated `#internal("for internal
/// use only")` by `moonbitlang/async`, and `moon check --deny-warn` rejects
/// calling it from outside that module. Reading `/dev/urandom` through the
/// public `moonbitlang/async/fs` API avoids depending on that unsupported
/// surface, and reuses the OS's own CSPRNG rather than hand-rolling one.
///
/// `@engine.TransactionIdSource` is a synchronous `() -> TransactionId`
/// seam (`start_binding` calls it inline, with no `await`), but reading
/// `/dev/urandom` is inherently asynchronous here. The two are bridged by
/// reading one batch of secure random bytes upfront (async, at
/// construction time) into a fixed-size pool, then handing out 96-bit
/// slices of that pool synchronously. This trades unbounded lifetime for
/// simplicity: once the pool is exhausted the source aborts instead of
/// silently falling back to a weaker source (per Prompt 48's "fail loudly"
/// requirement) or blocking to refill synchronously (not possible without
/// an async context). A future `transport`/`net` package, which already
/// runs inside the async runtime, is the right place to replace this with
/// a source that refills the pool in the background before it empties.
pub async fn make_secure_transaction_id_source(
  pool_bytes~ : Int32 = 65536,
) -> @engine.TransactionIdSource {
  guard pool_bytes > 0 && pool_bytes % @protocol.transaction_id_size == 0 else {
    abort(
      "make_secure_transaction_id_source: pool_bytes must be a positive multiple of \{@protocol.transaction_id_size}",
    )
  }
  let file = @fs.open("/dev/urandom", mode=ReadOnly)
  let pool = file.read_exactly_at(pool_bytes, position=0L)[:]
  file.close()
  let cursor = @ref.Ref::Ref(0)
  fn() -> @protocol.TransactionId {
    if cursor.val + @protocol.transaction_id_size > pool.length() {
      abort(
        "make_secure_transaction_id_source: entropy pool exhausted after \{cursor.val / @protocol.transaction_id_size} transaction ids; construct a new source rather than reuse a weaker one",
      )
    }
    let start = cursor.val
    cursor.val = cursor.val + @protocol.transaction_id_size
    @protocol.TransactionId::from_bytes(
      pool[start:start + @protocol.transaction_id_size].to_owned(),
    ).unwrap()
  }
}
