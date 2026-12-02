///|
/// `abort()` on pool exhaustion is a genuine process panic (see
/// `secure_transaction_id.mbt`), not a catchable error, so it is
/// deliberately not exercised here — doing so would crash the whole
/// `moon test` run rather than fail one test.
async test "secure transaction id source produces distinct, valid 96-bit ids" {
  let source = @main.make_secure_transaction_id_source(pool_bytes=6000)
  let seen : Array[@protocol.TransactionId] = []
  for _ in 0..<500 {
    let id = source()
    assert_true(!seen.contains(id))
    seen.push(id)
  }
  assert_eq(seen.length(), 500)
}

///|
async test "a pool sized to exactly fit N ids serves all N without aborting" {
  let source = @main.make_secure_transaction_id_source(
    pool_bytes=3 * @protocol.transaction_id_size,
  )
  let a = source()
  let b = source()
  let c = source()
  assert_true(a != b && b != c && a != c)
}
