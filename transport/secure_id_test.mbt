///|
async test "reserve buffers at least the requested number of distinct ids" {
  let pool = @transport.SecureIdPool::new(batch_ids=4)
  assert_eq(pool.available(), 0)
  pool.reserve(500)
  assert_true(pool.available() >= 500)
  let source = pool.source()
  let seen : Array[@protocol.TransactionId] = []
  for _ in 0..<500 {
    let id = source()
    assert_true(!seen.contains(id))
    seen.push(id)
  }
}

///|
async test "reserve keeps unused ids and tops up only when short" {
  let pool = @transport.SecureIdPool::new(batch_ids=8)
  pool.reserve(1)
  assert_eq(pool.available(), 8)
  let source = pool.source()
  let first = source()
  pool.reserve(3)
  // Seven were left, so no refill.
  assert_eq(pool.available(), 7)
  pool.reserve(10)
  assert_eq(pool.available(), 10 + 7)
  assert_true(source() != first)
}
