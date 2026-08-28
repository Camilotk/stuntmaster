///|
fn sample_transaction(seed : Byte) -> @engine.Transaction {
  @engine.Transaction::new(
    fresh_transaction_id(seed),
    @protocol.Binding,
    loopback_destination(),
    b"request",
    @engine.default_retransmission_policy,
    @engine.NoCredential,
    0,
  )
}

///|
test "insert, find, and remove a transaction" {
  let map = @engine.TransactionMap::new()
  let transaction = sample_transaction(b'\x11')
  @test.assert_eq(map.insert(transaction), @engine.Inserted)
  @test.assert_eq(map.length(), 1)
  let found = map.find(transaction.transaction_id()).unwrap()
  @test.assert_eq(found.state(), @engine.Pending)
  map.remove(transaction.transaction_id())
  @test.assert_eq(map.length(), 0)
  assert_true(map.find(transaction.transaction_id()) is None)
}

///|
test "looking up a transaction id that was never inserted returns none" {
  let map = @engine.TransactionMap::new()
  assert_true(map.find(fresh_transaction_id(b'\x12')) is None)
}

///|
test "duplicate insertion is rejected and the map is unchanged" {
  let map = @engine.TransactionMap::new()
  let first = sample_transaction(b'\x13')
  @test.assert_eq(map.insert(first), @engine.Inserted)
  let duplicate = sample_transaction(b'\x13')
  @test.assert_eq(map.insert(duplicate), @engine.DuplicateRejected)
  @test.assert_eq(map.length(), 1)
  @test.assert_eq(map.find(first.transaction_id()).unwrap(), first)
}

///|
test "duplicate insertion never resurrects a terminal transaction" {
  let engine = @engine.Engine::new()
  let transaction_id = fresh_transaction_id(b'\x14')
  let start = @engine.OutboundRequest::new(
    transaction_id,
    @protocol.Binding,
    loopback_destination(),
    b"request",
    @engine.default_retransmission_policy,
    @engine.NoCredential,
    0,
  )
  let _ = engine.handle(@engine.SendRequested(start))
  let _ = engine.handle(@engine.TransactionCancelled(transaction_id))
  @test.assert_eq(
    engine.transactions().find(transaction_id).unwrap().state(),
    @engine.Cancelled,
  )
  let retry = @engine.OutboundRequest::new(
    transaction_id,
    @protocol.Binding,
    loopback_destination(),
    b"different-request",
    @engine.default_retransmission_policy,
    @engine.NoCredential,
    0,
  )
  @test.assert_eq(engine.handle(@engine.SendRequested(retry)), [])
  @test.assert_eq(
    engine.transactions().find(transaction_id).unwrap().state(),
    @engine.Cancelled,
  )
}
