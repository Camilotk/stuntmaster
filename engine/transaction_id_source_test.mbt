///|
/// The deterministic generator is reproducible across a full binding flow,
/// and successive ids never collide.
test "sequential transaction ids are reproducible and unique" {
  let source_a = @engine.sequential_transaction_id_source(0U)
  let source_b = @engine.sequential_transaction_id_source(0U)
  let first_a = source_a()
  let second_a = source_a()
  let first_b = source_b()
  let second_b = source_b()
  @test.assert_eq(first_a, first_b)
  @test.assert_eq(second_a, second_b)
  assert_true(first_a != second_a)
}

///|
test "a binding flow driven by the deterministic generator is reproducible" {
  let run = fn() -> @protocol.TransactionId {
    let engine = @engine.Engine::new()
    let generate_id = @engine.sequential_transaction_id_source(42U)
    let result = @engine.start_binding(
      engine,
      generate_id,
      loopback_destination(),
      @engine.default_retransmission_policy,
    ).unwrap()
    result.0.transaction_id()
  }
  @test.assert_eq(run(), run())
}
