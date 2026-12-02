///|
fn wb_loopback() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    Ipv4(@protocol.Ipv4Address::from_bytes(b"\x7f\x00\x00\x01").unwrap()),
    @protocol.Port::new(0).unwrap(),
  )
}

///|
/// Nothing of a finished transaction may stay behind: the engine never
/// removes transactions itself, so a long-running agent would grow without
/// bound.
fn assert_idle(agent : UdpAgent) -> Unit raise {
  assert_eq(agent.core.engine.transactions().length(), 0)
  assert_eq(agent.core.timers.length(), 0)
  assert_eq(agent.core.waiters.length(), 0)
}

///|
async test "finished transactions leave no state behind" {
  with_udp_agent(
    wb_loopback(),
    on_request=binding_responder(@server.ServerConfig::new()),
    server => {
      with_udp_agent(wb_loopback(), client => {
        let answered = client.binding(server.local_address())
        assert_true(answered is Ok(_))
        assert_idle(client)
      })
      // A peer that never answers: the transaction times out.
      with_udp_agent(wb_loopback(), silent => {
        with_udp_agent(wb_loopback(), client => {
          let unanswered = client.binding(
            silent.local_address(),
            policy=@engine.RetransmissionPolicy::new(10, 1, 10),
          )
          assert_true(unanswered is Err(Transaction(TimedOut)))
          assert_idle(client)
        })
      })
    },
  )
}

///|
async test "a cancelled caller cancels its transaction" {
  with_udp_agent(wb_loopback(), silent => {
    with_udp_agent(wb_loopback(), client => {
      let result = @async.with_timeout_opt(50, () => {
        client.binding(silent.local_address())
      })
      assert_true(result is None)
      assert_idle(client)
    })
  })
}
