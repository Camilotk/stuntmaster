///|
/// Every test bounds its wait, so a lost datagram fails the test instead of
/// hanging the run.
const TEST_DEADLINE_MS : Int32 = 5000

///|
fn loopback_v4() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    Ipv4(@protocol.Ipv4Address::from_bytes(b"\x7f\x00\x00\x01").unwrap()),
    @protocol.Port::new(0).unwrap(),
  )
}

///|
fn loopback_v6() -> @protocol.TransportAddress {
  let bytes = Bytes::makei(16, i => if i == 15 { b'\x01' } else { b'\x00' })
  @protocol.TransportAddress::new(
    Ipv6(@protocol.Ipv6Address::from_bytes(bytes).unwrap()),
    @protocol.Port::new(0).unwrap(),
  )
}

///|
/// A short policy for tests that expect a timeout: 3 sends, 20 ms apart,
/// then 40 ms of quiet.
fn quick_policy() -> @engine.RetransmissionPolicy {
  @engine.RetransmissionPolicy::new(20, 2, 40)
}

///|
async fn binding_round_trip(bind_to : @protocol.TransportAddress) -> Unit {
  @transport.with_udp_agent(
    bind_to,
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    server => {
      @transport.with_udp_agent(bind_to, client => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.binding(server.local_address())
        })
        guard result is Ok(binding) else {
          fail("binding failed: \{@debug.to_string(result)}")
        }
        // Over loopback the server sees the client's own bound address.
        assert_eq(binding.mapped_address(), client.local_address())
        assert_eq(binding.response().source(), server.local_address())
        assert_eq(binding.response().local_address(), client.local_address())
      })
    },
  )
}

///|
async test "Binding over IPv4 loopback reports the client's address" {
  binding_round_trip(loopback_v4())
}

///|
async test "Binding over IPv6 loopback reports the client's address" {
  binding_round_trip(loopback_v6())
}

///|
async test "query_mapped_address discovers the address in one call" {
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    server => {
      let mapped = @async.with_timeout(TEST_DEADLINE_MS, () => {
        @transport.query_mapped_address(server.local_address())
      })
      guard mapped is Ok(address) else {
        fail("query failed: \{@debug.to_string(mapped)}")
      }
      // The ephemeral socket is bound to the wildcard address, but the
      // server sees the loopback source it was reached from.
      assert_eq(address.ip(), loopback_v4().ip())
      assert_true(address.port().value() != 0)
    },
  )
}

///|
async test "an unanswered request is retransmitted, then times out" {
  let received = @ref.Ref::Ref(0)
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=_ => {
      received.val += 1
      Drop(IndicationReceived)
    },
    silent => {
      @transport.with_udp_agent(loopback_v4(), client => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.binding(silent.local_address(), policy=quick_policy())
        })
        assert_eq(result.map(_ => ()), Err(Transaction(TimedOut)))
      })
    },
  )
  // One request plus `max_retransmits` retransmissions (RFC 8489 §6.2.1).
  assert_eq(received.val, 3)
}

///|
async test "an error response fails the transaction with its code" {
  let config = @server.ServerConfig::new()
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=datagram => {
      match @server.admit_request(datagram.data()[:], config) {
        Admitted(request) => request.respond_error(487, [], config)
        Answered(outcome) => outcome
        Indication(_) => Drop(IndicationReceived)
      }
    },
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.request(server.local_address(), Binding, [])
        })
        guard result is Err(Failed(ServerError(code, _))) else {
          fail("expected a 487, got \{@debug.to_string(result.map(_ => ()))}")
        }
        assert_eq(code.code(), 487)
      })
    },
  )
}

///|
async test "long-term credentials are challenged, then accepted" {
  let authentication = @server.LongTermAuthentication::new(
    "example.org",
    _ => "f//499k954d6OL34oL9FSTvy64sA",
    (_, _) => true,
    username => if username == "alice" { Some("secret") } else { None },
  )
  let config = @server.ServerConfig::new()
  let requests = @ref.Ref::Ref(0)
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=datagram => {
      requests.val += 1
      @server.process_long_term_binding_request(
        datagram.data()[:],
        datagram.source(),
        config,
        authentication,
      )
    },
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.binding(
            server.local_address(),
            credential=LongTerm("alice", "secret"),
          )
        })
        guard result is Ok(binding) else {
          fail("binding failed: \{@debug.to_string(result)}")
        }
        assert_eq(binding.mapped_address(), client.local_address())
      })
    },
  )
  // The unauthenticated first request, then the 401 retry.
  assert_eq(requests.val, 2)
}

///|
async test "non-STUN datagrams reach on_other with their source" {
  let inbox : @async.Queue[@transport.Datagram] = @async.Queue(kind=Unbounded)
  @transport.with_udp_agent(
    loopback_v4(),
    on_other=datagram => inbox.put(datagram),
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        // 0x40: a TURN ChannelData-like first byte, never a STUN header.
        client.send_raw(b"\x40\x00\x00\x02hi", server.local_address())
        let datagram = @async.with_timeout(TEST_DEADLINE_MS, () => inbox.get())
        assert_eq(datagram.data(), b"\x40\x00\x00\x02hi")
        assert_eq(datagram.source(), client.local_address())
        assert_eq(datagram.local_address(), server.local_address())
        assert_eq(datagram.protocol(), Udp)
      })
    },
  )
}

///|
async test "indications reach on_indication after engine validation" {
  let inbox : @async.Queue[(@protocol.Message, @transport.Datagram)] = @async.Queue(
    kind=Unbounded,
  )
  @transport.with_udp_agent(
    loopback_v4(),
    on_indication=(message, datagram) => inbox.put((message, datagram)),
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        let sent = client.indicate(server.local_address(), Binding, [])
        assert_true(sent is Ok(_))
        let (message, datagram) = @async.with_timeout(TEST_DEADLINE_MS, () => {
          inbox.get()
        })
        assert_eq(message.header().message_class(), Indication)
        assert_eq(datagram.source(), client.local_address())
      })
    },
  )
}

///|
async test "a handler that raises drops one datagram, not the agent" {
  let inbox : @async.Queue[Bytes] = @async.Queue(kind=Unbounded)
  @transport.with_udp_agent(
    loopback_v4(),
    on_other=datagram => {
      if datagram.data() == b"bad" {
        fail("handler failure")
      }
      inbox.put(datagram.data())
    },
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        client.send_raw(b"bad", server.local_address())
        client.send_raw(b"good", server.local_address())
        let data = @async.with_timeout(TEST_DEADLINE_MS, () => inbox.get())
        assert_eq(data, b"good")
      })
    },
  )
}

///|
async test "concurrent transactions complete independently" {
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        let results = @async.with_timeout(TEST_DEADLINE_MS, () => {
          @async.all(
            Array::makei(20, _ => {
              async fn() { client.binding(server.local_address()) }
            }),
          )
        })
        for result in results {
          guard result is Ok(binding) else {
            fail("binding failed: \{@debug.to_string(result)}")
          }
          assert_eq(binding.mapped_address(), client.local_address())
        }
      })
    },
  )
}

///|
/// An ICE agent answers a check and sends a triggered check from the same
/// handler, on the same socket. The handler must not block the receive
/// loop, or the triggered check's response is never read.
async test "a handler can run a transaction on its own agent" {
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    upstream => {
      let triggered : @async.Queue[Bool] = @async.Queue(kind=Unbounded)
      let agent_ref : @ref.Ref[@transport.UdpAgent?] = @ref.Ref::Ref(None)
      @transport.with_udp_agent(
        loopback_v4(),
        on_request=datagram => {
          if agent_ref.val is Some(agent) {
            let result = agent.binding(upstream.local_address())
            triggered.put(result is Ok(_))
          }
          @server.process_binding_request(
            datagram.data()[:],
            datagram.source(),
            @server.ServerConfig::new(),
          )
        },
        middle => {
          agent_ref.val = Some(middle)
          @transport.with_udp_agent(loopback_v4(), client => {
            let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
              client.binding(middle.local_address())
            })
            assert_true(result is Ok(_))
            let ok = @async.with_timeout(TEST_DEADLINE_MS, () => triggered.get())
            assert_true(ok)
          })
        },
      )
    },
  )
}

///|
/// A comprehension-optional attribute of a made-up usage, `length` bytes.
fn padding_attribute(length : Int32) -> @protocol.AttributeFrame {
  @protocol.AttributeFrame::new(0xC0FE, Bytes::make(length, 0)[:]).unwrap()
}

///|
/// RFC 8489 §6.1: with the path MTU unknown, a STUN message over UDP must
/// be under 548 bytes for IPv4 (576 − 20 − 8) and at most 1232 for IPv6
/// (1280 − 40 − 8); outside MTU probing the limit "MUST be followed".
async test "requests over the RFC 8489 §6.1 UDP size limit are not sent" {
  let received = @ref.Ref::Ref(0)
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=datagram => {
      received.val += 1
      @server.process_binding_request(
        datagram.data()[:],
        datagram.source(),
        @server.ServerConfig::new(),
      )
    },
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        // 20-byte header + 4-byte attribute header + 520 = 544: allowed.
        let fits = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.request(server.local_address(), Binding, [
            padding_attribute(520),
          ])
        })
        assert_true(fits is Ok(_))
        // 548 bytes: refused before anything is sent.
        let too_big = client.request(server.local_address(), Binding, [
          padding_attribute(524),
        ])
        assert_eq(too_big.map(_ => ()), Err(Oversized(size=548, limit=547)))
        let indication = try {
          let _ = client.indicate(server.local_address(), Binding, [
            padding_attribute(524),
          ])
          false
        } catch {
          @transport.OversizedMessage(size=548, limit=547) => true
          _ => false
        }
        assert_true(indication)
      })
    },
  )
  assert_eq(received.val, 1)
}

///|
async test "the IPv6 limit is 1232 bytes" {
  @transport.with_udp_agent(
    loopback_v6(),
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    server => {
      @transport.with_udp_agent(loopback_v6(), client => {
        let fits = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.request(server.local_address(), Binding, [
            padding_attribute(1208),
          ])
        })
        assert_true(fits is Ok(_))
        let too_big = client.request(server.local_address(), Binding, [
          padding_attribute(1212),
        ])
        assert_eq(too_big.map(_ => ()), Err(Oversized(size=1236, limit=1232)))
      })
    },
  )
}

///|
/// A known path MTU, or MTU probing (RFC 5780), sets its own limit.
async test "max_message_size overrides the default limit" {
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    server => {
      @transport.with_udp_agent(loopback_v4(), max_message_size=1472, client => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.request(server.local_address(), Binding, [
            padding_attribute(1000),
          ])
        })
        assert_true(result is Ok(_))
      })
    },
  )
}

///|
/// The SOFTWARE values on the requests a server receives (None: absent).
async fn software_seen(
  software : @protocol.WireText?,
  attributes : Array[@protocol.AttributeFrame],
) -> Array[String?] {
  let seen : Array[String?] = []
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=datagram => {
      let message = @protocol.decode_message(datagram.data()[:]).unwrap()
      let values = message
        .attributes()
        .iter()
        .filter(a => a.attribute_type() == @protocol.attribute_software)
        .to_array()
      seen.push(
        match values {
          [] => None
          [one] => Some(@utf8.decode(one.value().to_owned()))
          _ => Some("<duplicated>")
        },
      )
      @server.process_binding_request(
        datagram.data()[:],
        datagram.source(),
        @server.ServerConfig::new(),
      )
    },
    server => {
      @transport.with_udp_agent(loopback_v4(), software?, client => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.request(server.local_address(), Binding, attributes)
        })
        assert_true(result is Ok(_))
      })
    },
  )
  seen
}

///|
/// RFC 8489 §6.1.2: a request SHOULD carry SOFTWARE; §16.1.2 makes it a
/// configurable option.
async test "client requests carry the configured SOFTWARE" {
  let software = @protocol.WireText::from_bytes(b"stuntmaster test").unwrap()
  assert_eq(software_seen(Some(software), []), [Some("stuntmaster test")])
  assert_eq(software_seen(None, []), [None])
}

///|
async test "a caller's own SOFTWARE attribute is not duplicated" {
  let configured = @protocol.WireText::from_bytes(b"configured").unwrap()
  let own = @protocol.encode_text_attribute(
    Software(@protocol.WireText::from_bytes(b"own").unwrap()),
  ).unwrap()
  assert_eq(software_seen(Some(configured), [own]), [Some("own")])
}

///|
/// A Binding responder that holds each request until `release_at` requests
/// are in flight at once (or 2 s pass), and records the most it ever held.
/// Waiting for a count rather than sleeping keeps the peak independent of
/// scheduling delays.
fn holding_responder(
  release_at : Int32,
  peak : @ref.Ref[Int32],
) -> async (@transport.Datagram) -> @server.ServerOutcome {
  let in_flight = @ref.Ref::Ref(0)
  async fn(datagram) {
    in_flight.val += 1
    if in_flight.val > peak.val {
      peak.val = in_flight.val
    }
    for _ in 0..<400 {
      if in_flight.val >= release_at {
        break
      }
      @async.sleep(5)
    }
    // Let any request beyond the limit arrive before answering.
    @async.sleep(20)
    in_flight.val -= 1
    @server.process_binding_request(
      datagram.data()[:],
      datagram.source(),
      @server.ServerConfig::new(),
    )
  }
}

///|
async fn peak_outstanding(
  max_outstanding : Int32?,
  release_at : Int32,
) -> Int32 {
  let peak = @ref.Ref::Ref(0)
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=holding_responder(release_at, peak),
    server => {
      @transport.with_udp_agent(loopback_v4(), max_outstanding~, client => {
        let results = @async.with_timeout(TEST_DEADLINE_MS, () => {
          @async.all(
            Array::makei(6, _ => {
              async fn() { client.binding(server.local_address()) }
            }),
          )
        })
        assert_true(results.iter().all(result => result is Ok(_)))
      })
    },
  )
  peak.val
}

///|
/// RFC 8489 §6.2: absent other limits, a client SHOULD limit itself to ten
/// outstanding transactions to the same server.
async test "outstanding transactions to one server are limited" {
  assert_eq(peak_outstanding(Some(2), 2), 2)
  assert_eq(peak_outstanding(None, 6), 6)
}

///|
async test "the outstanding limit defaults to ten" {
  assert_eq(@transport.default_max_outstanding, 10)
}

///|
/// The limit is per server: a transaction to one server never waits for
/// another server's.
async test "the outstanding limit is per destination" {
  let a_got_request : @async.Queue[Unit] = @async.Queue(kind=Unbounded)
  let b_got_request : @async.Queue[Unit] = @async.Queue(kind=Unbounded)
  let respond = (datagram : @transport.Datagram) => {
    @server.process_binding_request(
      datagram.data()[:],
      datagram.source(),
      @server.ServerConfig::new(),
    )
  }
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=datagram => {
      a_got_request.put(())
      // A answers only once B has a request in flight too.
      b_got_request.get()
      respond(datagram)
    },
    a => {
      @transport.with_udp_agent(
        loopback_v4(),
        on_request=datagram => {
          b_got_request.put(())
          respond(datagram)
        },
        b => {
          @transport.with_udp_agent(loopback_v4(), max_outstanding=Some(1), client => {
            let results = @async.with_timeout(TEST_DEADLINE_MS, () => {
              @async.all([
                async fn() { client.binding(a.local_address()) },
                async fn() { client.binding(b.local_address()) },
              ])
            })
            assert_true(results.iter().all(result => result is Ok(_)))
          })
        },
      )
    },
  )
  assert_true(a_got_request.try_get() is Some(_))
}

///|
/// Non-STUN traffic (TURN ChannelData, application data) is not bound by
/// the STUN size limit.
async test "send_raw is not limited to the STUN UDP size" {
  let inbox : @async.Queue[Bytes] = @async.Queue(kind=Unbounded)
  @transport.with_udp_agent(
    loopback_v4(),
    on_other=datagram => inbox.put(datagram.data()),
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        let big = Bytes::make(1000, b'\x40')
        client.send_raw(big, server.local_address())
        let got = @async.with_timeout(TEST_DEADLINE_MS, () => inbox.get())
        assert_eq(got.length(), 1000)
      })
    },
  )
}

///|
async test "out-of-range agent settings are rejected" {
  for
    setting in [
      (Some(0), None),
      (Some(-1), None),
      (None, Some(19)),
      (None, Some(65528)),
    ] {
    let (max_outstanding, max_message_size) = setting
    let rejected = try {
      @transport.with_udp_agent(
        loopback_v4(),
        max_outstanding~,
        max_message_size?,
        _ => (),
      )
      false
    } catch {
      @transport.InvalidAgentConfig(_) => true
      _ => false
    }
    assert_true(rejected, msg=@debug.to_string(setting))
  }
}

///|
/// Waiters get freed slots in arrival order, and a waiter cancelled while
/// in line gives up its place without taking a slot with it.
async test "outstanding slots are handed out first come, first served" {
  let order : Array[Byte] = []
  let release : @async.Queue[Unit] = @async.Queue(kind=Unbounded)
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=datagram => {
      let message = @protocol.decode_message(datagram.data()[:]).unwrap()
      let marker = message.find_attribute(0xC0FE).unwrap().value()[0]
      if !order.contains(marker) {
        order.push(marker)
      }
      release.get()
      @server.process_binding_request(
        datagram.data()[:],
        datagram.source(),
        @server.ServerConfig::new(),
      )
    },
    server => {
      @transport.with_udp_agent(loopback_v4(), max_outstanding=Some(1), client => {
        let tagged = (marker : Byte) => {
          async fn() {
            client.request(server.local_address(), Binding, [
              @protocol.AttributeFrame::new(0xC0FE, Bytes::make(4, marker)[:]).unwrap(),
            ])
          }
        }
        @async.with_timeout(TEST_DEADLINE_MS, () => {
          @async.with_task_group(group => {
            let first = group.spawn(tagged(b'A'))
            @async.sleep(30)
            let cancelled = group.spawn(tagged(b'B'))
            @async.sleep(10)
            let second = group.spawn(tagged(b'C'))
            @async.sleep(10)
            let third = group.spawn(tagged(b'D'))
            @async.sleep(10)
            cancelled.cancel()
            for _ in 0..<3 {
              release.put(())
            }
            assert_true(first.wait() is Ok(_))
            assert_true(second.wait() is Ok(_))
            assert_true(third.wait() is Ok(_))
          })
        })
      })
    },
  )
  assert_eq(order, [b'A', b'C', b'D'])
}

///|
/// RFC 8489 §9.1.2: indications under the short-term mechanism carry
/// USERNAME and both integrity attributes; the receiver checks them with
/// `@server.admit_short_term_request` (§9.1.3).
async test "indications can be signed with a short-term credential" {
  let verdicts : @async.Queue[Bool] = @async.Queue(kind=Unbounded)
  let lookup = (username : String) => {
    if username == "alice:bob" {
      Some(b"secret")
    } else {
      None
    }
  }
  @transport.with_udp_agent(
    loopback_v4(),
    on_indication=(_, datagram) => {
      let admitted = @server.admit_short_term_request(
        datagram.data()[:],
        @server.ServerConfig::new(),
        lookup,
      )
      verdicts.put(admitted is Indication(_))
    },
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        let sent = client.indicate(
          server.local_address(),
          Binding,
          [],
          credential=ShortTermWithUsername("alice:bob", b"secret"),
          fingerprint=true,
        )
        assert_true(sent is Ok(_))
        let _ = client.indicate(
          server.local_address(),
          Binding,
          [],
          credential=ShortTermWithUsername("alice:bob", b"wrong"),
        )
        // Each verdict comes from its own handler task: order is not
        // guaranteed.
        let first = @async.with_timeout(TEST_DEADLINE_MS, () => verdicts.get())
        let second = @async.with_timeout(TEST_DEADLINE_MS, () => verdicts.get())
        assert_true([first, second].contains(true))
        assert_true([first, second].contains(false))
        let refused = try {
          let _ = client.indicate(
            server.local_address(),
            Binding,
            [],
            credential=LongTerm("alice", "secret"),
          )
          false
        } catch {
          @transport.InvalidAgentConfig(_) => true
          _ => false
        }
        assert_true(refused)
      })
    },
  )
}

///|
async fn strict_binding(server_fingerprint : @server.FingerprintPolicy) -> Bool {
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=@transport.binding_responder(
      @server.ServerConfig::new(fingerprint=server_fingerprint),
    ),
    server => {
      @transport.with_udp_agent(loopback_v4(), require_fingerprint=true, client => {
        client.binding(server.local_address(), policy=quick_policy()) is Ok(_)
      })
    },
  )
}

///|
/// RFC 8489 §7: a usage that uses FINGERPRINT checks that it is present.
async test "an agent requiring FINGERPRINT ignores responses without one" {
  assert_false(strict_binding(NeverFingerprint))
  assert_true(strict_binding(AlwaysFingerprint))
}

///|
/// With FINGERPRINT required, the agent also sends it, so a server that
/// mirrors the request's FINGERPRINT (the default policy) answers with one.
async test "an agent requiring FINGERPRINT sends it too" {
  assert_true(strict_binding(MirrorRequest))
}

///|
/// A required FINGERPRINT covers requests reaching `on_request` as well.
async test "an agent requiring FINGERPRINT drops requests without one" {
  let answered = @ref.Ref::Ref(0)
  @transport.with_udp_agent(
    loopback_v4(),
    require_fingerprint=true,
    on_request=datagram => {
      answered.val += 1
      @server.process_binding_request(
        datagram.data()[:],
        datagram.source(),
        @server.ServerConfig::new(),
      )
    },
    strict => {
      @transport.with_udp_agent(loopback_v4(), client => {
        let unsigned = client.binding(
          strict.local_address(),
          policy=quick_policy(),
        )
        assert_true(unsigned is Err(Transaction(TimedOut)))
        let signed = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.binding(strict.local_address(), fingerprint=true)
        })
        assert_true(signed is Ok(_))
      })
    },
  )
  assert_eq(answered.val, 1)
}

///|
async test "unsigned indications refuse engine-owned attributes" {
  @transport.with_udp_agent(loopback_v4(), server => {
    @transport.with_udp_agent(loopback_v4(), client => {
      let username = @protocol.encode_text_attribute(
        Username(@protocol.WireText::from_bytes(b"mallory").unwrap()),
      ).unwrap()
      let result = client.indicate(server.local_address(), Binding, [username])
      assert_true(
        result is Err(ReservedAttribute(t)) && t == @protocol.attribute_username,
      )
    })
  })
}

///|
/// An RFC 3489 Binding request: no magic cookie, a 16-byte transaction id.
fn classic_binding_request() -> Bytes {
  b"\x00\x01\x00\x00\xAA\xBB\xCC\xDD\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C"
}

///|
async fn classic_answer(accept : Bool) -> Bytes? {
  let inbox : @async.Queue[Bytes] = @async.Queue(kind=Unbounded)
  @transport.with_udp_agent(
    loopback_v4(),
    accept_rfc3489=accept,
    on_request=@transport.binding_responder(
      @server.ServerConfig::new(accept_rfc3489=true),
    ),
    server => {
      @transport.with_udp_agent(
        loopback_v4(),
        on_other=datagram => inbox.put(datagram.data()),
        client => {
          client.send_raw(classic_binding_request(), server.local_address())
          @async.with_timeout_opt(300, () => inbox.get())
        },
      )
    },
  )
}

///|
/// RFC 5389 §12.2, end to end: an agent that accepts RFC 3489 clients
/// routes their cookie-less Binding requests to `on_request`.
async test "an agent accepting RFC 3489 answers classic Binding requests" {
  guard classic_answer(true) is Some(response) else {
    fail("no answer to the RFC 3489 request")
  }
  assert_eq(response[0:2].to_owned(), b"\x01\x01")
  assert_eq(
    response[4:20].to_owned(),
    classic_binding_request()[4:20].to_owned(),
  )
  // Off by default: the request is not STUN to the agent and goes to
  // `on_other` (none here), so nothing answers.
  assert_eq(classic_answer(false), None)
}

///|
/// With no `on_request`, a legacy-looking datagram is not swallowed: it is
/// not RFC 8489 STUN, so it goes to `on_other`.
async test "without on_request, RFC 3489 requests still reach on_other" {
  let inbox : @async.Queue[Bytes] = @async.Queue(kind=Unbounded)
  @transport.with_udp_agent(
    loopback_v4(),
    accept_rfc3489=true,
    on_other=datagram => inbox.put(datagram.data()),
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        client.send_raw(classic_binding_request(), server.local_address())
        let got = @async.with_timeout(TEST_DEADLINE_MS, () => inbox.get())
        assert_eq(got, classic_binding_request())
      })
    },
  )
}

///|
async test "an agent requiring FINGERPRINT does not route RFC 3489 requests" {
  let answered = @ref.Ref::Ref(0)
  @transport.with_udp_agent(
    loopback_v4(),
    accept_rfc3489=true,
    require_fingerprint=true,
    on_request=_ => {
      answered.val += 1
      Drop(IndicationReceived)
    },
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        client.send_raw(classic_binding_request(), server.local_address())
        @async.sleep(100)
      })
    },
  )
  assert_eq(answered.val, 0)
}

///|
/// RFC 8489 §9.2.3.2: the agent caches the long-term session, so only the
/// first transaction to a server pays the 401 round trip.
async test "the agent reuses a long-term session per server" {
  let authentication = @server.LongTermAuthentication::new(
    "example.org",
    _ => "f//499k954d6OL34oL9FSTvy64sA",
    (_, _) => true,
    username => if username == "alice" { Some("secret") } else { None },
  )
  let requests = @ref.Ref::Ref(0)
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=datagram => {
      requests.val += 1
      @server.process_long_term_binding_request(
        datagram.data()[:],
        datagram.source(),
        @server.ServerConfig::new(),
        authentication,
      )
    },
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        for _ in 0..<3 {
          let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
            client.binding(
              server.local_address(),
              credential=LongTerm("alice", "secret"),
            )
          })
          assert_true(result is Ok(_))
        }
      })
    },
  )
  // 2 for the first (challenge + retry), then 1 each.
  assert_eq(requests.val, 4)
}

///|
/// RFC 8489 §6.2.1: the RTO is estimated from measured round trips and
/// cached per server, so a loopback server's RTO drops far below 500 ms.
async test "the agent learns the RTO from round trips" {
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        assert_eq(client.rto_ms(server.local_address()), 500)
        for _ in 0..<3 {
          let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
            client.binding(server.local_address())
          })
          assert_true(result is Ok(_))
        }
        // Floored at 100 ms (`@engine.default_min_rto_ms`), well under 500.
        assert_eq(client.rto_ms(server.local_address()), 100)
      })
    },
  )
}

///|
/// The learned RTO drives retransmission: a lost request is resent after
/// the small loopback RTO, not after 500 ms.
async test "a learned RTO makes retransmissions faster" {
  let seen = @ref.Ref::Ref(0)
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=datagram => {
      seen.val += 1
      // Lose the first request of the last transaction.
      if seen.val == 4 {
        return Drop(IndicationReceived)
      }
      @server.process_binding_request(
        datagram.data()[:],
        datagram.source(),
        @server.ServerConfig::new(),
      )
    },
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        for _ in 0..<3 {
          assert_true(client.binding(server.local_address()) is Ok(_))
        }
        let started = @async.now()
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.binding(server.local_address())
        })
        assert_true(result is Ok(_))
        assert_true(@async.now() - started < 400L)
      })
    },
  )
}

///|
fn short_term_lookup(username : String) -> Bytes? {
  if username == "alice:bob" {
    Some(b"secret")
  } else {
    None
  }
}

///|
/// A short-term server that redirects every request to `target`.
fn redirecting_to(
  target : @ref.Ref[@protocol.TransportAddress?],
) -> async (@transport.Datagram) -> @server.ServerOutcome {
  datagram => {
    let config = @server.ServerConfig::new()
    match
      @server.admit_short_term_request(
        datagram.data()[:],
        config,
        short_term_lookup,
      ) {
      Admitted(request) =>
        request
        .respond_try_alternate(datagram.source(), [target.val.unwrap()], config)
        .unwrap()
      Answered(outcome) => outcome
      Indication(_) => Drop(IndicationReceived)
    }
  }
}

///|
/// RFC 8489 §10: on an authenticated 300 the client "reattempts the request
/// with the server specified in the attribute", with the same credentials.
async test "follow_redirects retries at the alternate server" {
  let b_address : @ref.Ref[@protocol.TransportAddress?] = @ref.Ref::Ref(None)
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=datagram => {
      @server.process_short_term_binding_request(
        datagram.data()[:],
        datagram.source(),
        @server.ServerConfig::new(),
        short_term_lookup,
      )
    },
    b => {
      b_address.val = Some(b.local_address())
      @transport.with_udp_agent(
        loopback_v4(),
        on_request=redirecting_to(b_address),
        a => {
          @transport.with_udp_agent(loopback_v4(), client => {
            let credential = @engine.ShortTermWithUsername(
              "alice:bob", b"secret",
            )
            let plain = @async.with_timeout(TEST_DEADLINE_MS, () => {
              client.binding(a.local_address(), credential~)
            })
            assert_true(plain is Err(Transaction(Failed(TryAlternate(_)))))
            let followed = @async.with_timeout(TEST_DEADLINE_MS, () => {
              client.binding(
                a.local_address(),
                credential~,
                follow_redirects=true,
              )
            })
            guard followed is Ok(binding) else {
              fail("not followed: \{@debug.to_string(followed)}")
            }
            assert_eq(binding.response().source(), b.local_address())
          })
        },
      )
    },
  )
}

///|
/// §10: a redirect back to a server already tried in the last five minutes
/// is ignored and the transaction fails.
async test "follow_redirects stops a redirect loop" {
  let a_address : @ref.Ref[@protocol.TransportAddress?] = @ref.Ref::Ref(None)
  let b_address : @ref.Ref[@protocol.TransportAddress?] = @ref.Ref::Ref(None)
  let hits = @ref.Ref::Ref(0)
  let counting = (target : @ref.Ref[@protocol.TransportAddress?]) => {
    let redirect = redirecting_to(target)
    async fn(datagram) {
      hits.val += 1
      redirect(datagram)
    }
  }
  @transport.with_udp_agent(loopback_v4(), on_request=counting(a_address), b => {
    b_address.val = Some(b.local_address())
    @transport.with_udp_agent(loopback_v4(), on_request=counting(b_address), a => {
      a_address.val = Some(a.local_address())
      @transport.with_udp_agent(loopback_v4(), client => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.binding(
            a.local_address(),
            credential=ShortTermWithUsername("alice:bob", b"secret"),
            follow_redirects=true,
          )
        })
        assert_true(result is Err(Transaction(Failed(TryAlternate(_)))))
      })
    })
  })
  // A, then B; the redirect back to A is refused.
  assert_eq(hits.val, 2)
}

///|
/// A server that answers the first `failures` requests with a 500.
fn failing_then_ok(
  failures : Int32,
  seen : @ref.Ref[Int32],
) -> async (@transport.Datagram) -> @server.ServerOutcome {
  fn(datagram) {
    seen.val += 1
    let config = @server.ServerConfig::new()
    if seen.val > failures {
      return @server.process_binding_request(
        datagram.data()[:],
        datagram.source(),
        config,
      )
    }
    match @server.admit_request(datagram.data()[:], config) {
      Admitted(request) => request.respond_error(500, [], config)
      Answered(outcome) => outcome
      Indication(_) => Drop(IndicationReceived)
    }
  }
}

///|
async fn server_error_outcome(
  failures : Int32,
  resends : Int32,
) -> (Bool, Int32) {
  let seen = @ref.Ref::Ref(0)
  let ok = @transport.with_udp_agent(
    loopback_v4(),
    on_request=failing_then_ok(failures, seen),
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.binding(server.local_address(), resend_on_server_error=resends)
        })
        result is Ok(_)
      })
    },
  )
  (ok, seen.val)
}

///|
/// RFC 8489 §6.3.4: on a 500–599 "the client MAY resend the request;
/// clients that do so MUST limit the number of times they do this".
async test "resend_on_server_error resends after a 5xx, within its limit" {
  assert_eq(server_error_outcome(2, 2), (true, 3))
  assert_eq(server_error_outcome(2, 1), (false, 2))
  // Off by default.
  assert_eq(server_error_outcome(1, 0), (false, 1))
}

///|
async test "resend_on_server_error does not resend other errors" {
  let seen = @ref.Ref::Ref(0)
  let config = @server.ServerConfig::new()
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=datagram => {
      seen.val += 1
      match @server.admit_request(datagram.data()[:], config) {
        Admitted(request) => request.respond_error(400, [], config)
        Answered(outcome) => outcome
        Indication(_) => Drop(IndicationReceived)
      }
    },
    server => {
      @transport.with_udp_agent(loopback_v4(), client => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          client.binding(server.local_address(), resend_on_server_error=4)
        })
        assert_true(result is Err(Transaction(Failed(ServerError(_, _)))))
      })
    },
  )
  assert_eq(seen.val, 1)
}

///|
/// A cached session must not outlive the server state it came from: when a
/// session-started request fails (here the server changed realm, so its
/// unsigned 401 is untrusted and the request times out), the next request
/// starts over with a bare first request (RFC 8489 §9.2.3.1) and succeeds.
async test "a session that stops working is dropped" {
  let realm = @ref.Ref::Ref("example.org")
  let handler : async (@transport.Datagram) -> @server.ServerOutcome = fn(
    datagram,
  ) {
    let authentication = @server.LongTermAuthentication::new(
      realm.val,
      _ => "f//499k954d6OL34oL9FSTvy64sA",
      (_, _) => true,
      username => if username == "alice" { Some("secret") } else { None },
    )
    @server.process_long_term_binding_request(
      datagram.data()[:],
      datagram.source(),
      @server.ServerConfig::new(),
      authentication,
    )
  }
  @transport.with_udp_agent(loopback_v4(), on_request=handler, server => {
    @transport.with_udp_agent(loopback_v4(), client => {
      let credential = @engine.LongTerm("alice", "secret")
      let first = @async.with_timeout(TEST_DEADLINE_MS, () => {
        client.binding(server.local_address(), credential~)
      })
      assert_true(first is Ok(_))
      realm.val = "elsewhere.example"
      let stale = @async.with_timeout(TEST_DEADLINE_MS, () => {
        client.binding(
          server.local_address(),
          credential~,
          policy=quick_policy(),
        )
      })
      assert_true(stale is Err(_))
      let fresh = @async.with_timeout(TEST_DEADLINE_MS, () => {
        client.binding(server.local_address(), credential~)
      })
      assert_true(fresh is Ok(_))
    })
  })
}

///|
/// Whole-transaction timeouts do not inflate the RTO (they are not RTT
/// samples), and reading it does not keep it alive.
async test "timeouts do not back the RTO off" {
  @transport.with_udp_agent(
    loopback_v4(),
    on_request=_ => Drop(IndicationReceived),
    silent => {
      @transport.with_udp_agent(loopback_v4(), client => {
        for _ in 0..<3 {
          let _ = client.binding(silent.local_address(), policy=quick_policy())
        }
        assert_eq(client.rto_ms(silent.local_address()), 500)
      })
    },
  )
}
