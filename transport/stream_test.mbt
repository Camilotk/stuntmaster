///|
async fn tcp_binding_round_trip(bind_to : @protocol.TransportAddress) -> Unit {
  @transport.with_tcp_server(
    bind_to,
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    server => {
      @transport.with_tcp_connection(server, connection => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          connection.binding()
        })
        guard result is Ok(binding) else {
          fail("binding failed: \{@debug.to_string(result)}")
        }
        assert_eq(binding.mapped_address(), connection.local_address())
        assert_eq(binding.response().source(), server)
        assert_eq(connection.remote_address(), server)
        assert_eq(connection.protocol(), Tcp)
      })
    },
  )
}

///|
async test "Binding over TCP/IPv4 reports the client's address" {
  tcp_binding_round_trip(loopback_v4())
}

///|
async test "Binding over TCP/IPv6 reports the client's address" {
  tcp_binding_round_trip(loopback_v6())
}

///|
async test "long-term credentials work over TCP" {
  let authentication = @server.LongTermAuthentication::new(
    "example.org",
    _ => "f//499k954d6OL34oL9FSTvy64sA",
    (_, _) => true,
    username => if username == "alice" { Some("secret") } else { None },
  )
  let config = @server.ServerConfig::new()
  @transport.with_tcp_server(
    loopback_v4(),
    on_request=datagram => {
      assert_eq(datagram.protocol(), Tcp)
      @server.process_long_term_binding_request(
        datagram.data()[:],
        datagram.source(),
        config,
        authentication,
      )
    },
    server => {
      @transport.with_tcp_connection(server, connection => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          connection.binding(credential=LongTerm("alice", "secret"))
        })
        guard result is Ok(binding) else {
          fail("binding failed: \{@debug.to_string(result)}")
        }
        assert_eq(binding.mapped_address(), connection.local_address())
      })
    },
  )
}

///|
async test "one server serves several connections" {
  @transport.with_tcp_server(
    loopback_v4(),
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    server => {
      @transport.with_tcp_connection(server, first => {
        @transport.with_tcp_connection(server, second => {
          let results = @async.with_timeout(TEST_DEADLINE_MS, () => {
            @async.all([
              async fn() { first.binding() },
              async fn() { second.binding() },
            ])
          })
          guard results is [Ok(a), Ok(b)] else { fail("a binding failed") }
          assert_eq(a.mapped_address(), first.local_address())
          assert_eq(b.mapped_address(), second.local_address())
          assert_true(a.mapped_address() != b.mapped_address())
        })
      })
    },
  )
}

///|
/// RFC 8489 §6.2.7: a connection failure fails in-progress transactions;
/// the client must not wait out Ti (39.5 s).
async test "a closed connection fails pending and later transactions" {
  @transport.with_tcp_server(
    loopback_v4(),
    on_request=_ => Drop(IndicationReceived),
    on_connection=connection => {
      @async.sleep(50)
      connection.close()
    },
    server => {
      @transport.with_tcp_connection(server, connection => {
        let pending = @async.with_timeout(TEST_DEADLINE_MS, () => {
          connection.binding()
        })
        assert_eq(
          pending.map(_ => ()),
          Err(Transaction(Failed(TransportFailure))),
        )
        let later = @async.with_timeout(TEST_DEADLINE_MS, () => {
          connection.binding()
        })
        assert_eq(
          later.map(_ => ()),
          Err(Transaction(Failed(TransportFailure))),
        )
      })
    },
  )
}

///|
async test "Binding works with RFC 4571 framing" {
  @transport.with_tcp_server(
    loopback_v4(),
    framer=@transport.rfc4571_framer(),
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    server => {
      @transport.with_tcp_connection(
        server,
        framer=@transport.rfc4571_framer(),
        connection => {
          let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
            connection.binding()
          })
          guard result is Ok(binding) else {
            fail("binding failed: \{@debug.to_string(result)}")
          }
          assert_eq(binding.mapped_address(), connection.local_address())
        },
      )
    },
  )
}

///|
/// A framer for a made-up usage that, like TURN ChannelData (RFC 8656
/// §12.5), interleaves its own frames with STUN: a first byte in
/// 0x40–0x7F, a 2-byte length at offset 2, the payload padded to 4 bytes.
fn channel_like_framer() -> @transport.StreamFramer {
  let stun = @transport.stun_framer()
  @transport.StreamFramer::new(
    scan=buffer => {
      if buffer.length() >= 1 && buffer[0] >= 0x40 && buffer[0] <= 0x7F {
        if buffer.length() < 4 {
          return Incomplete
        }
        let length = (buffer[2].to_int() << 8) | buffer[3].to_int()
        let padded = 4 + (length + 3) / 4 * 4
        if buffer.length() < padded {
          Incomplete
        } else {
          Frame(consumed=padded, payload_offset=0, payload_length=4 + length)
        }
      } else {
        stun.scan(buffer)
      }
    },
    wrap=bytes => Some(bytes),
  )
}

///|
async test "a custom framer interleaves its own frames with STUN" {
  let inbox : @async.Queue[Bytes] = @async.Queue(kind=Unbounded)
  @transport.with_tcp_server(
    loopback_v4(),
    framer=channel_like_framer(),
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    on_other=datagram => inbox.put(datagram.data()),
    server => {
      @transport.with_tcp_connection(server, framer=channel_like_framer(), connection => {
        // 3 payload bytes, padded to 4 on the stream.
        connection.send_raw(b"\x40\x01\x00\x03abc\x00")
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          connection.binding()
        })
        assert_true(result is Ok(_))
        let frame = @async.with_timeout(TEST_DEADLINE_MS, () => inbox.get())
        assert_eq(frame, b"\x40\x01\x00\x03abc")
      })
    },
  )
}

///|
/// A STUN-only stream cannot be resynchronised after garbage (RFC 8489
/// §6.2.2 delimits messages only by their length), so the server drops the
/// connection.
async test "garbage on a STUN-only stream closes the connection" {
  @transport.with_tcp_server(
    loopback_v4(),
    on_request=@transport.binding_responder(@server.ServerConfig::new()),
    server => {
      @transport.with_tcp_connection(server, connection => {
        connection.send_raw(b"\xff\xff\xff\xff")
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          connection.binding()
        })
        assert_eq(
          result.map(_ => ()),
          Err(Transaction(Failed(TransportFailure))),
        )
      })
    },
  )
}

///|
test "rfc4571_framer frames by the 2-byte length prefix" {
  let framer = @transport.rfc4571_framer()
  assert_eq(framer.scan(b"\x00"[:]), Incomplete)
  assert_eq(framer.scan(b"\x00\x03ab"[:]), Incomplete)
  assert_eq(
    framer.scan(b"\x00\x03abcXY"[:]),
    Frame(consumed=5, payload_offset=2, payload_length=3),
  )
  assert_eq(framer.wrap(b"abc"), Some(b"\x00\x03abc"))
  assert_eq(framer.wrap(Bytes::make(65536, 0)), None)
}

///|
/// Closing our own side must fail the waiting transaction at once, not
/// after Ti; and a server handler that closes a connection must end it.
async test "close() on our side fails waiting transactions" {
  let ended : @async.Queue[Unit] = @async.Queue(kind=Unbounded)
  @transport.with_tcp_server(
    loopback_v4(),
    on_request=_ => Drop(IndicationReceived),
    server => {
      @transport.with_tcp_connection(server, connection => {
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          @async.with_task_group(group => {
            group.spawn_bg(() => {
              @async.sleep(50)
              connection.close()
            })
            connection.binding()
          })
        })
        assert_eq(
          result.map(_ => ()),
          Err(Transaction(Failed(TransportFailure))),
        )
        ended.put(())
      })
    },
  )
  assert_true(ended.try_get() is Some(_))
}

///|
async test "a server handler can close its connection" {
  @transport.with_tcp_server(
    loopback_v4(),
    on_connection=connection => connection.close(),
    server => {
      @transport.with_tcp_connection(server, connection => {
        // The server closes at once; the client sees the end of the stream.
        let result = @async.with_timeout(TEST_DEADLINE_MS, () => {
          connection.binding()
        })
        assert_eq(
          result.map(_ => ()),
          Err(Transaction(Failed(TransportFailure))),
        )
      })
    },
  )
}

///|
async test "sending on a closed TCP connection raises StreamClosed" {
  @transport.with_tcp_server(loopback_v4(), server => {
    @transport.with_tcp_connection(server, connection => {
      connection.close()
      let raised = try {
        connection.send_raw(b"after close")
        false
      } catch {
        @transport.StreamClosed => true
        _ => false
      }
      assert_true(raised)
    })
  })
}
