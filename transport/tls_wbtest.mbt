///|
/// `moonbitlang/async`'s TLS server is internal and test-only, so these
/// tests put `openssl s_server -quiet` (binary-transparent: decrypted bytes
/// on stdout, stdin bytes encrypted back) in front of a STUN Binding
/// responder fed from its stdout. Needs the `openssl` CLI (present on
/// macOS and the Linux CI runners). Certificates: `testdata/generate.sh`.
/// Paths are relative to the module root, where `moon test` runs.
async fn with_tls_front(
  f : async (@protocol.TransportAddress, @ref.Ref[@protocol.TransportAddress?]) -> Unit,
) -> Unit {
  // The port is probed, released, then handed to s_server; another process
  // may take it in between, so a start that never listens is retried on a
  // fresh port.
  for _ in 0..<3 {
    if try_tls_front(f) {
      return
    }
  }
  fail("openssl s_server never listened")
}

///|
async fn try_tls_front(
  f : async (@protocol.TransportAddress, @ref.Ref[@protocol.TransportAddress?]) -> Unit,
) -> Bool {
  let probe = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  let port = probe.addr.port()
  probe.close()
  let (child_stdin, to_child) = @process.write_to_process()
  let (from_child, child_stdout) = @process.read_from_process()
  // The relay cannot see the client's address; the test supplies it.
  let client : @ref.Ref[@protocol.TransportAddress?] = @ref.Ref::Ref(None)
  @async.with_task_group(group => {
    let server = @process.spawn(
      group,
      "openssl",
      [
        "s_server",
        "-quiet",
        "-accept",
        port.to_string(),
        "-cert",
        "transport/testdata/server.pem",
        "-key",
        "transport/testdata/server-key.pem",
      ],
      stdin=child_stdin,
      stdout=child_stdout,
      no_wait=true,
    )
    group.spawn_bg(no_wait=true, () => {
      read_frames(() => from_child.read_some(), stun_framer(), frame => {
        guard client.val is Some(source) else { return }
        let outcome = @server.process_binding_request(
          frame[:],
          source,
          @server.ServerConfig::new(),
        )
        if outcome is Respond(response) {
          to_child.write(response)
        }
      })
    })
    let remote = @protocol.TransportAddress::new(
      Ipv4(@protocol.Ipv4Address::from_bytes(b"\x7f\x00\x00\x01").unwrap()),
      @protocol.Port::new(port.reinterpret_as_uint()).unwrap(),
    )
    // Wait until s_server listens. A refused connection must not pass for
    // a refused certificate in the tests below.
    let listening = for _ in 0..<250 {
      let tcp = @socket.Tcp::connect(@socket.Addr::new(0x7f000001, port)) catch {
        _ => {
          @async.sleep(20)
          continue
        }
      }
      tcp.close()
      break true
    } nobreak {
      false
    }
    if !listening {
      server.cancel()
      return false
    }
    f(remote, client)
    server.cancel()
    true
  })
}

///|
async test "Binding over TLS with a verified certificate" {
  with_tls_front((remote, client) => {
    let mapped = @async.with_timeout(5000, () => {
      with_tls_connection(
        remote,
        "localhost",
        trust=CustomCaFile("transport/testdata/ca.pem"),
        connection => {
          assert_eq(connection.protocol(), Tls)
          client.val = Some(connection.local_address())
          let result = connection.binding()
          guard result is Ok(binding) else {
            fail("binding failed: \{@debug.to_string(result)}")
          }
          assert_eq(binding.mapped_address(), connection.local_address())
          binding.mapped_address()
        },
      )
    })
    assert_true(mapped.port().value() != 0)
  })
}

///|
async test "TLS refuses a certificate for another host" {
  with_tls_front((remote, _) => {
    let refused = try {
      with_tls_connection(
        remote,
        "stun.example.org",
        trust=CustomCaFile("transport/testdata/ca.pem"),
        _ => (),
      )
      false
    } catch {
      // A certificate failure, not a refused connection or another error.
      @tls.TlsError(_) => true
      _ => false
    }
    assert_true(refused)
  })
}

///|
async test "TLS refuses a certificate outside the trusted roots" {
  with_tls_front((remote, _) => {
    let refused = try {
      with_tls_connection(remote, "localhost", trust=SystemRoots, _ => ())
      false
    } catch {
      // A certificate failure, not a refused connection or another error.
      @tls.TlsError(_) => true
      _ => false
    }
    assert_true(refused)
  })
}

///|
/// After the peer ends the session, sending must fail cleanly: on TLS a
/// write after the session is freed would be a use-after-free in OpenSSL.
async test "sending on a TLS connection the peer closed raises StreamClosed" {
  with_tls_front((remote, _) => {
    with_tls_connection(
      remote,
      "localhost",
      trust=CustomCaFile("transport/testdata/ca.pem"),
      connection => {
        connection.close()
        let raised = try {
          connection.send_raw(b"after close")
          false
        } catch {
          StreamClosed => true
          _ => false
        }
        assert_true(raised)
        let indicated = try {
          let _ = connection.indicate(Binding, [])
          false
        } catch {
          StreamClosed => true
          _ => false
        }
        assert_true(indicated)
      },
    )
  })
}

///|
/// A peer that accepts TCP but never answers the ClientHello must not hang
/// the caller: no transaction has started, so Ti does not apply.
async test "a TLS handshake with a silent peer times out" {
  // A framer that never completes a frame: the server reads the
  // ClientHello and says nothing (a plain STUN server would drop it).
  let never = StreamFramer::new(scan=_ => Incomplete, wrap=bytes => Some(bytes))
  with_tcp_server(loopback_for_tls(), framer=never, silent => {
    let timed_out = try {
      with_tls_connection(
        silent,
        "localhost",
        trust=CustomCaFile("transport/testdata/ca.pem"),
        connect_timeout_ms=200,
        _ => (),
      )
      false
    } catch {
      @async.TimeoutError => true
      _ => false
    }
    assert_true(timed_out)
  })
}

///|
fn loopback_for_tls() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    Ipv4(@protocol.Ipv4Address::from_bytes(b"\x7f\x00\x00\x01").unwrap()),
    @protocol.Port::new(0).unwrap(),
  )
}
