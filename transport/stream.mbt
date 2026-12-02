///|
/// What a `StreamFramer` found at the front of a stream buffer.
#derive(Eq, Debug)
pub(all) enum FrameScan {
  /// More bytes are needed before the next frame is complete.
  Incomplete
  /// The buffer starts with a frame of `consumed` bytes; its payload — the
  /// message handed on for dispatch — is the `payload_length` bytes at
  /// `payload_offset` within it.
  Frame(consumed~ : Int32, payload_offset~ : Int32, payload_length~ : Int32)
  /// The buffer cannot start a frame; the stream cannot be resynchronised
  /// and is closed.
  Invalid
}

///|
/// How messages are delimited on a stream transport. RFC 8489 §6.2.2 STUN
/// has no framing of its own (`stun_framer`); RFC 4571 prefixes every
/// frame with its length (`rfc4571_framer`, used by ICE-TCP, RFC 6544); a
/// usage that interleaves its own frames with STUN, such as TURN
/// ChannelData, supplies its own with `StreamFramer::new`.
///
/// Every frame's payload is dispatched like a datagram: STUN requests to
/// `on_request`, indications and responses to the engine, anything else to
/// `on_other`. Every message sent — STUN and `send_raw` alike — goes through
/// `wrap` first.
pub struct StreamFramer {
  priv scan_fn : (BytesView) -> FrameScan
  priv wrap_fn : (Bytes) -> Bytes?
}

///|
/// A framer from a `scan` of the receive buffer and a `wrap` for outgoing
/// messages, which returns `None` for a message it cannot frame.
pub fn StreamFramer::new(
  scan~ : (BytesView) -> FrameScan,
  wrap~ : (Bytes) -> Bytes?,
) -> StreamFramer {
  { scan_fn: scan, wrap_fn: wrap, }
}

///|
pub fn StreamFramer::scan(self : StreamFramer, buffer : BytesView) -> FrameScan {
  (self.scan_fn)(buffer)
}

///|
pub fn StreamFramer::wrap(self : StreamFramer, message : Bytes) -> Bytes? {
  (self.wrap_fn)(message)
}

///|
/// Plain STUN over TCP/TLS (RFC 8489 §6.2.2): messages back to back,
/// delimited by the header's message length. Anything that is not a STUN
/// header is `Invalid`.
pub fn stun_framer() -> StreamFramer {
  StreamFramer::new(
    scan=buffer => {
      match @protocol.next_stream_message_length(buffer) {
        NeedMore(_) => Incomplete
        Complete(length) =>
          Frame(consumed=length, payload_offset=0, payload_length=length)
        Invalid(_) => Invalid
      }
    },
    wrap=message => Some(message),
  )
}

///|
/// RFC 4571 §2 framing: each frame is a 16-bit big-endian length followed by
/// that many bytes. A message over 65 535 bytes cannot be framed.
pub fn rfc4571_framer() -> StreamFramer {
  StreamFramer::new(
    scan=buffer => {
      if buffer.length() < 2 {
        return Incomplete
      }
      let length = (buffer[0].to_int() << 8) | buffer[1].to_int()
      if buffer.length() < 2 + length {
        Incomplete
      } else {
        Frame(consumed=2 + length, payload_offset=2, payload_length=length)
      }
    },
    wrap=message => {
      let length = message.length()
      if length > 0xFFFF {
        return None
      }
      Some(
        Bytes::makei(2 + length, i => {
          match i {
            0 => (length >> 8).to_byte()
            1 => length.to_byte()
            _ => message[i - 2]
          }
        }),
      )
    },
  )
}

///|
/// Raised by `StreamConnection::send_raw` when the framer cannot frame the
/// message.
#derive(Debug)
pub suberror FrameTooLarge

///|
/// Raised when sending on a stream connection that is closed.
#derive(Debug)
pub suberror StreamClosed

///|
/// Guards a connection's socket (and TLS session) against use after close.
/// Reads and writes run through `guarded`, which refuses them once the
/// session is closed and counts those in flight. `close` shuts the socket at
/// once — which wakes a writer parked on a full send buffer — but releases
/// the session (`SSL_free`) only when no read or write is still inside it:
/// freeing it under one would be a use-after-free in OpenSSL.
priv struct Session {
  mut closed : Bool
  mut active : Int32
  mut released : Bool
  /// Frees the session (TLS: `Tls::close`; TCP: nothing).
  release : () -> Unit
  /// Closes the socket.
  close_socket : () -> Unit
}

///|
fn Session::new(release : () -> Unit, close_socket : () -> Unit) -> Session {
  { closed: false, active: 0, released: false, release, close_socket, }
}

///|
async fn[T] Session::guarded(self : Session, operation : async () -> T) -> T {
  if self.closed {
    raise StreamClosed
  }
  self.active += 1
  defer {
    self.active -= 1
    self.release_if_idle()
  }
  operation()
}

///|
fn Session::release_if_idle(self : Session) -> Unit {
  if self.closed && self.active == 0 && !self.released {
    self.released = true
    (self.release)()
  }
}

///|
fn Session::close(self : Session) -> Unit {
  if self.closed {
    return
  }
  self.closed = true
  if self.active == 0 {
    // The usual order: the session first, then its socket.
    self.release_if_idle()
    (self.close_socket)()
  } else {
    // Wake whatever is parked on the socket; the last one out releases.
    (self.close_socket)()
  }
}

///|
/// The most bytes a stream may buffer while a frame is incomplete: a
/// maximal STUN message (20 + 65 535 bytes) with room to spare. A framer
/// that never completes a frame cannot make the connection buffer without
/// bound.
let max_pending_stream_bytes : Int32 = 0x20000

///|
/// The most bytes read from a stream at once.
let stream_read_chunk : Int32 = 0x10000

///|
/// A STUN agent on one stream connection (TCP now, TLS later). Like
/// `UdpAgent`, it runs client transactions, answers requests with
/// `on_request` and passes non-STUN frames to `on_other` — on the one
/// connection, as ICE-TCP's checks in both directions require. Its
/// transactions use reliable-transport rules (RFC 8489 §6.2.2: no
/// retransmissions, one Ti timeout).
///
/// When the connection closes, every waiting transaction fails with
/// `Failed(TransportFailure)` and later ones fail at once (§6.2.7).
pub struct StreamConnection {
  priv core : Core
  priv remote_address : @protocol.TransportAddress
  priv protocol : TransportProtocol
  priv close_stream : () -> Unit
  priv finish_stream : async () -> Unit
  /// Serialises writes: concurrent transactions and handlers must not
  /// interleave partial frames.
  priv writing : @async.Mutex
  /// The task reading the stream; cancelled by `close`, since closing the
  /// socket does not wake a pending read.
  priv mut receive_task : @async.Task[Unit]?
}

///|
pub fn StreamConnection::local_address(
  self : StreamConnection,
) -> @protocol.TransportAddress {
  self.core.local_address
}

///|
pub fn StreamConnection::remote_address(
  self : StreamConnection,
) -> @protocol.TransportAddress {
  self.remote_address
}

///|
pub fn StreamConnection::protocol(self : StreamConnection) -> TransportProtocol {
  self.protocol
}

///|
/// Closes the connection. Waiting transactions fail with
/// `Failed(TransportFailure)`.
pub fn StreamConnection::close(self : StreamConnection) -> Unit {
  self.core.shut_down()
  // Closing the socket does not wake a pending read, so the receive task is
  // cancelled too. The stream's `Session` keeps a TLS session alive until
  // that read has unwound.
  if self.receive_task is Some(task) {
    task.cancel()
  }
  (self.close_stream)()
}

///|
/// Ends the session cleanly (TLS close_notify) once no frame is being
/// written.
async fn StreamConnection::finish(self : StreamConnection) -> Unit {
  self.writing.acquire()
  defer self.writing.release()
  (self.finish_stream)()
}

///|
/// Runs one client transaction of any method on this connection (see
/// `UdpAgent::request`). The default policy is
/// `@engine.reliable_transport_policy`: one send, then Ti.
pub async fn StreamConnection::request(
  self : StreamConnection,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
  policy~ : @engine.RetransmissionPolicy = @engine.reliable_transport_policy,
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
) -> Result[Response, TransactionFailure] {
  self.core.request(
    self.remote_address,
    stun_method,
    attributes,
    Some(policy),
    credential,
    fingerprint,
  )
}

///|
/// Runs a Binding transaction with the peer and decodes the mapped
/// address.
pub async fn StreamConnection::binding(
  self : StreamConnection,
  policy~ : @engine.RetransmissionPolicy = @engine.reliable_transport_policy,
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
) -> Result[BindingResult, BindingFailure] {
  self.core.binding(self.remote_address, Some(policy), credential, fingerprint)
}

///|
/// Sends one indication to the peer. Raises if it cannot be sent.
pub async fn StreamConnection::indicate(
  self : StreamConnection,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
) -> Result[Unit, @engine.StartTransactionError] {
  self.core.indicate(
    self.remote_address,
    stun_method,
    attributes,
    credential,
    fingerprint,
  )
}

///|
/// Sends `data` through the framer's `wrap`. Raises `FrameTooLarge` if the
/// framer refuses it, or the stream's error if it cannot be written.
pub async fn StreamConnection::send_raw(
  self : StreamConnection,
  data : Bytes,
) -> Unit {
  (self.core.send)(data, self.remote_address)
}

///|
/// The parts of a connected stream the driver needs, so TCP and TLS share
/// one implementation.
priv struct Stream {
  read : async () -> Bytes?
  write : async (Bytes) -> Unit
  /// Ends the session cleanly when the user is done (TLS close_notify);
  /// best effort, bounded in time.
  finish : async () -> Unit
  /// Idempotent and safe while a read or write is in flight (`Session`).
  close : () -> Unit
  local_address : @protocol.TransportAddress
  remote_address : @protocol.TransportAddress
  /// The socket's view of the peer, for `Datagram.reply_to`.
  remote_socket_address : @socket.Addr
  protocol : TransportProtocol
}

///|
/// Builds the connection's driver. Writes are serialised: concurrent
/// transactions and handlers must not interleave partial frames.
fn new_stream_connection(
  stream : Stream,
  framer : StreamFramer,
  handlers : Handlers,
  new_engine : () -> @engine.Engine,
  software : @protocol.WireText?,
  spawn : (async () -> Unit) -> @async.Task[Unit],
) -> StreamConnection {
  let writing = @async.Mutex()
  let send = async fn(message : Bytes, _ : @protocol.TransportAddress) {
    guard framer.wrap(message) is Some(framed) else { raise FrameTooLarge }
    writing.acquire()
    defer writing.release()
    (stream.write)(framed)
  }
  let core = Core::new(
    spawn,
    handlers,
    stream.local_address,
    Reliable,
    send,
    (message, _) => send(message, stream.remote_address),
    new_engine,
    software,
    // A stream's own flow control limits it (RFC 8489 §6.2).
    None,
  )
  StreamConnection::{
    core,
    remote_address: stream.remote_address,
    protocol: stream.protocol,
    close_stream: stream.close,
    finish_stream: stream.finish,
    writing,
    receive_task: None,
  }
}

///|
/// Reads the stream until it ends, fails or carries something the framer
/// rejects, dispatching every frame; then shuts the connection's driver
/// down and closes the stream.
async fn receive_frames(
  connection : StreamConnection,
  stream : Stream,
  framer : StreamFramer,
) -> Unit {
  defer {
    connection.core.shut_down()
    (stream.close)()
  }
  read_frames(stream.read, framer, payload => {
    connection.core.dispatch_inbound(Datagram::{
      data: payload,
      source: stream.remote_address,
      local_address: stream.local_address,
      protocol: stream.protocol,
      reply_to: stream.remote_socket_address,
    })
  })
}

///|
/// The framing loop: accumulates what `read` returns and hands each complete
/// frame's payload to `deliver`, in order. Returns at the end of the stream,
/// on a read error, on an `Invalid` or inconsistent scan, or when an
/// incomplete frame outgrows `max_pending_stream_bytes`.
async fn read_frames(
  read : async () -> Bytes?,
  framer : StreamFramer,
  deliver : async (Bytes) -> Unit,
) -> Unit {
  let mut pending : Bytes = b""
  while true {
    let chunk = read() catch { _ => None }
    guard chunk is Some(chunk) else { return }
    pending = concat_bytes(pending, chunk)
    // Frames are cut by advancing `start`; the buffer is compacted once
    // per read, so many small frames in one read cost linear time.
    let mut start = 0
    while start < pending.length() {
      let rest = pending.length() - start
      match framer.scan(pending[start:]) {
        Incomplete => {
          if rest > max_pending_stream_bytes {
            return
          }
          break
        }
        Invalid => return
        Frame(consumed~, payload_offset~, payload_length~) => {
          // A user framer is not trusted to stay inside the buffer or to
          // make progress.
          guard consumed >= 1 &&
            consumed <= rest &&
            payload_offset >= 0 &&
            payload_length >= 0 &&
            payload_offset + payload_length <= consumed else {
            return
          }
          let payload_start = start + payload_offset
          let payload = pending[payload_start:payload_start + payload_length].to_owned()
          start = start + consumed
          // An empty frame (an RFC 4571 keepalive) carries no message.
          if payload_length > 0 {
            deliver(payload)
          }
        }
      }
    }
    pending = pending[start:].to_owned()
  }
}

///|
fn concat_bytes(a : Bytes, b : Bytes) -> Bytes {
  if a.length() == 0 {
    return b
  }
  Bytes::makei(a.length() + b.length(), i => {
    if i < a.length() {
      a[i]
    } else {
      b[i - a.length()]
    }
  })
}

///|
/// Connects to `remote` over TCP and runs `f` with a STUN agent on the
/// connection; the connection is closed when `f` returns. Handlers and
/// `software` work as for `with_udp_agent`, on frames cut by `framer`
/// (plain STUN by default); there is no size limit on a stream.
pub async fn[X] with_tcp_connection(
  remote : @protocol.TransportAddress,
  f : async (StreamConnection) -> X,
  framer~ : StreamFramer = stun_framer(),
  connect_timeout_ms~ : Int32 = default_connect_timeout_ms,
  on_request? : async (Datagram) -> @server.ServerOutcome,
  on_indication? : async (@protocol.Message, Datagram) -> Unit,
  on_other? : async (Datagram) -> Unit,
  additional_known_attributes? : ArrayView[UInt32],
  require_fingerprint~ : Bool = false,
  software? : @protocol.WireText,
) -> X {
  let new_engine = () => {
    @engine.Engine::new(additional_known_attributes?, require_fingerprint~)
  }
  let remote_socket_address = to_socket_addr(remote)
  let tcp = @async.with_timeout(connect_timeout_ms, () => {
    @socket.Tcp::connect(remote_socket_address)
  })
  let stream = tcp_stream(tcp, remote_socket_address, remote)
  defer (stream.close)()
  run_client_stream(
    stream,
    framer,
    Handlers::{ on_request, on_indication, on_other, },
    new_engine,
    software,
    f,
  )
}

///|
/// How long `with_tcp_connection` and `with_tls_connection` wait for the
/// connection (and the TLS handshake) by default. No transaction exists
/// yet, so RFC 8489's Ti does not bound this wait.
pub let default_connect_timeout_ms : Int32 = 10000

///|
/// Which certificate authorities a TLS client trusts.
#derive(Eq, Debug)
pub(all) enum TlsTrust {
  /// The operating system's trust store.
  SystemRoots
  /// The CA certificates in a PEM file (a private deployment, tests).
  CustomCaFile(String)
}

///|
/// Connects to `remote` over TLS (a `stuns` server, RFC 8489 §6.2.3 and
/// §8.1) and runs `f` with a STUN agent on the connection, as
/// `with_tcp_connection` does over TCP.
///
/// The server's certificate must chain to `trust` and match `host`
/// (RFC 6125 via OpenSSL's host check; `host` is also sent as SNI), so the
/// host name is required: RFC 8489 §8.1 rejects a `stuns` URI that names an
/// IP address. Raises if the connection or the TLS handshake fails —
/// including on an untrusted or mismatched certificate.
///
/// The TLS versions and cipher suites are `moonbitlang/async`'s OpenSSL
/// defaults; it offers no way to restrict them further (BCP 195).
pub async fn[X] with_tls_connection(
  remote : @protocol.TransportAddress,
  host : String,
  f : async (StreamConnection) -> X,
  trust~ : TlsTrust = SystemRoots,
  framer~ : StreamFramer = stun_framer(),
  connect_timeout_ms~ : Int32 = default_connect_timeout_ms,
  on_request? : async (Datagram) -> @server.ServerOutcome,
  on_indication? : async (@protocol.Message, Datagram) -> Unit,
  on_other? : async (Datagram) -> Unit,
  additional_known_attributes? : ArrayView[UInt32],
  require_fingerprint~ : Bool = false,
  software? : @protocol.WireText,
) -> X {
  let new_engine = () => {
    @engine.Engine::new(additional_known_attributes?, require_fingerprint~)
  }
  let remote_socket_address = to_socket_addr(remote)
  let (tcp, tls) = @async.with_timeout(connect_timeout_ms, () => {
    let tcp = @socket.Tcp::connect(remote_socket_address)
    errdefer tcp.close()
    let tls = @tls.Tls::client(
      tcp,
      host~,
      trust=match trust {
        SystemRoots => SystemRoot
        CustomCaFile(path) => CustomPemFile(path)
      },
    )
    (tcp, tls)
  })
  let session = Session::new(() => tls.close(), () => tcp.close())
  let stream : Stream = {
    read: () => session.guarded(() => tls.read_some(max_len=stream_read_chunk)),
    write: bytes => session.guarded(() => tls.write(bytes)),
    // close_notify, so the server does not see a truncated session.
    finish: () => {
      let _ = @async.with_timeout_opt(tls_shutdown_timeout_ms, () => {
        session.guarded(() => tls.shutdown()) catch {
          _ => ()
        }
      })
    },
    close: () => session.close(),
    local_address: from_socket_addr(tcp.addr),
    remote_address: remote,
    remote_socket_address,
    protocol: Tls,
  }
  defer (stream.close)()
  run_client_stream(
    stream,
    framer,
    Handlers::{ on_request, on_indication, on_other, },
    new_engine,
    software,
    f,
  )
}

///|
/// How long a TLS close_notify may take before the connection is simply
/// closed.
let tls_shutdown_timeout_ms : Int32 = 1000

///|
/// Runs `f` with an agent on a connected client stream; the stream is
/// closed when `f` returns.
async fn[X] run_client_stream(
  stream : Stream,
  framer : StreamFramer,
  handlers : Handlers,
  new_engine : () -> @engine.Engine,
  software : @protocol.WireText?,
  f : async (StreamConnection) -> X,
) -> X {
  @async.with_task_group(group => {
    let connection = new_stream_connection(
      stream,
      framer,
      handlers,
      new_engine,
      software,
      task => group.spawn(task, no_wait=true, allow_failure=true),
    )
    connection.receive_task = Some(
      group.spawn(
        () => receive_frames(connection, stream, framer),
        no_wait=true,
      ),
    )
    let result = f(connection)
    connection.finish()
    result
  })
}

///|
/// Listens on `local` for TCP connections and serves STUN on each until
/// `f` returns; `f` gets the bound address (with the port the OS chose when
/// `local` asked for port 0). Every connection gets its own agent: requests
/// are answered on the connection they arrived on (RFC 8489 §6.3.13 — the
/// server never opens a connection back), and `on_connection`, if given,
/// runs alongside it with the connection (to send on it, or to close it)
/// and is cancelled when the connection ends.
pub async fn[X] with_tcp_server(
  local_address : @protocol.TransportAddress,
  f : async (@protocol.TransportAddress) -> X,
  framer~ : StreamFramer = stun_framer(),
  on_request? : async (Datagram) -> @server.ServerOutcome,
  on_indication? : async (@protocol.Message, Datagram) -> Unit,
  on_other? : async (Datagram) -> Unit,
  on_connection? : async (StreamConnection) -> Unit,
  additional_known_attributes? : ArrayView[UInt32],
  require_fingerprint~ : Bool = false,
  software? : @protocol.WireText,
) -> X {
  let new_engine = () => {
    @engine.Engine::new(additional_known_attributes?, require_fingerprint~)
  }
  let listener = @socket.TcpServer(
    to_socket_addr(local_address),
    dual_stack=false,
  )
  let bound = from_socket_addr(listener.addr)
  let handlers = Handlers::{ on_request, on_indication, on_other, }
  @async.with_task_group(group => {
    group.add_defer(() => listener.close())
    group.spawn_bg(
      () => {
        listener.run_forever(allow_failure=true, (tcp, peer) => {
          let remote = from_socket_addr(peer) catch { _ => return }
          let stream = tcp_stream(tcp, peer, remote)
          @async.with_task_group(connection_group => {
            let connection = new_stream_connection(
              stream,
              framer,
              handlers,
              new_engine,
              software,
              task => {
                connection_group.spawn(task, no_wait=true, allow_failure=true)
              },
            )
            // Ends the connection when the stream ends or `close` cancels
            // it; `on_connection` is cancelled with it.
            connection.receive_task = Some(
              connection_group.spawn(() => {
                receive_frames(connection, stream, framer)
              }),
            )
            if on_connection is Some(handler) {
              connection_group.spawn_bg(
                () => handler(connection) catch { _ => () },
                no_wait=true,
              )
            }
          })
        })
      },
      no_wait=true,
    )
    f(bound)
  })
}

///|
fn tcp_stream(
  tcp : @socket.Tcp,
  remote_socket_address : @socket.Addr,
  remote_address : @protocol.TransportAddress,
) -> Stream raise {
  let session = Session::new(() => (), () => tcp.close())
  {
    read: () => session.guarded(() => tcp.read_some(max_len=stream_read_chunk)),
    write: bytes => session.guarded(() => tcp.write(bytes)),
    finish: () => (),
    close: () => session.close(),
    local_address: from_socket_addr(tcp.addr),
    remote_address,
    remote_socket_address,
    protocol: Tcp,
  }
}
