///|
/// A STUN agent on one UDP socket: client transactions, a server request
/// handler and non-STUN pass-through all share the socket, as ICE (checks
/// sent and answered on one socket) and TURN (ChannelData beside STUN)
/// require.
///
/// It drives the pure `@engine.Engine`: received datagrams and fired timers
/// become `Event`s, and the `Effect`s it returns become socket sends, timers
/// and completed transactions. All I/O, time and randomness live here.
///
/// Created only by `with_udp_agent`, which scopes its socket and background
/// tasks.
pub struct UdpAgent {
  priv core : Core
  priv socket : @socket.UdpServer
}

///|
/// Binds a UDP socket to `local_address` and runs `f` with an agent on it. The
/// receive loop and retransmission timers run in the background until `f`
/// returns; then they are cancelled and the socket is closed.
///
/// Inbound datagrams are dispatched by kind:
/// - not STUN (no valid STUN header with the magic cookie) → `on_other`,
///   so another protocol can share the socket (TURN ChannelData, ...);
/// - a STUN request → `on_request`. A `Respond` outcome is sent back to the
///   request's source on this socket (RFC 8489 §6.3.13). Without a handler,
///   requests are dropped;
/// - a STUN indication → validated by the engine, then `on_indication`;
/// - a STUN response → the engine. A response matching no transaction
///   started on this agent is dropped.
///
/// An error a handler raises is dropped with the datagram that caused it,
/// so one bad datagram cannot stop the agent. Cancellation still propagates.
///
/// `additional_known_attributes` declares the usage's comprehension-required
/// attributes, as for `@engine.Engine::new`. An IPv6 `local_address` is bound
/// IPv6-only, so IPv4 peers are never reported as v4-mapped IPv6 addresses.
pub async fn[X] with_udp_agent(
  local_address : @protocol.TransportAddress,
  f : async (UdpAgent) -> X,
  on_request? : async (Datagram) -> @server.ServerOutcome,
  on_indication? : async (@protocol.Message, Datagram) -> Unit,
  on_other? : async (Datagram) -> Unit,
  additional_known_attributes? : ArrayView[UInt32],
) -> X {
  let socket = @socket.UdpServer(
    to_socket_addr(local_address),
    dual_stack=false,
  )
  @async.with_task_group(group => {
    group.add_defer(() => socket.close())
    let core = Core::new(
      task => group.spawn(task, no_wait=true, allow_failure=true),
      Handlers::{ on_request, on_indication, on_other, },
      from_socket_addr(socket.addr),
      Unreliable,
      (bytes, destination) => socket.sendto(bytes, to_socket_addr(destination)),
      (bytes, datagram) => socket.sendto(bytes, datagram.reply_to),
      additional_known_attributes,
    )
    let agent = UdpAgent::{ core, socket, }
    group.spawn_bg(() => agent.receive_loop(), no_wait=true)
    f(agent)
  })
}

///|
/// The address the socket is bound to, with the port the OS chose when
/// `local_address` asked for port 0.
pub fn UdpAgent::local_address(self : UdpAgent) -> @protocol.TransportAddress {
  self.core.local_address
}

///|
/// Runs one client transaction of any method (RFC 8489 §6.2.1 over UDP) and
/// waits for its outcome. Credentials, challenge retries with fresh
/// transaction ids, FINGERPRINT and retransmissions are the engine's (see
/// `@engine.start_transaction`); transaction ids come from the OS CSPRNG.
///
/// If the caller is cancelled while waiting, the transaction is cancelled
/// with it.
pub async fn UdpAgent::request(
  self : UdpAgent,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
  policy~ : @engine.RetransmissionPolicy = @engine.default_retransmission_policy,
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
) -> Result[Response, TransactionFailure] {
  self.core.request(
    destination, stun_method, attributes, policy, credential, fingerprint,
  )
}

///|
/// A Binding transaction that succeeded, with its decoded
/// XOR-MAPPED-ADDRESS (or MAPPED-ADDRESS).
#derive(Debug)
pub struct BindingResult {
  mapped_address : @protocol.TransportAddress
  response : Response
}

///|
/// The server-reflexive transport address the server saw.
pub fn BindingResult::mapped_address(
  self : BindingResult,
) -> @protocol.TransportAddress {
  self.mapped_address
}

///|
pub fn BindingResult::response(self : BindingResult) -> Response {
  self.response
}

///|
/// Why a Binding transaction yielded no mapped address.
#derive(Eq, Debug)
pub(all) enum BindingFailure {
  Transaction(TransactionFailure)
  /// The success response carried no usable mapped address.
  MappedAddress(@engine.MappedAddressError)
}

///|
/// Runs a Binding transaction against `server` and decodes the mapped
/// address from the response.
pub async fn UdpAgent::binding(
  self : UdpAgent,
  server : @protocol.TransportAddress,
  policy~ : @engine.RetransmissionPolicy = @engine.default_retransmission_policy,
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
) -> Result[BindingResult, BindingFailure] {
  self.core.binding(server, policy, credential, fingerprint)
}

///|
/// One call that discovers this host's server-reflexive address: binds an
/// ephemeral UDP socket of `server`'s address family, runs one Binding
/// transaction and closes the socket. Raises only if the socket cannot be
/// opened.
pub async fn query_mapped_address(
  server : @protocol.TransportAddress,
  policy~ : @engine.RetransmissionPolicy = @engine.default_retransmission_policy,
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
) -> Result[@protocol.TransportAddress, BindingFailure] {
  let wildcard : @protocol.IpAddress = match server.ip() {
    Ipv4(_) =>
      Ipv4(@protocol.Ipv4Address::from_bytes(b"\x00\x00\x00\x00").unwrap())
    Ipv6(_) =>
      Ipv6(@protocol.Ipv6Address::from_bytes(Bytes::make(16, 0)).unwrap())
  }
  let local_address = @protocol.TransportAddress::new(
    wildcard,
    @protocol.Port::new(0).unwrap(),
  )
  with_udp_agent(local_address, agent => {
    agent
    .binding(server, policy~, credential~, fingerprint~)
    .map(result => result.mapped_address)
  })
}

///|
/// Sends one indication (RFC 8489 §6.2: never retransmitted, no response).
/// Raises if the datagram cannot be sent.
pub async fn UdpAgent::indicate(
  self : UdpAgent,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
) -> Result[Unit, @protocol.EncodeError] {
  self.core.indicate(destination, stun_method, attributes)
}

///|
/// Sends bytes as they are, for traffic that shares the socket with STUN
/// (TURN ChannelData, application data, ...). Raises if the datagram cannot
/// be sent.
pub async fn UdpAgent::send_raw(
  self : UdpAgent,
  data : Bytes,
  destination : @protocol.TransportAddress,
) -> Unit {
  (self.core.send)(data, destination)
}

///|
/// A request handler that answers Binding requests with
/// `@server.process_binding_request` (no authentication).
pub fn binding_responder(
  config : @server.ServerConfig,
) -> async (Datagram) -> @server.ServerOutcome {
  fn(datagram) {
    @server.process_binding_request(datagram.data[:], datagram.source, config)
  }
}

///|
/// The largest UDP payload: 65 535 − the 8-byte UDP header. (IPv4's own
/// header caps it at 65 507 there; IPv6's does not count against it.)
let max_udp_payload : Int32 = 65527

///|
/// Pause after a failed receive, so an error that recurs on every read
/// cannot spin the receive loop and starve the agent's other tasks.
let receive_error_backoff_ms : Int32 = 10

///|
async fn UdpAgent::receive_loop(self : UdpAgent) -> Unit {
  let buffer = FixedArray::make(max_udp_payload, b'\x00')
  while true {
    // A transient socket error (e.g. an ICMP error reported on the next
    // read) concerns one earlier datagram; keep serving the socket.
    let (length, from) = self.socket.recvfrom(buffer) catch {
      _ => {
        @async.sleep(receive_error_backoff_ms)
        continue
      }
    }
    let source = from_socket_addr(from) catch { _ => continue }
    let datagram = Datagram::{
      data: Bytes::from_array(buffer[0:length]),
      source,
      local_address: self.core.local_address,
      protocol: Udp,
      reply_to: from,
    }
    self.core.dispatch_inbound(datagram)
  }
}
