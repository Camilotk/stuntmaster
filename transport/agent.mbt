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
/// attributes and `require_fingerprint` makes FINGERPRINT mandatory on
/// every message received (RFC 8489 §7), as for `@engine.Engine::new`. An
/// IPv6 `local_address` is bound
/// IPv6-only, so IPv4 peers are never reported as v4-mapped IPv6 addresses.
///
/// Every STUN message sent — requests, retries, indications and responses —
/// must fit `max_message_size` (default: `default_udp_message_limit`, the
/// RFC 8489 §6.1 limit for an unknown path MTU). Pass the path MTU's limit
/// when it is known, or a larger value for MTU probing (RFC 5780). An
/// oversized request fails with `Oversized`, an indication raises
/// `OversizedMessage`, and an oversized response is dropped without telling
/// the handler (keep responses small; see `ServerConfig`). Non-STUN
/// `send_raw` traffic is not limited.
///
/// `software`, if given, is added as a SOFTWARE attribute to every request
/// (RFC 8489 §6.1.2) that does not carry one already. It is off by default:
/// it tells attackers what runs here (§16.1.2).
///
/// At most `max_outstanding` transactions to one destination run at a
/// time (RFC 8489 §6.2: "absent other limits ... a client SHOULD limit
/// itself to ten outstanding transactions to the same server"); later ones
/// wait for a slot. A usage with its own pacing, such as ICE connectivity
/// checks, passes `None`.
///
/// `accept_rfc3489` routes RFC 3489 ("classic STUN") Binding requests —
/// cookie-less, so otherwise not STUN to this agent — to `on_request`; pair
/// it with `ServerConfig::new(accept_rfc3489=true)` in the handler. Leave it
/// off when the socket is shared with another protocol (RFC 5389 §12.2).
pub async fn[X] with_udp_agent(
  local_address : @protocol.TransportAddress,
  f : async (UdpAgent) -> X,
  on_request? : async (Datagram) -> @server.ServerOutcome,
  on_indication? : async (@protocol.Message, Datagram) -> Unit,
  on_other? : async (Datagram) -> Unit,
  additional_known_attributes? : ArrayView[UInt32],
  require_fingerprint~ : Bool = false,
  max_message_size? : Int32,
  software? : @protocol.WireText,
  max_outstanding~ : Int32? = Some(default_max_outstanding),
  accept_rfc3489~ : Bool = false,
) -> X {
  let new_engine = () => {
    @engine.Engine::new(additional_known_attributes?, require_fingerprint~)
  }
  if max_outstanding is Some(limit) && limit < 1 {
    raise InvalidAgentConfig("max_outstanding must be at least 1, or None")
  }
  if max_message_size is Some(limit) &&
    (limit < @protocol.header_size || limit > max_udp_payload) {
    raise InvalidAgentConfig(
      "max_message_size must be between \{@protocol.header_size} and \{max_udp_payload}",
    )
  }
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
      (bytes, destination) => {
        check_udp_size(bytes, destination, max_message_size)
        socket.sendto(bytes, to_socket_addr(destination))
      },
      (bytes, datagram) => {
        check_udp_size(bytes, datagram.source, max_message_size)
        socket.sendto(bytes, datagram.reply_to)
      },
      new_engine,
      software,
      max_outstanding,
      accept_rfc3489~,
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
///
/// With `follow_redirects`, an authenticated 300 (Try Alternate) is followed
/// to the first ALTERNATE-SERVER of this agent's address family, with the
/// same credentials, and a redirect back to a server the request went to in
/// the last five minutes ends it (RFC 8489 §10). Off by default: §10 makes
/// ALTERNATE-SERVER a usage's choice.
///
/// `resend_on_server_error` is how many times a 500–599 error response is
/// answered by sending the request again as a new transaction (RFC 8489
/// §6.3.4: the client "MAY resend the request; clients that do so MUST
/// limit the number of times ... SHOULD be limited to 4"). Default 0.
pub async fn UdpAgent::request(
  self : UdpAgent,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
  policy? : @engine.RetransmissionPolicy,
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
  follow_redirects~ : Bool = false,
  resend_on_server_error~ : Int32 = 0,
) -> Result[Response, TransactionFailure] {
  self.core.request(
    destination,
    stun_method,
    attributes,
    policy,
    credential,
    fingerprint,
    follow_redirects~,
    resend_on_server_error~,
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
  policy? : @engine.RetransmissionPolicy,
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
  follow_redirects~ : Bool = false,
  resend_on_server_error~ : Int32 = 0,
) -> Result[BindingResult, BindingFailure] {
  self.core.binding(
    server,
    policy,
    credential,
    fingerprint,
    follow_redirects~,
    resend_on_server_error~,
  )
}

///|
/// The RTO the next transaction to `destination` starts with when no
/// `policy` is given: learned from round trips to its IP address (RFC 8489
/// §6.2.1), 500 ms before any.
pub fn UdpAgent::rto_ms(
  self : UdpAgent,
  destination : @protocol.TransportAddress,
) -> Int32 {
  self.core.rto_ms(destination)
}

///|
/// One call that discovers this host's server-reflexive address: binds an
/// ephemeral UDP socket of `server`'s address family, runs one Binding
/// transaction and closes the socket. Raises only if the socket cannot be
/// opened.
pub async fn query_mapped_address(
  server : @protocol.TransportAddress,
  policy? : @engine.RetransmissionPolicy,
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
    .binding(server, policy?, credential~, fingerprint~)
    .map(result => result.mapped_address)
  })
}

///|
/// Sends one indication (RFC 8489 §6.2: never retransmitted, no response),
/// signed when `credential` is `ShortTermWithUsername` (§9.1.2) and
/// carrying FINGERPRINT when `fingerprint` is set (§7). Raises
/// `InvalidAgentConfig` for a credential that cannot protect an indication,
/// or if the datagram cannot be sent.
pub async fn UdpAgent::indicate(
  self : UdpAgent,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
) -> Result[Unit, @engine.StartTransactionError] {
  self.core.indicate(
    destination, stun_method, attributes, credential, fingerprint,
  )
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
  // Not `core.send`: that one enforces the STUN size limit.
  self.socket.sendto(data, to_socket_addr(destination))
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
/// An agent setting outside its valid range.
#derive(Debug)
pub suberror InvalidAgentConfig {
  InvalidAgentConfig(String)
}

///|
/// RFC 8489 §6.2's default limit on outstanding transactions to one
/// server.
pub let default_max_outstanding : Int32 = 10

///|
/// Raised when a STUN message is over the UDP size limit (RFC 8489 §6.1)
/// and so was not sent.
#derive(Debug)
pub suberror OversizedMessage {
  OversizedMessage(size~ : Int32, limit~ : Int32)
}

///|
/// The largest STUN message RFC 8489 §6.1 lets an agent send over UDP to
/// `destination` when the path MTU is unknown: under 548 bytes for IPv4
/// (a 576-byte packet minus the 20-byte IP and 8-byte UDP headers), and
/// 1232 bytes for IPv6 (1280 − 40 − 8).
pub fn default_udp_message_limit(
  destination : @protocol.TransportAddress,
) -> Int32 {
  match destination.ip() {
    Ipv4(_) => 547
    Ipv6(_) => 1232
  }
}

///|
fn check_udp_size(
  message : Bytes,
  destination : @protocol.TransportAddress,
  max_message_size : Int32?,
) -> Unit raise OversizedMessage {
  let limit = match max_message_size {
    Some(limit) => limit
    None => default_udp_message_limit(destination)
  }
  if message.length() > limit {
    raise OversizedMessage(size=message.length(), limit~)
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
