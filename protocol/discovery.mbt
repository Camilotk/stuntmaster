///|
/// Transports a STUN server can be discovered for (RFC 8489 §8).
#derive(Eq, @debug.Debug)
pub(all) enum DiscoveryTransport {
  Udp
  Tcp
  /// TLS over TCP.
  Tls
  /// DTLS over UDP.
  Dtls
}

///|
/// RFC 8489 §8 / §18.9: 3478 for STUN over UDP and TCP, 5349 for STUN over
/// TLS and DTLS.
pub fn default_port(transport : DiscoveryTransport) -> Int32 {
  match transport {
    Udp | Tcp => 3478
    Tls | Dtls => 5349
  }
}

///|
/// The DNS SRV owner name to query for `domain` (RFC 8489 §8): `_stun._udp`,
/// `_stun._tcp`, `_stuns._tcp` (TLS) or `_stuns._udp` (DTLS). No DNS
/// resolution happens here.
pub fn srv_query_name(
  domain : StringView,
  transport : DiscoveryTransport,
) -> String {
  let prefix = match transport {
    Udp => "_stun._udp."
    Tcp => "_stun._tcp."
    Tls => "_stuns._tcp."
    Dtls => "_stuns._udp."
  }
  prefix + domain.to_owned()
}

///|
/// One DNS SRV answer (RFC 2782).
#derive(Eq, @debug.Debug)
pub struct SrvRecord {
  priority : Int32
  weight : Int32
  target : String
  port : Int32
}

///|
pub fn SrvRecord::new(
  priority : Int32,
  weight : Int32,
  target : String,
  port : Int32,
) -> SrvRecord {
  SrvRecord::{ priority, weight, target, port, }
}

///|
pub fn SrvRecord::priority(self : SrvRecord) -> Int32 {
  self.priority
}

///|
pub fn SrvRecord::weight(self : SrvRecord) -> Int32 {
  self.weight
}

///|
pub fn SrvRecord::target(self : SrvRecord) -> String {
  self.target
}

///|
pub fn SrvRecord::port(self : SrvRecord) -> Int32 {
  self.port
}

///|
/// Orders SRV records for contact attempts per RFC 2782: ascending
/// priority; within one priority, repeated weighted random selection
/// (zero-weight records placed first so they keep a small chance). A sole
/// record whose target is "." means the service is decidedly unavailable,
/// so the result is empty.
///
/// `random_up_to(n)` must return a uniformly distributed integer in
/// `0..=n`. It is injected because this package owns no randomness.
pub fn order_srv_records(
  records : ArrayView[SrvRecord],
  random_up_to : (Int32) -> Int32,
) -> Array[SrvRecord] {
  if records.length() == 1 && records[0].target == "." {
    return []
  }
  // Distinct priorities, ascending; records keep their received order
  // within a priority (no reliance on sort stability).
  let priorities : Array[Int32] = []
  for record in records {
    if !priorities.contains(record.priority) {
      priorities.push(record.priority)
    }
  }
  priorities.sort()
  let ordered : Array[SrvRecord] = []
  for priority in priorities {
    // Zero weights first, then the rest in their received order.
    let group : Array[SrvRecord] = []
    for record in records {
      if record.priority == priority && record.weight == 0 {
        group.push(record)
      }
    }
    for record in records {
      if record.priority == priority && record.weight != 0 {
        group.push(record)
      }
    }
    while group.length() > 0 {
      let mut total = 0
      for record in group {
        total = total + record.weight
      }
      let pick = random_up_to(total)
      let mut running = 0
      let mut chosen = group.length() - 1
      for i, record in group {
        running = running + record.weight
        if running >= pick {
          chosen = i
          break
        }
      }
      ordered.push(group.remove(chosen))
    }
  }
  ordered
}
