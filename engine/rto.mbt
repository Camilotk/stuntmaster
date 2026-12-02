///|
/// A retransmission-timeout estimator: RFC 6298 §2 with RFC 8489 §6.2.1's
/// exceptions — the initial RTO "SHOULD be greater than or equal to 500
/// ms", and it "SHOULD NOT be rounded up to the nearest second. Rather, a
/// 1 ms accuracy SHOULD be maintained". Karn's algorithm ("RECOMMENDED"):
/// RTT samples from transactions that retransmitted are ignored.
///
/// Pure: the driver measures round-trip times and feeds them in. One
/// estimator per server; `RtoCache` keys them by IP address as §6.2.1
/// asks. Turn an RTO into a schedule with `RetransmissionPolicy::from_rto`.
pub struct RtoEstimator {
  priv mut srtt : Double?
  priv mut rttvar : Double
  priv mut rto : Int32
  priv min_rto_ms : Int32
}

///|
/// The default floor for a computed RTO. RFC 8489 §6.2.1 drops RFC 6298's
/// rounding up to a second, but a round trip measured on a fast path (a
/// LAN, loopback) can be far below the time a server takes to answer under
/// load; an RTO that small retransmits spuriously. 100 ms keeps STUN
/// responsive on such paths without that.
pub let default_min_rto_ms : Int32 = 100

///|
/// RFC 8489 §6.2.1's recommended initial RTO.
pub let default_initial_rto_ms : Int32 = 500

///|
/// RFC 6298 §2.5 allows a maximum RTO of at least 60 seconds.
pub let max_rto_ms : Int32 = 60_000

///|
/// An estimator with no samples yet. `initial_rto_ms` below 500 is for
/// the §6.2.1 exceptions (ICE's own pacing, networks of known capacity).
/// A computed RTO never goes below `min_rto_ms` (at least 1 ms).
pub fn RtoEstimator::new(
  initial_rto_ms~ : Int32 = default_initial_rto_ms,
  min_rto_ms~ : Int32 = default_min_rto_ms,
) -> RtoEstimator {
  let min_rto_ms = if min_rto_ms < 1 { 1 } else { min_rto_ms }
  {
    srtt: None,
    rttvar: 0.0,
    rto: clamp_rto(initial_rto_ms.to_double(), 1),
    min_rto_ms,
  }
}

///|
/// The current RTO in milliseconds.
pub fn RtoEstimator::rto_ms(self : RtoEstimator) -> Int32 {
  self.rto
}

///|
/// Feeds one round-trip time `rtt_ms`: the first sample sets SRTT = R and
/// RTTVAR = R/2; later ones RTTVAR = 3/4·RTTVAR + 1/4·|SRTT − R| and SRTT =
/// 7/8·SRTT + 1/8·R; then RTO = SRTT + max(G, 4·RTTVAR), with a clock
/// granularity G of 1 ms (RFC 6298 §2.2–§2.3). Ignored when
/// `retransmitted` (Karn).
pub fn RtoEstimator::record(
  self : RtoEstimator,
  rtt_ms : Int32,
  retransmitted~ : Bool,
) -> Unit {
  if retransmitted || rtt_ms < 0 {
    return
  }
  let sample = rtt_ms.to_double()
  match self.srtt {
    None => {
      self.srtt = Some(sample)
      self.rttvar = sample / 2.0
    }
    Some(srtt) => {
      self.rttvar = 0.75 * self.rttvar + 0.25 * (srtt - sample).abs()
      self.srtt = Some(0.875 * srtt + 0.125 * sample)
    }
  }
  let srtt = self.srtt.unwrap_or(sample)
  let variance = 4.0 * self.rttvar
  self.rto = clamp_rto(
    srtt + (if variance > 1.0 { variance } else { 1.0 }),
    self.min_rto_ms,
  )
}

///|
/// A transaction to the server timed out: back off by doubling the RTO
/// (RFC 6298 §5.5), up to `max_rto_ms`.
pub fn RtoEstimator::timed_out(self : RtoEstimator) -> Unit {
  self.rto = clamp_rto(self.rto.to_double() * 2.0, 1)
}

///|
/// 1 ms accuracy (floored), at least `minimum`, at most `max_rto_ms`.
fn clamp_rto(value : Double, minimum : Int32) -> Int32 {
  let floored = value.floor()
  if floored < minimum.to_double() {
    minimum
  } else if floored > max_rto_ms.to_double() {
    max_rto_ms
  } else {
    floored.to_int()
  }
}

///|
/// The retransmission schedule RFC 8489 §6.2.1 derives from an RTO: send,
/// then retransmit after RTO, 2·RTO, 4·RTO, ... until `rc` requests have
/// been sent ("Rc SHOULD be configurable and SHOULD have a default of 7"),
/// then wait `rm`·RTO for a reply ("Rm ... SHOULD have a default of 16").
pub fn RetransmissionPolicy::from_rto(
  rto_ms : Int32,
  rc~ : Int32 = 7,
  rm~ : Int32 = 16,
) -> RetransmissionPolicy {
  RetransmissionPolicy::new(rto_ms, rc - 1, rm * rto_ms)
}

///|
/// How long an RTO stays cached without a transaction to its server
/// (RFC 8489 §6.2.1: "stale and discarded if no transactions have occurred
/// to the same server in the last 10 minutes").
pub let rto_cache_lifetime_ms : Int64 = 600_000L

///|
/// RTO estimators per server IP address (RFC 8489 §6.2.1: cached "for the
/// next transaction to the same server (based on equality of IP
/// address)"), dropped after 10 minutes without a transaction. Pure: the
/// caller passes the current time.
pub struct RtoCache {
  priv initial_rto_ms : Int32
  priv entries : Array[(@protocol.IpAddress, RtoEstimator, Int64)]
}

///|
pub fn RtoCache::new(
  initial_rto_ms~ : Int32 = default_initial_rto_ms,
) -> RtoCache {
  { initial_rto_ms, entries: [], }
}

///|
/// The RTO for the next transaction to `server`; counts as a transaction
/// for staleness.
pub fn RtoCache::rto_ms(
  self : RtoCache,
  server : @protocol.TransportAddress,
  now_ms~ : Int64,
) -> Int32 {
  match self.estimator(server, now_ms) {
    Some(estimator) => estimator.rto_ms()
    None => RtoEstimator::new(initial_rto_ms=self.initial_rto_ms).rto_ms()
  }
}

///|
/// The RTO the next transaction to `server` would start with, without
/// counting as a transaction (nothing is refreshed, pruned or created).
pub fn RtoCache::peek_rto_ms(
  self : RtoCache,
  server : @protocol.TransportAddress,
  now_ms~ : Int64,
) -> Int32 {
  for entry in self.entries {
    if entry.0 == server.ip() && now_ms - entry.2 <= rto_cache_lifetime_ms {
      return entry.1.rto_ms()
    }
  }
  RtoEstimator::new(initial_rto_ms=self.initial_rto_ms).rto_ms()
}

///|
/// Feeds a round-trip time measured to `server` (see `RtoEstimator::record`).
pub fn RtoCache::record(
  self : RtoCache,
  server : @protocol.TransportAddress,
  rtt_ms : Int32,
  retransmitted~ : Bool,
  now_ms~ : Int64,
) -> Unit {
  self.estimator_or_new(server, now_ms).record(rtt_ms, retransmitted~)
}

///|
/// A transaction to `server` timed out (see `RtoEstimator::timed_out`).
pub fn RtoCache::timed_out(
  self : RtoCache,
  server : @protocol.TransportAddress,
  now_ms~ : Int64,
) -> Unit {
  self.estimator_or_new(server, now_ms).timed_out()
}

///|
/// The fresh estimator for `server`'s IP, touched at `now`; stale entries
/// are dropped first.
fn RtoCache::estimator(
  self : RtoCache,
  server : @protocol.TransportAddress,
  now : Int64,
) -> RtoEstimator? {
  self.entries.retain(entry => now - entry.2 <= rto_cache_lifetime_ms)
  for i, entry in self.entries {
    if entry.0 == server.ip() {
      self.entries[i] = (entry.0, entry.1, now)
      return Some(entry.1)
    }
  }
  None
}

///|
fn RtoCache::estimator_or_new(
  self : RtoCache,
  server : @protocol.TransportAddress,
  now : Int64,
) -> RtoEstimator {
  match self.estimator(server, now) {
    Some(estimator) => estimator
    None => {
      let estimator = RtoEstimator::new(initial_rto_ms=self.initial_rto_ms)
      self.entries.push((server.ip(), estimator, now))
      estimator
    }
  }
}
