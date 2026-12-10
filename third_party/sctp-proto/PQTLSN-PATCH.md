# sctp-proto 0.10.9, patched for pqtlsn

The published crate (MIT OR Apache-2.0, licences beside this file) as `str0m` 0.26 uses it, with four
sender-side changes, each behind a `TransportConfig` switch that defaults on. pqtlsn uses it through
`[patch.crates-io]` in the workspace `Cargo.toml`. `diff -ru` against the published crate touches
`association/{mod.rs, association_test.rs, hystart.rs (new)}`, `config.rs`, `queue/outbound_queue.rs`,
`chunk/chunk_payload_data.rs`: about 490 lines added, 27 removed, tests included. The crate's own suite
passed (327 unit + 10 integration) with the first three new tests: `test_fast_retransmit_waits_out_reordering`,
`test_fast_retransmission_overflow_is_marked_for_retransmission`, `association::hystart::tests`. After the
2026-12-10 review (S1-S3) the `association::` tests pass (174, with
`test_held_back_third_miss_is_counted_when_its_window_ends`, `test_hystart_caps_unpaced_slow_start_growth_per_sack`,
`test_pacing_min_rtt_ages_out_after_a_route_change`).

Why: WebRTC Direct from a browser on a Mac, through a WireGuard VPN, to a prover on a Hetzner box
(RTT ~150 ms) moved the session's 15.3 MB burst in 38-42 s where TCP took 2.4 s. Measured without root,
by DTLS record sequence numbers on both ends and this crate's own congestion log
(`crates/pqtlsn-transport/examples/transport_bench.rs --probe`).

| change | switch | what it fixes (measured) |
|---|---|---|
| A chunk reported missing three times is fast-retransmitted only once it is srtt + srtt/4 old, and a reorder timer counts the held-back third report when that window ends, so a loss at the tail of a flight (no later SACK) is still fast-retransmitted, not left for T3-rtx. A fixed window in the spirit of RACK (RFC 8985), not RACK itself: no adaptive `reo_wnd`, and only chunks reported missing twice | `with_reorder_tolerance` | The path lost 0 datagrams but delivered 92 per session out of order, displaced by 1-21 packets (0.4 ms median, 2.7 ms max). Each tripped three-miss fast retransmit and halved cwnd: 9-11 spurious halvings per session, 970 KB to 14 KB. |
| Chunks marked by a fast retransmit that do not fit its one packet are retransmitted as cwnd allows (RFC 9260 7.2.4 step 5), not one packet per round trip | (always; new `fast_retransmit_deferred` flag) | A burst loss of 10 consecutive chunks took 10 RTTs to repair (the log shows consecutive TSNs retransmitted ~155 ms apart), the ordered stream blocked behind each hole. |
| Pacing: new DATA and retransmissions at 2x (slow start) / 1.25x cwnd per srtt, bursts of max(2 MTU, 1 ms), the next send time reported by `poll_timeout` | `with_pacing` | Chromium's WebRTC UDP socket has a 64 KB receive buffer (~28 datagrams). Back-to-back cwnd bursts lost 120-170 datagrams per session at its socket (macOS "dropped due to full socket buffers" matched). |
| Pacing assumes a round trip of at most twice the smallest RTT sample of the last 10 s (a windowed minimum, so a route to a longer path is paced at its own RTT after the window) | (part of pacing) | After a retransmission timeout, chunks acknowledged only once the hole before them is repaired gave RTT samples of the repair's length (1.1 -> 2.4 s on a 20 ms path); paced over that srtt the sender sent one packet a second. |
| HyStart++ (RFC 9406) in the initial slow start; unpaced, one SACK grows cwnd by at most 8 MTU (RFC 9406 `L = 8`) | `with_hystart` | Slow start ran into the bottleneck queue (RTT 157 -> 240 ms) and lost a window's tail; two halvings followed. |

## Upstream issue text (for ember to send to webrtc-rs/sctp-proto)

> **Throughput collapses on long paths with mild reordering or bursty loss (fast retransmit, recovery, no pacing)**
>
> Over a 150 ms path (WireGuard VPN, str0m 0.26 + sctp-proto 0.10.9 sending to Chromium), a 15 MB transfer
> on one reliable ordered channel takes ~40 s where TCP takes ~2.4 s. Measured with DTLS record sequence
> numbers at both ends and the crate's own trace log:
>
> 1. *Spurious fast retransmits under reordering.* The path delivered 92 datagrams per transfer out of
>    order by 1-21 packets (≤ 2.7 ms) and lost none, yet the three-miss rule fired 9-11 times, halving
>    cwnd each time. Proposal: count the third miss only once the chunk has been outstanding for
>    srtt + srtt/4 (RACK's reordering window).
> 2. *One fast-retransmit packet per round trip.* `gather_outbound_fast_retransmission_packets` sends
>    the marked chunks that fit one packet and stops; the rest wait until the cumulative ack advances,
>    i.e. one packet per RTT. RFC 9260 7.2.4 step 5 says the rest are retransmitted as soon as cwnd
>    allows. Proposal: mark them for retransmission (and as ineligible for a later fast retransmit).
> 3. *No pacing.* Whatever cwnd allows goes back to back when a SACK opens it. Browsers' WebRTC sockets
>    have small buffers (Chromium: 64 KB), and the tail of each burst is lost at the receiver's socket.
>    Proposal: pace at cwnd/srtt × gain with a small burst allowance; the next send time joins
>    `poll_timeout`.
> 4. *Slow start overshoot.* Proposal: HyStart++ (RFC 9406) in the initial slow start.
>
> We carry these as a patch (link), each behind a `TransportConfig` switch, with tests, and would be glad
> to send them as PRs. str0m would need to expose `TransportConfig` (or adopt the defaults) for its users
> to get them. Separately: RTT samples taken from chunks whose acknowledgment waited for an earlier
> hole to be repaired inflate srtt to seconds after a retransmission timeout (seen on a 20 ms path).
