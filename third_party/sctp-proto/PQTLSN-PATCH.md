# sctp-proto 0.10.9, patched for pqtlsn

The published crate (MIT OR Apache-2.0, licences beside this file) as `str0m` 0.26 uses it, with three
sender-side changes. pqtlsn uses it through `[patch.crates-io]` in the workspace `Cargo.toml`.
`diff -ru` against the published crate touches `association/{mod.rs, association_test.rs}`, `config.rs`,
`queue/outbound_queue.rs` and `chunk/chunk_payload_data.rs`. The crate's own tests pass (325 unit, 2
ignored as upstream, 10 integration), with three new ones.

| change | test |
|---|---|
| Fast retransmit: the chunks it marks that do not fit its one packet are retransmitted as cwnd allows (RFC 9260 7.2.4 step 5), not one packet per round trip as the cumulative ack advances | `test_fast_retransmission_overflow_is_marked_for_retransmission` |
| RTT measurement: at most one per SACK, from the newly acknowledged chunk sent most recently; none from a SACK that newly acknowledges a retransmitted chunk (Karn's algorithm applied to the acknowledgment, as RFC 6298 and Linux do) | `test_rtt_is_measured_from_the_newest_chunk_a_sack_acknowledges` |
| Pacing of DATA at 2 x cwnd/srtt in slow start and 1.25 x after (Linux paces TCP at 2 and 1.2), with credit for two packets or 1 ms; the next send time joins `poll_timeout`. `TransportConfig::with_pacing`, default on (str0m builds the config itself) | `test_pacing_spaces_data_at_cwnd_per_srtt` |

The RTT change replaces the clamp the first version of this patch had (pacing never assumed a round trip
longer than twice a windowed minimum RTT): the inflated samples it hid no longer enter srtt.

## Removed (2026-12-10), and why

The first version also had a fixed reordering window for fast retransmit (srtt + srtt/4 before a third
miss counts, with a reorder timer) and a hand-written HyStart++ (RFC 9406). Both were justified by one
path (Mac -> WireGuard VPN -> bb2), and neither showed any effect on three other real paths, so they
are gone. Pacing stays: it helped on all three.

Measurement: `transport_bench speed` / `speed-dial ... webrtc-direct [--rcvbuf N]`, 16 MB from a native
prover (sctp-proto sending) to a native dialer (str0m receiving), WebRTC Direct; RTO and FR counts from
the sender's own log (`--probe`). Paths: **mb** Mac (Wi-Fi, home) -> bb2 (Hetzner fsn1), RTT ~120 ms;
**mp** Mac -> persvati over the home Wi-Fi LAN, RTT 14-100 ms; **pb** persvati (wired, home) -> bb2,
RTT 115-200 ms. Receive buffer 1 MB (what Chromium's WebRTC socket gets now that the page adds a video
transceiver) or 64 KB (Chromium's socket without it). Median seconds of 4 runs, (RTOs over the 4):

| path, rcvbuf | published 0.10.9 | first patch | this patch, unpaced | this patch |
|---|---|---|---|---|
| mb, 1 MB | 4.0 (0) | 4.2 (0) | 4.0 (0) | 3.9 (0) |
| mp, 1 MB | 5.8 (4) | 4.5 (0) | 8.3 (4) | 5.2 (0) |
| pb, 1 MB | 3.4 (0) | 3.9 (0) | 3.0 (0) | 3.1 (0) |
| mb, 64 KB | 35.1 (6) | 15.3 (0) | 22.7 (3) | 17.1 (0) |
| mp, 64 KB | 10.0 (7) | 8.6 (0) | 11.4 (2) | 7.8 (2) |
| pb, 64 KB | 19.7 (6) | 8.3 (0) | 20.7 (3) | 5.1 (0) |

An earlier round (3 runs, 8 MB receive buffer, each feature alone on top of the two fixes): every variant
3.1-5.5 s on every path, and no fast retransmit at all on mb and pb, i.e. no reordering for the window to
tolerate; HyStart++ alone changed nothing beyond the noise. In that round the first patch's RTT rule
(Karn on the cumulative ack only) let one pb run's srtt reach 4.3 s (97 s transfer): a SACK lost on the
way back made later SACKs newly acknowledge chunks sent seconds before. The newest-chunk rule is the cause
fix; across the 48 runs of the table no srtt exceeded 302 ms with it.
Raw results: `PQTLSN_OPUS_LOOSE_ENDS_SCTP-results{1,2}.jsonl` beside the lane notebook
(pqtlsn-opus-loose-ends-sctp).

## For upstream (for ember to send to webrtc-rs/sctp-proto; nothing has been sent)

Two bug reports and one question, each standing alone.

> **1. Fast retransmit repairs one packet per round trip after a burst loss**
>
> `gather_outbound_fast_retransmission_packets` sends the chunks marked for fast retransmit that fit one
> packet and stops; the rest are retransmitted only at later fast-retransmit opportunities, which come
> when the cumulative ack advances, i.e. one packet per round trip. RFC 9260 7.2.4 step 5 says the rest
> are retransmitted as soon as cwnd allows. Seen over a 150 ms path (str0m 0.26 sending to Chromium): a
> burst of 10 consecutive lost chunks took 10 round trips to repair, the retransmissions ~155 ms apart
> in the sender's trace log, with the ordered stream blocked behind each hole. A fix that marks the
> overflow for retransmission (and keeps it out of later fast retransmits) is ~25 lines with a test; we
> carry it and can send it as a PR. With it and fix 2 (no pacing), 16 MB into a receiver with a 64 KB
> socket buffer over three real paths had 8 retransmission timeouts in 12 runs instead of 19; the median
> time moved 35.1 -> 22.7 s on one path and stayed within the noise on the other two (10.0 -> 11.4 s,
> 19.7 -> 20.7 s).
>
> **2. RTT samples from chunks whose acknowledgment waited on something else**
>
> `process_selective_ack` measures RTT from the first newly acknowledged chunk sent once (cumulative
> part, once per round trip) and from every newly gap-acknowledged chunk sent once. When the cumulative
> ack passes a retransmitted chunk, the chunks above it were held at the receiver until the repair (or
> their SACK was lost), so `now - since` for them is the repair's length: after a retransmission timeout
> on an emulated 20 ms path we saw srtt go 1.1 s -> 2.4 s, and RTO with it. The same happens when a SACK is lost
> and the next one newly reports chunks sent long before. Minimal case: chunks 11-13 sent at 0, 11
> retransmitted, one SACK at 1020 ms with cumulative TSN 13 gives a 1020 ms sample. The rule we use: at
> most one sample per SACK, from the newly acknowledged chunk sent most recently, and none when the SACK
> newly acknowledges a retransmitted chunk (Karn as RFC 6298 applies it; Linux's
> `FLAG_RETRANS_DATA_ACKED`). With only the first half (no sample when the cumulative ack passes a
> retransmission) we still saw srtt reach 4.3 s once on a real path, from a lost SACK.
>
> **3. Question: spurious fast retransmits under mild reordering**
>
> Over a WireGuard VPN path (150 ms) that lost no datagrams but delivered 92 per 15 MB transfer out of
> order by 1-21 packets (at most 2.7 ms), the three-miss rule fired 9-11 times per transfer, halving
> cwnd each time (970 KB -> 14 KB), and the transfer took ~40 s where TCP took 2.4 s. On three other paths
> we found no reordering and no effect from a RACK-like reordering window, so we do not carry one. How
> would you want this handled, if at all: a RACK-style time-based loss detection (RFC 8985) as an option,
> or leaving it to the application?
