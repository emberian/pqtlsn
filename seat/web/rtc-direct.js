// WebRTC Direct to a pqtlsn prover, from its 54- or 66-byte registration alone (no signalling,
// no STUN, no TURN). Dependency-free; the prover's end is crates/pqtlsn-transport/src/rtc.rs.
//
// registration = ip (4 or 16 bytes) || port (u16 BE) || sha256(prover DTLS certificate DER)
//                || ticket (16 bytes)
//                [|| WebTransport port (u16 BE) || sha256(current cert) || sha256(next cert)]
// The optional tail (120 or 132 bytes in all) offers a WebTransport endpoint (wt.js) with the
// same ticket.
// The registration is a secret the prover gives its seats: the prover answers only a ufrag that
// carries its ticket, so a stranger who finds its port gets no data channel
// (crates/pqtlsn-transport/src/registration.rs).
//
// The page makes an ordinary offer and builds the prover's answer itself: ICE ufrag = password =
// "pqtlsn+<ticket, 32 hex chars><24 random chars>", a=setup:passive (the prover is the DTLS server), the one host
// candidate, and the certificate fingerprint. The prover learns that ufrag from the USERNAME
// of the browser's first connectivity check. The data channel is negotiated out of band (stream 0)
// so it opens without a DCEP round trip. DTLS here is trusted for nothing: pqtlsn's own link layer
// authenticates the prover by its ML-DSA key and seals every byte; the fingerprint only pins which
// host terminates DTLS.
//
// Two things in the answer are there for throughput and open time on real paths (measured Mac ->
// VPN -> bb2, RTT 150 ms; PQTLSN_OPUS_WEBRTC_THROUGHPUT.md):
// * no a=ice-lite, although the prover is an ICE-lite agent: told the remote is lite, Chromium
//   nominates (USE-CANDIDATE) only on its next ping of the selected pair, ~2.5 s after the first,
//   and the prover cannot answer DTLS before nomination: the channel opened in 3.6 s. Told it is
//   full ICE, Chromium nominates on its first checks: 1.0 s. The prover answers checks either way
//   and needs none of its own (Chromium is the controlling agent).
// * an inactive video section bundled on the same transport: Chromium's WebRTC UDP socket has
//   64 KB send and receive buffers (~28 datagrams), and on a path that delivers datagrams in
//   bunches (a VPN client on a loaded laptop) it dropped 120-170 per session, each a loss to
//   SCTP. A video transceiver makes Chromium raise them to 1 MB / 256 KB (netstat -anv). No
//   media flows; no device is asked for.

export const LEN_V4 = 54;
export const LEN_V6 = 66;
const WT_LEN = 2 + 32 + 32;
export const MESSAGE = 16 * 1024; // every browser accepts 16 KiB data channel messages
const HIGH_WATER = 1 << 20; // stop handing bytes to the channel above this bufferedAmount
const LOW_WATER = 256 * 1024; // resume below this
const CLOSE_LINGER_MS = 30000; // a closing stream hangs up after this whatever is still queued
const UFRAG_PREFIX = "pqtlsn+";
const ICE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** {ip, port, family: 4|6, certhash: Uint8Array(32), ticket: Uint8Array(16), webtransport: null |
 * {port, certhashes: [Uint8Array(32), Uint8Array(32)]}} or throws. */
export function decodeRegistration(b) {
  b = b instanceof Uint8Array ? b : new Uint8Array(b);
  let webtransport = null;
  if (b.length === LEN_V4 + WT_LEN || b.length === LEN_V6 + WT_LEN) {
    const w = b.subarray(b.length - WT_LEN);
    const port = (w[0] << 8) | w[1];
    if (port === 0) throw new Error("registration WebTransport port is 0");
    webtransport = { port, certhashes: [w.slice(2, 34), w.slice(34, 66)] };
    b = b.subarray(0, b.length - WT_LEN);
  }
  const ipLen = b.length === LEN_V4 ? 4 : b.length === LEN_V6 ? 16 : 0;
  if (!ipLen) throw new Error(`registration must be ${LEN_V4}, ${LEN_V6}, ${LEN_V4 + WT_LEN} or ${LEN_V6 + WT_LEN} bytes, got ${b.length}`);
  let ip;
  if (ipLen === 4) {
    ip = Array.from(b.subarray(0, 4)).join(".");
  } else {
    const g = [];
    for (let i = 0; i < 16; i += 2) g.push(((b[i] << 8) | b[i + 1]).toString(16));
    ip = g.join(":");
  }
  const port = (b[ipLen] << 8) | b[ipLen + 1];
  if (port === 0) throw new Error("registration port is 0");
  return { ip, port, family: ipLen === 4 ? 4 : 6, certhash: b.slice(ipLen + 2, ipLen + 34), ticket: b.slice(ipLen + 34), webtransport };
}

/** A fresh ufrag (also the password) for the prover's side: the prefix, the registration's
 * ticket in hex (what the prover admits), then 24 random ice-chars, 144 bits. */
export function freshUfrag(reg) {
  const r = new Uint8Array(24);
  crypto.getRandomValues(r);
  const ticket = Array.from(reg.ticket, (x) => x.toString(16).padStart(2, "0")).join("");
  return UFRAG_PREFIX + ticket + Array.from(r, (x) => ICE_CHARS[x & 63]).join("");
}

function fingerprint(h) {
  return Array.from(h, (x) => x.toString(16).padStart(2, "0").toUpperCase()).join(":");
}

/** The prover's SDP answer to `offerSdp`: one section per offered section, in order, all
 * bundled on the prover's one transport; the data channel's section is active, any video section
 * inactive. */
export function answerSdp(reg, offerSdp, ufrag) {
  const fam = reg.family === 6 ? "IP6" : "IP4";
  const transport = [
    `c=IN ${fam} ${reg.ip}`,
    `a=ice-ufrag:${ufrag}`,
    `a=ice-pwd:${ufrag}`,
    `a=fingerprint:sha-256 ${fingerprint(reg.certhash)}`,
    "a=setup:passive",
    `a=candidate:1 1 udp 2130706431 ${reg.ip} ${reg.port} typ host`,
    "a=end-of-candidates",
  ];
  const sections = offerSdp.split(/\r?\n(?=m=)/).slice(1).map((sec) => {
    const kind = /^m=(\S+)/.exec(sec)[1];
    const mid = (/^a=mid:(\S+)/m.exec(sec) || [, "0"])[1];
    if (kind === "application") {
      return { mid, lines: [`m=application ${reg.port} UDP/DTLS/SCTP webrtc-datachannel`, `a=mid:${mid}`, ...transport, "a=sctp-port:5000", "a=max-message-size:262144"] };
    }
    const pt = (/^a=rtpmap:(\d+) VP8\/90000/m.exec(sec) || /^m=\S+ \S+ \S+ (\d+)/.exec(sec))[1];
    const codec = (new RegExp(`^a=rtpmap:${pt} (\\S+)`, "m").exec(sec) || [, "VP8/90000"])[1];
    return { mid, lines: [`m=${kind} ${reg.port} UDP/TLS/RTP/SAVPF ${pt}`, `a=mid:${mid}`, ...transport, "a=rtcp-mux", "a=inactive", `a=rtpmap:${pt} ${codec}`] };
  });
  return [
    "v=0",
    `o=- 1 0 IN ${fam} ${reg.ip}`,
    "s=-",
    "t=0 0",
    `a=group:BUNDLE ${sections.map((x) => x.mid).join(" ")}`,
    ...sections.flatMap((x) => x.lines),
    "",
  ].join("\r\n");
}

/**
 * Wrap an open, reliable, ordered RTCDataChannel as a byte stream:
 *   send(Uint8Array) -> bool   queue bytes (false once closed); never drops, never blocks
 *   onbytes = (Uint8Array) => {}   received bytes; until set, they collect in `queue`
 *   onclose = () => {}
 *   close()   once every byte sent so far is handed to the channel and the channel's own buffer has
 *             drained, close it (its stream reset follows its queued data), and the connection after
 *             that reset (or after CLOSE_LINGER_MS)
 *   queued() -> bytes not yet handed to the channel
 * Message boundaries mean nothing; bytes are cut into MESSAGE-sized messages.
 */
export function byteStream(channel, pc) {
  channel.binaryType = "arraybuffer";
  channel.bufferedAmountLowThreshold = LOW_WATER;
  const pending = []; // Uint8Array chunks <= MESSAGE not yet given to the channel
  let pendingBytes = 0;
  let closed = false;
  let closing = false;
  const t = {
    channel,
    pc,
    queue: [],
    onbytes: null,
    onclose: null,
    queued: () => pendingBytes,
    send(bytes) {
      if (closed || closing || channel.readyState !== "open") return false;
      for (let i = 0; i < bytes.length; i += MESSAGE) {
        const c = bytes.slice(i, Math.min(i + MESSAGE, bytes.length));
        pending.push(c);
        pendingBytes += c.length;
      }
      pump();
      return true;
    },
    close() {
      if (closed || closing) return;
      closing = true;
      setTimeout(hangUp, CLOSE_LINGER_MS);
      pump();
    },
  };
  function hangUp() {
    if (pc && pc.connectionState !== "closed") try { pc.close(); } catch (_) {}
  }
  function pump() {
    while (pending.length && channel.readyState === "open" && channel.bufferedAmount < HIGH_WATER) {
      const c = pending.shift();
      pendingBytes -= c.length;
      channel.send(c);
    }
    if (closing && !closed && !pending.length) {
      if (channel.bufferedAmount > 0) {
        channel.bufferedAmountLowThreshold = 0;
      } else {
        closed = true;
        try { channel.close(); } catch (_) {}
      }
    }
  }
  channel.onbufferedamountlow = pump;
  channel.onmessage = (e) => {
    const b = new Uint8Array(e.data);
    if (t.onbytes) t.onbytes(b);
    else t.queue.push(b);
  };
  channel.onclose = () => {
    closed = true;
    // The stream reset has gone both ways: nothing more will move on this connection.
    hangUp();
    if (t.onclose) t.onclose();
  };
  return t;
}

/**
 * Dial a prover from its registration bytes; resolves to a byteStream once the channel is open.
 * No iceServers: the prover's address is public, and the browser's address reaches the prover as
 * the source of its own connectivity checks.
 */
export async function dialDirect(registration, { timeoutMs = 10000 } = {}) {
  const reg = decodeRegistration(registration);
  const pc = new RTCPeerConnection({ iceServers: [] });
  const channel = pc.createDataChannel("pqtlsn", { negotiated: true, id: 0, ordered: true });
  // For Chromium's socket buffers (see the top of this file); inactive in the answer.
  pc.addTransceiver("video", { direction: "recvonly" });
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  await pc.setRemoteDescription({ type: "answer", sdp: answerSdp(reg, offer.sdp, freshUfrag(reg)) });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pc.close();
      reject(new Error(`data channel to ${reg.ip}:${reg.port} did not open in ${timeoutMs} ms`));
    }, timeoutMs);
    channel.onopen = () => { clearTimeout(timer); resolve(); };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === "failed") {
        clearTimeout(timer);
        pc.close();
        reject(new Error(`connection to ${reg.ip}:${reg.port} failed`));
      }
    };
  });
  return byteStream(channel, pc);
}
