// WebRTC Direct to a pqtlsn prover, from its 38- or 50-byte registration alone (no signalling,
// no STUN, no TURN). Dependency-free; the prover's end is crates/pqtlsn-transport/src/rtc.rs.
//
// registration = ip (4 or 16 bytes) || port (u16 BE) || sha256(prover DTLS certificate DER).
//
// The page makes an ordinary offer and builds the prover's answer itself: ICE ufrag = password =
// "pqtlsn+<24 random chars>", a=ice-lite, a=setup:passive (the prover is the DTLS server), the one
// host candidate, and the certificate fingerprint. The prover learns that ufrag from the USERNAME
// of the browser's first connectivity check. The data channel is negotiated out of band (stream 0)
// so it opens without a DCEP round trip. DTLS here is trusted for nothing: pqtlsn's own link layer
// authenticates the prover by its ML-DSA key and seals every byte; the fingerprint only pins which
// host terminates DTLS.

export const LEN_V4 = 38;
export const LEN_V6 = 50;
export const MESSAGE = 16 * 1024; // every browser accepts 16 KiB data channel messages
const HIGH_WATER = 1 << 20; // stop handing bytes to the channel above this bufferedAmount
const LOW_WATER = 256 * 1024; // resume below this
const UFRAG_PREFIX = "pqtlsn+";
const ICE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** {ip, port, family: 4|6, certhash: Uint8Array(32)} or throws. */
export function decodeRegistration(b) {
  b = b instanceof Uint8Array ? b : new Uint8Array(b);
  const ipLen = b.length === LEN_V4 ? 4 : b.length === LEN_V6 ? 16 : 0;
  if (!ipLen) throw new Error(`registration must be ${LEN_V4} or ${LEN_V6} bytes, got ${b.length}`);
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
  return { ip, port, family: ipLen === 4 ? 4 : 6, certhash: b.slice(ipLen + 2) };
}

/** A fresh ufrag (also the password) for the prover's side: 24 ice-chars, 144 bits. */
export function freshUfrag() {
  const r = new Uint8Array(24);
  crypto.getRandomValues(r);
  return UFRAG_PREFIX + Array.from(r, (x) => ICE_CHARS[x & 63]).join("");
}

function fingerprint(h) {
  return Array.from(h, (x) => x.toString(16).padStart(2, "0").toUpperCase()).join(":");
}

/** The prover's SDP answer to `offerSdp` (only its a=mid is read). */
export function answerSdp(reg, offerSdp, ufrag) {
  const mid = (/^a=mid:(\S+)/m.exec(offerSdp) || [, "0"])[1];
  const fam = reg.family === 6 ? "IP6" : "IP4";
  return [
    "v=0",
    `o=- 1 0 IN ${fam} ${reg.ip}`,
    "s=-",
    "t=0 0",
    `a=group:BUNDLE ${mid}`,
    "a=ice-lite",
    `m=application ${reg.port} UDP/DTLS/SCTP webrtc-datachannel`,
    `c=IN ${fam} ${reg.ip}`,
    `a=mid:${mid}`,
    `a=ice-ufrag:${ufrag}`,
    `a=ice-pwd:${ufrag}`,
    `a=fingerprint:sha-256 ${fingerprint(reg.certhash)}`,
    "a=setup:passive",
    "a=sctp-port:5000",
    "a=max-message-size:262144",
    `a=candidate:1 1 udp 2130706431 ${reg.ip} ${reg.port} typ host`,
    "a=end-of-candidates",
    "",
  ].join("\r\n");
}

/**
 * Wrap an open, reliable, ordered RTCDataChannel as a byte stream:
 *   send(Uint8Array) -> bool   queue bytes (false once closed); never drops, never blocks
 *   onbytes = (Uint8Array) => {}   received bytes; until set, they collect in `queue`
 *   onclose = () => {}
 *   close()
 *   queued() -> bytes not yet handed to the channel
 * Message boundaries mean nothing; bytes are cut into MESSAGE-sized messages.
 */
export function byteStream(channel, pc) {
  channel.binaryType = "arraybuffer";
  channel.bufferedAmountLowThreshold = LOW_WATER;
  const pending = []; // Uint8Array chunks <= MESSAGE not yet given to the channel
  let pendingBytes = 0;
  let closed = false;
  const t = {
    channel,
    pc,
    queue: [],
    onbytes: null,
    onclose: null,
    queued: () => pendingBytes,
    send(bytes) {
      if (closed || channel.readyState !== "open") return false;
      for (let i = 0; i < bytes.length; i += MESSAGE) {
        const c = bytes.slice(i, Math.min(i + MESSAGE, bytes.length));
        pending.push(c);
        pendingBytes += c.length;
      }
      pump();
      return true;
    },
    close() {
      if (closed) return;
      closed = true;
      try { channel.close(); } catch (_) {}
      if (pc) try { pc.close(); } catch (_) {}
    },
  };
  function pump() {
    while (pending.length && channel.readyState === "open" && channel.bufferedAmount < HIGH_WATER) {
      const c = pending.shift();
      pendingBytes -= c.length;
      channel.send(c);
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
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  await pc.setRemoteDescription({ type: "answer", sdp: answerSdp(reg, offer.sdp, freshUfrag()) });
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
