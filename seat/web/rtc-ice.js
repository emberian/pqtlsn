// Tier 2: a pqtlsn prover with no public address, reached by hole punching. Both sides gather
// with public STUN; the offer and answer each travel on-chain as a compact "contact" (63 bytes
// with one reflexive IPv4 candidate). Dependency-free; the prover's end and the encoding's
// specification are in crates/pqtlsn-transport/src/ice.rs.
//
//   const st = await makeOffer({ iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }] });
//   post st.contact on-chain; wait for the prover's answer bytes;
//   const t = await applyAnswer(st, answerBytes);   // a byteStream, as rtc-direct.js returns
import { byteStream } from "./rtc-direct.js";

const VERSION = 0x10;
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const KINDS = ["host", "srflx", "prflx", "relay"];

const isHex = (s) => s.length % 2 === 0 && /^[0-9a-f]*$/.test(s);
const isB64 = (s) => s.length % 4 === 0 && [...s].every((c) => B64.includes(c));
function hexBytes(s) { const o = []; for (let i = 0; i < s.length; i += 2) o.push(parseInt(s.slice(i, i + 2), 16)); return o; }
function b64Bytes(s) {
  const o = [];
  for (let i = 0; i < s.length; i += 4) {
    const n = (B64.indexOf(s[i]) << 18) | (B64.indexOf(s[i + 1]) << 12) | (B64.indexOf(s[i + 2]) << 6) | B64.indexOf(s[i + 3]);
    o.push((n >> 16) & 255, (n >> 8) & 255, n & 255);
  }
  return o;
}
function b64Text(b) {
  let s = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
    for (let k = 0; k < 4; k++) s += B64[(n >> (18 - 6 * k)) & 63];
  }
  return s;
}
function ipBytes(ip) {
  if (!ip.includes(":")) return ip.split(".").map(Number);
  const [head, tail = ""] = ip.split("::");
  const h = head ? head.split(":") : [], t = tail ? tail.split(":") : [];
  const groups = [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
  return groups.flatMap((g) => { const n = parseInt(g, 16); return [n >> 8, n & 255]; });
}
function ipText(b) {
  if (b.length === 4) return b.join(".");
  const g = [];
  for (let i = 0; i < 16; i += 2) g.push(((b[i] << 8) | b[i + 1]).toString(16));
  return g.join(":");
}

/** {ufrag, pwd, fingerprint: Uint8Array(32), candidates: [{kind, ip, port}]} -> Uint8Array. */
export function encodeContact(c) {
  if (c.candidates.length > 7) throw new Error("at most 7 candidates");
  let hex, u, p;
  if (isHex(c.ufrag) && isHex(c.pwd)) { hex = 1; u = hexBytes(c.ufrag); p = hexBytes(c.pwd); }
  else if (isB64(c.ufrag) && isB64(c.pwd)) { hex = 0; u = b64Bytes(c.ufrag); p = b64Bytes(c.pwd); }
  else throw new Error("ICE credentials are neither hex nor base64");
  const out = [VERSION | (hex << 3) | c.candidates.length, c.ufrag.length, c.pwd.length, ...u, ...p, ...c.fingerprint];
  for (const k of c.candidates) {
    const ip = ipBytes(k.ip);
    out.push(KINDS.indexOf(k.kind) | (ip.length === 16 ? 4 : 0), ...ip, k.port >> 8, k.port & 255);
  }
  return new Uint8Array(out);
}

export function decodeContact(b) {
  b = b instanceof Uint8Array ? b : new Uint8Array(b);
  if ((b[0] & 0xf0) !== VERSION) throw new Error("not a version 1 contact");
  const hex = (b[0] & 8) !== 0, n = b[0] & 7, ul = b[1], pl = b[2];
  let at = 3;
  const take = (k) => { if (at + k > b.length) throw new Error("short contact"); const s = b.subarray(at, at + k); at += k; return s; };
  const text = (chars) => {
    const raw = take(hex ? chars / 2 : (chars / 4) * 3);
    return hex ? Array.from(raw, (x) => x.toString(16).padStart(2, "0")).join("") : b64Text(raw);
  };
  const ufrag = text(ul), pwd = text(pl);
  const fingerprint = take(32).slice();
  const candidates = [];
  for (let i = 0; i < n; i++) {
    const k = take(1)[0];
    const ip = ipText(Array.from(take(k & 4 ? 16 : 4)));
    const pp = take(2);
    candidates.push({ kind: KINDS[k & 3], ip, port: (pp[0] << 8) | pp[1] });
  }
  if (at !== b.length) throw new Error("trailing bytes in contact");
  return { ufrag, pwd, fingerprint, candidates };
}

/** The contact in a gathered SDP: reflexive candidates only unless includeHost (IP literals). */
export function contactFromSdp(sdp, { includeHost = false } = {}) {
  const line = (k) => (new RegExp(`^a=${k}:(.+)$`, "m").exec(sdp) || [])[1]?.trim();
  const fp = line("fingerprint").split(" ")[1].split(":").map((h) => parseInt(h, 16));
  const candidates = [];
  for (const m of sdp.matchAll(/^a=candidate:\S+ (\d+) (\S+) \d+ (\S+) (\d+) typ (\S+)/gm)) {
    const [, comp, proto, ip, port, kind] = m;
    if (comp !== "1" || proto.toLowerCase() !== "udp" || ip.endsWith(".local")) continue;
    if (kind === "srflx" || (includeHost && kind === "host")) {
      if (!candidates.some((c) => c.ip === ip && c.port === +port)) candidates.push({ kind, ip, port: +port });
    }
  }
  return { ufrag: line("ice-ufrag"), pwd: line("ice-pwd"), fingerprint: new Uint8Array(fp), candidates };
}

/** The prover's SDP answer from its contact (offerSdp gives the a=mid). */
export function answerSdpFromContact(c, offerSdp) {
  const mid = (/^a=mid:(\S+)/m.exec(offerSdp) || [, "0"])[1];
  const fp = Array.from(c.fingerprint, (x) => x.toString(16).padStart(2, "0").toUpperCase()).join(":");
  const cands = c.candidates.map((k, i) => {
    const prio = (k.kind === "host" ? 126 : 100) * 2 ** 24 + (65535 - i) * 256 + 255;
    const rel = k.kind === "host" ? "" : " raddr 0.0.0.0 rport 0";
    return `a=candidate:${i + 1} 1 udp ${prio} ${k.ip} ${k.port} typ ${k.kind}${rel}`;
  });
  return [
    "v=0", "o=- 1 0 IN IP4 0.0.0.0", "s=-", "t=0 0", `a=group:BUNDLE ${mid}`,
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "c=IN IP4 0.0.0.0", `a=mid:${mid}`,
    `a=ice-ufrag:${c.ufrag}`, `a=ice-pwd:${c.pwd}`, `a=fingerprint:sha-256 ${fp}`, "a=setup:passive",
    "a=sctp-port:5000", "a=max-message-size:262144", ...cands, "a=end-of-candidates", "",
  ].join("\r\n");
}

/** Gather (until complete or gatherTimeoutMs) and return {pc, channel, offerSdp, contact}. */
export async function makeOffer({ iceServers, gatherTimeoutMs = 3000, includeHost = false } = {}) {
  const pc = new RTCPeerConnection({ iceServers });
  const channel = pc.createDataChannel("pqtlsn", { negotiated: true, id: 0, ordered: true });
  await pc.setLocalDescription(await pc.createOffer());
  await new Promise((resolve) => {
    if (pc.iceGatheringState === "complete") return resolve();
    const t = setTimeout(resolve, gatherTimeoutMs);
    pc.addEventListener("icegatheringstatechange", () => { if (pc.iceGatheringState === "complete") { clearTimeout(t); resolve(); } });
  });
  const offerSdp = pc.localDescription.sdp;
  return { pc, channel, offerSdp, contact: encodeContact(contactFromSdp(offerSdp, { includeHost })) };
}

/** Apply the prover's answer contact; resolves to a byteStream once the channel opens. */
export async function applyAnswer(st, answer, { timeoutMs = 15000 } = {}) {
  const c = decodeContact(answer);
  await st.pc.setRemoteDescription({ type: "answer", sdp: answerSdpFromContact(c, st.offerSdp) });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { st.pc.close(); reject(new Error(`no connection in ${timeoutMs} ms`)); }, timeoutMs);
    st.channel.onopen = () => { clearTimeout(timer); resolve(); };
    st.pc.onconnectionstatechange = () => {
      if (st.pc.connectionState === "failed") { clearTimeout(timer); st.pc.close(); reject(new Error("ICE failed")); }
    };
  });
  return byteStream(st.channel, st.pc);
}
