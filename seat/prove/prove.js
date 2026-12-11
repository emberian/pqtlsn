// The page that drives `pqtlsn-sol prover bridge` (sol/client/src/cli/bridge.rs): GET /v1/hello, POST
// /v1/prove, GET /v1/jobs/<n>, each with the token from the fragment. The bridge is reached only at
// a loopback address: a link naming another host is refused, since the form's headers (perhaps a
// credential) would go wherever the link says. The fragment is taken off the address bar once read.
"use strict";

const $ = (id) => document.getElementById(id);
const status = (s) => { $("status").textContent = s; };

function readFragment() {
  const f = new URLSearchParams(location.hash.slice(1));
  const at = f.get("bridge"), token = f.get("token");
  if (!at || !token) return null;
  // Loopback only: 127.0.0.1:<port>, localhost:<port>, [::1]:<port>.
  if (!/^(127\.0\.0\.1|localhost|\[::1\]):\d{1,5}$/.test(at)) throw new Error(`bridge=${at}: a bridge is on this machine (127.0.0.1, localhost or [::1] and a port); refusing to send anything elsewhere`);
  if (!/^[0-9a-f]{64}$/i.test(token)) throw new Error("token= must be 64 hex digits (the bridge prints it)");
  history.replaceState(null, "", location.pathname + location.search);
  return { base: `http://${at}`, token };
}

async function call(b, method, path, body) {
  const res = await fetch(b.base + path, {
    method,
    headers: { authorization: `Bearer ${b.token}`, ...(body ? { "content-type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
  });
  const j = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}${j.error ? ": " + j.error : ""}`);
  return j;
}

/** The job body the bridge reads (bridge.rs `prove_args`) from the form. */
function jobBody(get) {
  const lines = (s) => s.split("\n").map((x) => x.trim()).filter(Boolean);
  const list = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);
  const body = {
    url: get("url").trim(),
    headers: lines(get("headers")),
    redact_headers: list(get("redact")),
    seat: get("seat").trim(),
    pointer: get("pointer").trim(),
    type: get("type"),
    seat_fee: Number(get("seat-fee")),
    response_is_public: get("public") === true,
  };
  if (!/^https:\/\//.test(body.url)) throw new Error("the URL must be https://");
  if (!body.seat) throw new Error("name the seat account");
  if (!Number.isSafeInteger(body.seat_fee) || body.seat_fee < 0) throw new Error("the seat fee is a whole number of base units");
  if (!body.response_is_public) throw new Error("the response becomes public on-chain: tick the box to say you understand");
  if (get("reach") === "tcp") body.seat_tcp = get("seat-tcp").trim();
  else body.seat_direct = true;
  const d = get("deadline").trim();
  if (d) body.deadline_slots = Number(d);
  const t = get("seat-token").trim();
  if (t) body.seat_token = t;
  return body;
}

async function main() {
  const b = readFragment();
  if (!b) {
    status("No bridge named. Start one on your machine (pqtlsn-sol prover bridge, docs/RUNNING_A_PROVER.md) and open the link it prints.");
    return;
  }
  status("asking the bridge who it is");
  const hello = await call(b, "GET", "/v1/hello");
  $("hello").textContent = [
    `pqtlsn ${hello.version}`,
    `pays from (the requester): ${hello.requester}`,
    `program: ${hello.program}`,
    `seat fee at most: ${hello.max_seat_fee}`,
    `requests at most: ${hello.max_requests}`,
    `a seat in a browser tab can reach it: ${hello.seat_direct ? "yes" : "no (started without --direct-bind)"}`,
  ].join("\n");
  $("bridge").classList.remove("hidden");
  if (!hello.seat_direct) $("reach").value = "tcp";
  const showReach = () => $("seat-tcp-label").classList.toggle("hidden", $("reach").value !== "tcp");
  $("reach").onchange = showReach;
  showReach();
  status(`bridge at ${b.base}: fill in a request`);
  window.proveReady = true;

  $("go").onclick = async () => {
    try {
      const get = (id) => ($(id).type === "checkbox" ? $(id).checked : $(id).value);
      const body = jobBody(get);
      $("go").disabled = true;
      const { job } = await call(b, "POST", "/v1/prove", body);
      $("job").classList.remove("hidden");
      $("job-id").textContent = job;
      await follow(b, job);
    } catch (e) {
      status(`refused: ${e.message}`);
    } finally {
      $("go").disabled = false;
    }
  };
}

/** Polls the job every 2 s until it ends, showing its log, the registration and the result. */
async function follow(b, id) {
  for (;;) {
    const j = await call(b, "GET", `/v1/jobs/${id}`);
    $("job-state").textContent = j.state + (j.exit != null ? ` (exit ${j.exit})` : "");
    $("job-log").textContent = (j.log || []).join("\n");
    if (j.registration) {
      $("registration").classList.remove("hidden");
      $("registration-hex").textContent = j.registration;
      $("seat-link").href = `../?chain=1#direct=${j.registration}`;
    }
    status(`job ${id}: ${j.state}`);
    if (j.state !== "running") {
      $("job-result").textContent = j.result ? JSON.stringify(j.result, null, 2) : "";
      window.proveDone = j;
      return;
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
}

main().catch((e) => status(`error: ${e.message}`));
