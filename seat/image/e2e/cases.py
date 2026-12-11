"""The cases of the attested-seat end to end (`e2e.py` runs them, in this order). Each records what
was observed on-chain (account states, transactions, program logs) and on the seat's console."""
import base64
import json
import os
import re
import time

DAY = 86_400


def program_data_lines(text):
    """The program's `sol_log_data` entries in an error or log text, decoded where printable."""
    out = []
    for m in re.finditer(r"Program data: ((?:[A-Za-z0-9+/=]+ ?)+)", text):
        parts = []
        for b in m.group(1).split():
            try:
                parts.append(base64.b64decode(b).decode())
            except (ValueError, UnicodeDecodeError):
                parts.append(b)
        line = ": ".join(parts)
        if line.startswith("attestation"):
            out.append(line)
    return out


def run(E, a):
    R = E.REPORT
    want = None if a.cases == "all" else set(a.cases.split(","))
    on = lambda n: want is None or n in want  # noqa: E731
    vms = []
    try:
        # --- Setup ---------------------------------------------------------------------------
        E.keys()
        E.ca()
        if not a.skip_build:
            E.log("build: pqtlsn, pqtlsn-sol, test_collateral (host); the program (attest-test-root) and the consumer (SBF)")
            E.build_host()
            E.build_sbf()
        R["consumer_pda"] = E.pda(R["consumer"], "string:consumer")
        R["policy_pda"] = E.pda(R["consumer"], "string:attested-policy")
        R["rpc"], R["genesis"], R["consumer_token"], R["payer_token"] = E.validator("validator", E.RPC_PORT, E.FAUCET_PORT, E.GOSSIP_PORT, E.DYN)
        R["genesis_hex"] = E.b58decode(R["genesis"]).hex()
        E.log(f"validator {R['rpc']} genesis {R['genesis']} program {R['program']} consumer {R['consumer']}")
        R["spki"] = re.search(r'"server_key_spki_sha256": *"([0-9a-f]{64})"', E.sh("probe", [E.bins()["pqtlsn"], "probe", f"{E.SERVER}:443"])).group(1)
        E.sh("template", [E.bins()["pqtlsn"], "template", "--url", E.URL, "--out", os.path.join(E.W, "tpl.bin")])
        E.log("image: SEAT_VARIANT=test build (the genesis, program, RPC names and the test CA in the measured initrd)")
        E.build_image(R["genesis"])
        now = int(time.time())
        # The platform's certificates (in the quote) were issued a month ago; collateral is posted per case.
        R["quote_issued"] = now - 31 * DAY
        _, regs = E.td_registers(E.SHAPE, R["quote_issued"], "main")
        _, regs2 = E.td_registers(E.OTHER_SHAPE, R["quote_issued"], "other")
        R["measurement"], R["measurement_other_shape"] = regs["measurement"], regs2["measurement"]
        R["registers"] = regs
        E.log(f"image sha256 {R['image_sha256']}; measurement {regs['measurement']} (smp {E.SHAPE['smp']}); other shape {regs2['measurement']}")
        E.proxies()
        E.prover_proxy()
        if a.cases == "setup":
            return

        # --- Registration: refused for bad collateral, then registered ------------------------
        s1 = {}

        def register():
            # Collateral whose nextUpdate passes in 45 s, then the seat boots after it lapsed.
            t = int(time.time())
            E.post_collateral("expiring", t - 30 * DAY + 45)
            E.log("waiting for the collateral's nextUpdate to pass on the validator's clock")
            E.wait_for(lambda: E.chain_unix() > t + 50, 180, "collateral expiry")
            vm, _ = E.boot_seat("s1")
            vms.append(vm)
            s1["vm"] = vm
            keys = vm.event("keys", 240)
            q = vm.event("quote", 120)
            seat = vm.event("seat", 120)
            s1.update(keys=keys, quote=q, seat=seat["seat"], expiry=seat["expiry_slot"])
            if q["measurement"] != R["measurement"]:
                raise RuntimeError(f"the quote's measurement {q['measurement']} is not the harness's {R['measurement']}")
            out = {"seat": seat["seat"], "measurement": q["measurement"], "jorts_pk": keys["jorts_pk"], "refusals": {}}
            for tag, issued, status, revoke in [("expired", None, None, None), ("revoked", now - 3 * 3600, "UpToDate", True),
                                                ("out-of-date", now - 2 * 3600, "OutOfDate", False)]:
                if issued:
                    E.post_collateral(tag, issued, status, revoke)
                # The seat simulates at finalized, some 13 s behind what the post saw confirmed.
                t0 = time.time() + 15
                ev = vm.event("register_refused", 180, lambda e, t0=t0: e["t"] / 1000 > t0)
                why = program_data_lines(ev["error"])
                out["refusals"][tag] = {"program_log": why, "error": ev["error"][:600]}
                E.log(f"registration refused ({tag}): {why}")
                if E.check_attestation(seat["seat"], keys):
                    raise RuntimeError(f"an attestation exists after the {tag} refusal")
            E.post_collateral("good", now - 3600)
            reg = vm.event("registered", 180)
            att = E.check_attestation(seat["seat"], keys)
            out.update(registration_signature=reg["signature"], tx_bytes=reg["tx_bytes"], attestation=att)
            out["ok"] = bool(att and att["pk_is_seats"] and att["link_key_is_seats"] and att["measurement"] == R["measurement"]
                             and all(any("attestation refused" in l for l in r["program_log"]) for r in out["refusals"].values()))
            return out

        E.case("register", register)
        if "vm" not in s1:
            raise RuntimeError("no registered seat: the remaining cases need one")
        seat1 = s1["seat"]
        nonce = [int(time.time())]

        def next_nonce():
            nonce[0] += 1
            return nonce[0]

        # --- The main path: a real session, released, accepted by measurement ----------------
        if on("main"):
            def main_case():
                E.consumer_init([R["measurement"]], "main")
                req, rc, st, sess = E.session("main", seat1, E.SEAT_PORT, next_nonce())
                out = {"request": req, "prover_exit": rc, "state": E.STATES.get(st, st)}
                rel = [e for e in s1["vm"].events() if e.get("ev") == "release_sent" and e.get("request") == req]
                out["release_signature"] = rel[-1]["signature"] if rel else None
                E.sol("open-main", "open", "--keypair", E.kp("prover"), "--request", req, "--session", sess, "--wait-s", "90")
                use = E.sol("use-main", "consumer-use-attested", "--keypair", E.kp("payer"), "--consumer", R["consumer"], "--nonce", str(nonce[0]),
                            "--seat", seat1)
                out["consumer"] = use.strip().splitlines()[-1]
                v = E.sh("verify-main", [E.bins()["pqtlsn"], "verify", os.path.join(E.W, "receipt-main.pqtlsn"), "--pin", s1["keys"]["link_key_sha3"]])
                out["receipt_verified_pinned_to_link_key"] = s1["keys"]["link_key_sha3"]
                out["verify"] = v.strip()[:400]
                out["ok"] = rc == 0 and out["release_signature"] is not None and E.request_state(req) in (3, 4)
                return out

            E.case("main", main_case)

        # --- A quote replayed for another key: refused by the program (binding) --------------
        if on("binding"):
            def binding():
                qf = os.path.join(E.W, "s1-quote.bin")
                open(qf, "wb").write(bytes.fromhex(s1["quote"]["quote"]))
                seed = os.path.join(E.W, "keys", "other-jorts.seed")
                open(seed, "w").write(os.urandom(32).hex())
                pk = E.sh("other-pk", [E.bins()["pqtlsn"], "notary-key", "--seed-file", seed, "--jorts"]).strip()
                other = re.search(r"^seat (\S+)", E.sol("other-seat", "create-seat", "--keypair", E.kp("other-owner"), "--pk", pk,
                                                         "--genesis", R["genesis_hex"]), re.M).group(1)
                # The host replays the seat's quote for a seat of its own key: only the program decides.
                rc, out = E.sh("replay", [E.bins()["pqtlsn"], "seat-attestation", "register", "--rpc", R["rpc"], "--program", R["program"],
                                          "--owner", E.kp("other-owner"), "--seat", other, "--quote", qf, "--root", "test", "--pk", pk,
                                          "--link-key-hash", s1["keys"]["link_key_keccak"], "--endpoint", "127.0.0.1:1", "--genesis", R["genesis"],
                                          "--no-local-check"], check=False)
                why = program_data_lines(out)
                return {"other_seat": other, "exit": rc, "program_log": why, "attestation": E.check_attestation(other, {"jorts_pk": pk, "link_key_keccak": ""}),
                        "ok": rc != 0 and any("REPORTDATA" in l for l in why) and E.check_attestation(other, {"jorts_pk": pk, "link_key_keccak": ""}) is None}

            E.case("binding", binding)

        # --- Another machine shape: another measurement, refused by the consumer ---------------
        if on("measurement"):
            def measurement():
                vm, _ = E.boot_seat("s2", shape=E.OTHER_SHAPE, port=E.SEAT_PORT + 1)
                vms.append(vm)
                q = vm.event("quote", 240)
                seat = vm.event("seat", 60)["seat"]
                vm.event("registered", 180)
                req, rc, st, sess = E.session("other-shape", seat, E.SEAT_PORT + 1, next_nonce())
                E.sol("open-other", "open", "--keypair", E.kp("prover"), "--request", req, "--session", sess, "--wait-s", "90")
                rc2, use = E.sh("use-other", [E.bins()["sol"], "consumer-use-attested", "--rpc", R["rpc"], "--program", R["program"],
                                               "--keypair", E.kp("payer"), "--consumer", R["consumer"], "--nonce", str(nonce[0]), "--seat", seat], check=False)
                vm.stop()
                code = re.search(r"custom program error: (0x[0-9a-f]+)", use)
                code = int(code.group(1), 16) if code else None
                return {"seat": seat, "measurement": q["measurement"], "request_state": E.STATES.get(E.request_state(req)), "consumer_exit": rc2,
                        "consumer_error": f"Custom({code}) = 10 + Refusal::Measurement" if code == 13 else use[-400:],
                        "ok": q["measurement"] == R["measurement_other_shape"] and rc2 != 0 and code == 13}

            E.case("measurement", measurement)

        # --- The hostile host ------------------------------------------------------------------
        def no_release(tag, req, since):
            """Nothing released, observed on-chain: the request is not RELEASED and no transaction the
            seat's payer signed touches it; and the seat sent none through any provider."""
            sigs = E.sigs_for(req)
            mine = []
            for s in sigs:
                t = E.rpc("getTransaction", [s["signature"], {"encoding": "json", "commitment": "confirmed", "maxSupportedTransactionVersion": 1}])["result"]
                if t and R["seatpayer"] in t["transaction"]["message"]["accountKeys"]:
                    mine.append(s["signature"])
            sent = [e for i in range(len(E.PROXIES)) for e in E.proxy_log(i, since) if e.get("method") == "sendTransaction"]
            st = E.request_state(req)
            return {"request": req, "state": E.STATES.get(st, st), "seat_payer_txs_on_request": mine, "send_transaction_seen_by_providers": len(sent),
                    "nothing_released": st not in (3, 4) and not mine}

        def seat_end(vm, since):
            """Why the seat ended its session(s) since `since`, from its console."""
            return [{"error": e.get("error"), "signed": e.get("signed")} for e in vm.events() if e.get("ev") == "end" and e["t"] / 1000 >= since]

        if on("lie"):
            def lie():
                # Provider B forges the commitment once the request is committed; A and C do not.
                E.set_proxy(1, {"mode": "lie"})
                t = time.time()
                req, rc, st, _ = E.session("lie", seat1, E.SEAT_PORT, next_nonce())
                E.set_proxy(1, {"mode": "honest"})
                forged = sum(1 for e in E.proxy_log(1, t) if e.get("forged"))
                r = no_release("lie", req, t)
                r.update(prover_exit=rc, forged_answers=forged, seat_ended=seat_end(s1["vm"], t))
                r["ok"] = r["nothing_released"] and forged > 0 and st == 2 and any("disagree" in (x["error"] or "") for x in r["seat_ended"])
                return r

            E.case("lie", lie)

        if on("mitm"):
            def mitm():
                # After the session, before the commitment lands, the host intercepts every provider
                # with a certificate under a CA the image does not pin (the prover's commit command
                # switches them first, so the seat can never have read the commitment).
                flip = " && ".join(f"printf '{{\"mode\":\"mitm\"}}' > {E.W}/proxy-{i}.json.tmp && mv {E.W}/proxy-{i}.json.tmp {E.W}/proxy-{i}.json"
                                   for i in range(len(E.PROXIES)))
                t = time.time()
                req, rc, st, _ = E.session("mitm", seat1, E.SEAT_PORT, next_nonce(), pre_commit=flip)
                for i in range(len(E.PROXIES)):
                    E.set_proxy(i, {"mode": "honest"})
                tls = sum(1 for i in range(len(E.PROXIES)) for e in E.proxy_log(i, t) if "tls_error" in e)
                r = no_release("mitm", req, t)
                r.update(prover_exit=rc, tls_failures=tls, seat_ended=seat_end(s1["vm"], t))
                r["ok"] = r["nothing_released"] and tls > 0 and st == 2 and all("does not verify" in (x["error"] or "") or x["signed"] == 0 for x in r["seat_ended"]) and r["seat_ended"] != []
                return r

            E.case("mitm", mitm)

        if on("collude"):
            def collude():
                # The host owns every provider and runs its own validator (B) with the same program,
                # seat and request: the seat is shown a commitment that exists only on B.
                url_b, gen_b, _, tok_b = E.validator("fork", E.FORK_RPC_PORT, E.FORK_FAUCET_PORT, E.FORK_GOSSIP_PORT, E.FORK_DYN)
                E.sh("fork-seat", [E.bins()["sol"], "create-seat", "--rpc", url_b, "--program", R["program"], "--keypair", E.kp("owner"),
                                   "--pk", s1["keys"]["jorts_pk"], "--genesis", R["genesis_hex"], "--expiry", str(s1["expiry"])])
                n = next_nonce()
                args = ["create-request", "--keypair", E.kp("payer"), "--token", None, "--seat", seat1, "--name", E.SERVER, "--spki", R["spki"],
                        "--url", E.URL, "--pointer", E.POINTER, "--type", "number", "--template-file", os.path.join(E.W, "tpl.bin"), "--self",
                        "--nonce", str(n), "--seat-fee", "0"]
                reqs = {}
                for which, url, tok in [("real", R["rpc"], R["payer_token"]), ("fork", url_b, tok_b)]:
                    a2 = list(args)
                    a2[a2.index(None)] = tok
                    out = E.sh(f"collude-request-{which}", [E.bins()["sol"], *a2, "--rpc", url, "--program", R["program"]])
                    reqs[which] = re.search(r"^request (\S+)", out, re.M).group(1)
                req = reqs["real"]
                if reqs["fork"] != req:
                    raise RuntimeError(f"the fork's request {reqs['fork']} is not the real one's {req}")
                t = time.time()
                for i in range(len(E.PROXIES) + 1):
                    E.set_proxy(i, {"mode": "collude", "fork": url_b})
                sess = os.path.join(E.W, "sess-collude")
                commit = f"{E.bins()['sol']} commit --rpc {url_b} --program {R['program']} --keypair {E.kp('payer')} --request {req} --session \"$PQTLSN_SOL_SESSION\""
                p = E.bg("prover-collude", [E.bins()["pqtlsn"], "notarize-2pc", "--engine", "asymmetric", "--group", "hybrid", "--suite", "chacha20",
                                            "--url", E.URL, "--notary", f"127.0.0.1:{E.SEAT_PORT}", "--sol-request", req, "--sol-rpc",
                                            f"127.0.0.1:{E.PROVER_PROXY}", "--sol-program", R["program"], "--sol-session", sess,
                                            "--sol-keypair", E.kp("payer"), "--sol-commit-cmd", commit, "--sol-timeout", "240",
                                            "--out", os.path.join(E.W, "receipt-collude.pqtlsn")])
                rc = p.wait(timeout=600)
                for i in range(len(E.PROXIES) + 1):
                    E.set_proxy(i, {"mode": "honest"})
                fork_state = E.request_state(req, url_b)
                r = no_release("collude", req, t)
                rel = [e for e in s1["vm"].events() if e.get("ev") == "release_sent" and e.get("request") == req]
                r.update(prover_exit=rc, fork_state=E.STATES.get(fork_state, fork_state), seat_release_sent=[e["signature"] for e in rel],
                         residual="the seat released for a commitment that exists only on the host's validator: with every pinned provider "
                                  "in the host's hands the seat sees the host's chain (no light client); the real chain shows no commitment "
                                  "and no release, and a release made there can never land on the real chain")
                r["ok"] = r["nothing_released"] and fork_state in (3, 4) and bool(rel)
                E.stop("fork")
                return r

            E.case("collude", collude)

        if on("clock"):
            def clock():
                out = {}
                # Ahead by ten minutes: the certificates still verify, the guard refuses to serve.
                ahead = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + 600))
                vm, _ = E.boot_seat("s3", rtc=ahead, port=E.SEAT_PORT + 2)
                vms.append(vm)
                ev = vm.event("clock", 300, lambda e: e.get("serving") == "no")
                seat = vm.event("seat", 120)["seat"]
                vm.event("registered", 180)
                t = time.time()
                req, rc, st, _ = E.session("clock", seat, E.SEAT_PORT + 2, next_nonce())
                ended = seat_end(vm, t)
                vm.stop()
                out["ahead_600s"] = {"clock_event": ev, **no_release("clock", req, t), "prover_exit": rc, "seat_ended": ended}
                # Two days behind: the providers' certificates are not valid yet by the seat's clock,
                # so it cannot read the chain: nothing registers.
                behind = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 2 * DAY))
                vm2, _ = E.boot_seat("s4", rtc=behind, port=E.SEAT_PORT + 3)
                vms.append(vm2)
                unread = vm2.event("chain_unread", 300)
                time.sleep(30)
                registered = [e for e in vm2.events() if e.get("ev") == "registered"]
                vm2.stop()
                out["behind_2d"] = {"chain_unread": unread.get("error"), "registered": bool(registered)}
                out["ok"] = out["ahead_600s"]["nothing_released"] and rc != 0 and not registered
                return out

            E.case("clock", clock)

        if on("rollback"):
            def rollback():
                # A host that restarts the seat hoping to hand it an old journal: the TD had no disk to
                # hand back (the ESP is read-only and holds the UKI alone), and a reboot is a new key.
                esp = sorted(os.path.relpath(os.path.join(d, f), s1["vm"].dir) for d, _, fs in os.walk(os.path.join(s1["vm"].dir, "esp")) for f in fs)
                old = s1["keys"]["jorts_pk"]
                s1["vm"].stop()
                vm, _ = E.boot_seat("s1-again")
                vms.append(vm)
                keys = vm.event("keys", 240)
                seat = vm.event("seat", 120)["seat"]
                vm.event("registered", 180)
                vm.stop()
                return {"esp": esp, "old_jorts_pk": old, "new_jorts_pk": keys["jorts_pk"], "old_seat": seat1, "new_seat": seat,
                        "old_seat_attestation_still_names_old_key": (E.check_attestation(seat1, s1["keys"]) or {}).get("pk_is_seats"),
                        "ok": keys["jorts_pk"] != old and seat != seat1 and esp == ["esp/EFI/BOOT/BOOTX64.EFI"]}

            E.case("rollback", rollback)
    except BaseException as e:
        R["error"] = f"{type(e).__name__}: {e}"[-3000:]
        raise
    finally:
        for vm in vms:
            vm.stop()
        for i in range(len(E.PROXIES) + 1):
            E.stop(f"proxy-{i}")
        E.stop("fork")
        E.stop("validator")
        ok = "error" not in R and all(c.get("ok") for c in R["cases"].values())
        R["ok"] = ok
        with open(os.path.join(E.W, "report.json"), "w") as f:
            json.dump(R, f, indent=1)
        E.log(f"done: {'ALL PASS' if ok else 'FAILURES'}: " + ", ".join(f"{k} {'ok' if v.get('ok') else 'FAIL'}" for k, v in R["cases"].items()))
