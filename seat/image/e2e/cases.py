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
            s1["registered"] = reg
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

        # --- A quote replayed for another key: refused by the program (binding) --------------
        # Straight after the registration: the program takes a quote only while the slot hash it
        # binds is among the last 512, so the replayed quote is the one just registered, with its
        # slot, and the other seat names the same link key: the refusal left is the binding's.
        if on("binding"):
            def binding():
                qf = os.path.join(E.W, "s1-quote.bin")
                open(qf, "wb").write(bytes.fromhex(s1["registered"].get("quote") or s1["quote"]["quote"]))
                seed = os.path.join(E.W, "keys", "other-jorts.seed")
                open(seed, "w").write(os.urandom(32).hex())
                pk = E.sh("other-pk", [E.bins()["pqtlsn"], "notary-key", "--seed-file", seed, "--jorts"]).strip()
                other = re.search(r"^seat (\S+)", E.sol("other-seat", "create-seat", "--keypair", E.kp("other-owner"), "--pk", pk,
                                                         "--link-key", s1["keys"]["link_key_keccak"], "--genesis", R["genesis_hex"]), re.M).group(1)
                # The host replays the seat's quote for a seat of its own key: only the program decides.
                rc, out = E.sh("replay", [E.bins()["pqtlsn"], "seat-attestation", "register", "--rpc", R["rpc"], "--program", R["program"],
                                          "--owner", E.kp("other-owner"), "--seat", other, "--quote", qf, "--root", "test", "--pk", pk,
                                          "--link-key-hash", s1["keys"]["link_key_keccak"], "--endpoint", "127.0.0.1:1", "--genesis", R["genesis"],
                                          "--slot", str(s1["registered"]["slot"]), "--no-local-check"], check=False)
                why = program_data_lines(out)
                return {"other_seat": other, "exit": rc, "program_log": why, "attestation": E.check_attestation(other, {"jorts_pk": pk, "link_key_keccak": ""}),
                        "ok": rc != 0 and any("REPORTDATA" in l for l in why) and E.check_attestation(other, {"jorts_pk": pk, "link_key_keccak": ""}) is None}

            E.case("binding", binding)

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
                n_other = nonce[0]

                def use_other(tag, n):
                    rc, out = E.sh(tag, [E.bins()["sol"], "consumer-use-attested", "--rpc", R["rpc"], "--program", R["program"],
                                         "--keypair", E.kp("payer"), "--consumer", R["consumer"], "--nonce", str(n), "--seat", seat], check=False)
                    code = re.search(r"custom program error: (0x[0-9a-f]+)", out)
                    return rc, out, int(code.group(1), 16) if code else None

                def set_policy(tag, ms):
                    E.sol(f"consumer-set-attested-{tag}", "consumer-set-attested", "--keypair", E.kp("payer"), "--consumer", R["consumer"],
                          "--root", "test", "--max-age-s", "3600", "--measurements", ",".join(ms))

                rc2, use, code = use_other("use-other", n_other)
                # The host answers in another seat's place: a request names the first seat, and what
                # listens where the prover is sent is this VM (an attested seat too, with its own
                # keys). The prover holds the first seat's link key hash from its account and leaves
                # at the hello.
                req3, rc3, st3, _ = E.session("impostor", seat1, E.SEAT_PORT + 1, next_nonce())
                plog = os.path.join(E.W, "logs", "prover-impostor.out")
                said = os.path.exists(plog) and "another link key than the seat's" in open(plog, errors="replace").read()
                # A firmware roll, as the guide's procedure has it: the consumer's authority adds the
                # new measurement beside the published one in one transaction (SetAttested) and the
                # answer it refused is taken; on disclosure day it drops it again, and a fresh answer
                # from the same seat is refused. The policy ends as it began.
                # Anyone else's SetAttested is refused (the prover's key is not the upgrade authority).
                rc_bad, _ = E.sh("consumer-set-attested-not-authority", [E.bins()["sol"], "consumer-set-attested", "--rpc", R["rpc"], "--program", R["program"],
                                 "--keypair", E.kp("prover"), "--consumer", R["consumer"], "--root", "test", "--max-age-s", "3600",
                                 "--measurements", R["measurement_other_shape"]], check=False)
                set_policy("roll-add", [R["measurement"], R["measurement_other_shape"]])
                rc_add, use_add, _ = use_other("use-other-after-add", n_other)
                req4, rc4, _, sess4 = E.session("other-shape-2", seat, E.SEAT_PORT + 1, next_nonce())
                E.sol("open-other-2", "open", "--keypair", E.kp("prover"), "--request", req4, "--session", sess4, "--wait-s", "90")
                set_policy("roll-drop", [R["measurement"]])
                rc_drop, use_drop, code_drop = use_other("use-other-after-drop", nonce[0])
                vm.stop()
                roll = {"not_authority_refused": rc_bad != 0, "added_then_used": rc_add == 0, "dropped_then_refused": rc_drop != 0 and code_drop == 13,
                        "after_drop": f"Custom({code_drop})" if code_drop is not None else use_drop[-300:]}
                return {"roll": roll, "seat": seat, "measurement": q["measurement"], "request_state": E.STATES.get(E.request_state(req)), "consumer_exit": rc2,
                        "consumer_error": f"Custom({code}) = 10 + Refusal::Measurement" if code == 13 else use[-400:],
                        "impostor": {"request": req3, "prover_exit": rc3, "state": E.STATES.get(st3, st3), "prover_names_the_link_key": said},
                        "ok": q["measurement"] == R["measurement_other_shape"] and rc2 != 0 and code == 13 and rc3 != 0 and st3 not in (2, 3, 4) and said
                              and rc4 == 0 and roll["not_authority_refused"] and roll["added_then_used"] and roll["dropped_then_refused"]}

            E.case("measurement", measurement)

        # --- The end of a key (review A7): after its last release the seat admits nothing, lets the
        # release in flight land, and stops. The test platform gives this seat a budget of one.
        if on("lastleaf"):
            def lastleaf():
                td, regs = E.td_registers(E.SHAPE, R["quote_issued"], "lastleaf")
                with open(td) as f:
                    j = json.load(f)
                j["release_budget"] = 1
                with open(td, "w") as f:
                    json.dump(j, f)
                port = E.SEAT_PORT + 4
                vm, _ = E.boot_seat("lastleaf", port=port, test_td=(td, regs))
                vms.append(vm)
                seat = vm.event("seat", 240)["seat"]
                vm.event("registered", 180)
                req, rc, st, _ = E.session("lastleaf", seat, port, next_nonce())
                E.wait_for(lambda: vm.qemu.poll() is not None, 240, "the seat to stop after its last release")
                evs = vm.events()
                names = [e.get("ev") for e in evs]
                sent = [i for i, e in enumerate(evs) if e.get("ev") == "release_sent" and e.get("request") == req]
                last = names.index("last_release_signed") if "last_release_signed" in names else None
                stopped = names.index("stopped") if "stopped" in names else None
                state = E.request_state(req)
                # Nobody answers there now: a second request for this seat finds no seat.
                req2, rc2, st2, _ = E.session("lastleaf-after", seat, port, next_nonce())
                vm.stop()
                return {"seat": seat, "request": req, "prover_exit": rc, "state": E.STATES.get(state, state), "events": names[-8:],
                        "release_sent_before_stopped": bool(sent) and stopped is not None and sent[0] < stopped,
                        "after": {"request": req2, "prover_exit": rc2, "state": E.STATES.get(st2, st2)},
                        "ok": rc == 0 and state in (3, 4) and last is not None and stopped is not None and last < stopped
                              and bool(sent) and sent[0] < stopped and rc2 != 0 and st2 not in (3, 4)}

            E.case("lastleaf", lastleaf)

        # --- Retiring a seat, as the guide's procedure has it: stop the instance (its keys go with its
        # memory), ExpireSeat and CloseSeat by the owner. An answer it gave before, never taken, is
        # then refused by the consumer (NotAttested); the seat account is a 40-byte tombstone; the
        # attestation account stays (it has no close instruction). Needs `main` (the consumer).
        if on("retire"):
            def retire():
                port = E.SEAT_PORT + 6
                vm, _ = E.boot_seat("retire", port=port)
                vms.append(vm)
                keys = vm.event("keys", 240)
                seat = vm.event("seat", 240)["seat"]
                vm.event("registered", 180)
                req, rc, st, sess = E.session("retire", seat, port, next_nonce())
                E.sol("open-retire", "open", "--keypair", E.kp("prover"), "--request", req, "--session", sess, "--wait-s", "90")
                n = nonce[0]
                vm.stop()
                E.sol("expire-retire", "expire-seat", "--keypair", E.kp("owner"), "--seat", seat)
                rc_use, use = E.sh("use-retired", [E.bins()["sol"], "consumer-use-attested", "--rpc", R["rpc"], "--program", R["program"],
                                                   "--keypair", E.kp("payer"), "--consumer", R["consumer"], "--nonce", str(n), "--seat", seat], check=False)
                code = re.search(r"custom program error: (0x[0-9a-f]+)", use)
                code = int(code.group(1), 16) if code else None
                E.sol("close-retire", "close-seat", "--keypair", E.kp("owner"), "--seat", seat)
                tomb = E.account(seat)
                att = E.check_attestation(seat, keys)
                return {"seat": seat, "request": req, "prover_exit": rc, "state": E.STATES.get(st, st),
                        "consumer_after_expiry": f"Custom({code})" if code is not None else use[-300:],
                        "seat_account_bytes": None if tomb is None else len(tomb), "attestation_kept": att is not None,
                        "ok": rc == 0 and st in (3, 4) and rc_use != 0 and code == 11 and tomb is not None and len(tomb) == 40 and att is not None}

            E.case("retire", retire)

        # --- The owner's keypair outside the cloud: the host gives the seat the owner's ADDRESS; the
        # operator registers the printed quote from its own machine, once; after that the seat
        # renews with its fee payer alone (here every 60 s; a published seat every 12 hours).
        if on("outside"):
            def outside():
                td, regs = E.td_registers(E.SHAPE, R["quote_issued"], "outside")
                with open(td) as f:
                    j = json.load(f)
                j["refresh_s"] = 60
                with open(td, "w") as f:
                    json.dump(j, f)
                port = E.SEAT_PORT + 5
                endpoint = f"127.0.0.1:{port}"
                host = {"owner": R["other-owner"], "payer": E.keypair_bytes("seatpayer"), "endpoint": endpoint}
                vm, _ = E.boot_seat("outside", port=port, test_td=(td, regs), host=host)
                vms.append(vm)
                keys = vm.event("keys", 240)
                seat = vm.event("seat", 240)
                hi = vm.event("host_input", 5)
                ask = vm.event("register_outside", 120)
                q = [e for e in vm.events() if e.get("ev") == "quote"][-1]
                qf = os.path.join(E.W, "outside-quote.bin")
                open(qf, "wb").write(bytes.fromhex(q["quote"]))
                # The operator's machine: the command the seat printed, with the owner's keypair.
                out = E.sol("register-outside", "register-attested-seat", "--create", "--expiry", str(seat["expiry_slot"]), "--slot", str(q["slot"]),
                            "--genesis", R["genesis_hex"], "--pk", keys["jorts_pk"], "--link-key-hash", keys["link_key_keccak"], "--quote", qf,
                            "--owner", E.kp("other-owner"), "--endpoint", endpoint, "--root", "test")
                first = vm.event("registered", 120)
                att1 = E.check_attestation(seat["seat"], keys)
                renewed = vm.event("registered", 240, lambda e: "renewal" in e.get("by", ""))
                att2 = E.wait_for(lambda: (lambda a: a if a and a["quote_slot"] > att1["quote_slot"] else None)(E.check_attestation(seat["seat"], keys)),
                                  60, "the renewed attestation")
                vm.stop()
                return {"seat": seat["seat"], "owner_key_in_the_seat": hi.get("owner_key_in_the_seat"), "command_printed": ask.get("command", "")[:200],
                        "operator": out.strip().splitlines()[-1][:200], "first": {"by": first.get("by"), "quote_slot": att1 and att1["quote_slot"]},
                        "renewal": {"by": renewed.get("by"), "signature": renewed.get("signature"), "quote_slot": att2["quote_slot"],
                                    "valid_until": att2["valid_until"]},
                        "ok": hi.get("owner_key_in_the_seat") == "no" and "outside" in first.get("by", "") and bool(att1) and att1["pk_is_seats"]
                              and att2["quote_slot"] > att1["quote_slot"] and att2["valid_until"] >= att1["valid_until"]
                              and att2["measurement"] == R["measurement"]}

            E.case("outside", outside)

        # --- The image: what a host changes around it does not attest as the published measurement
        def not_the_published(name, expect_pcr12, **boot):
            def run():
                vm, _ = E.boot_seat(name, port=E.SEAT_PORT + 2, **boot)
                vms.append(vm)
                out = {"published_measurement": R["measurement"]}
                try:
                    q = vm.event("quote", 240)
                    out["measurement"] = q["measurement"]
                except Exception as e:  # the test platform refused to quote: nothing attests at all
                    out["no_quote"] = str(e)[-300:]
                pcrs = vm.pcrs()
                out["pcrs"] = {k: pcrs.get(k) for k in (4, 9, 11, 12, 13)}
                out["pcr12_zero"] = pcrs.get(12) == "0" * 96
                vm.stop()
                # What the real firmware and systemd-stub measured: the host's addition is in PCR 12
                # (in a TD: RTMR2), and the measurement, if there is one, is not the published one.
                out["ok"] = out.get("measurement") != R["measurement"] and (not expect_pcr12 or (12 in pcrs and not out["pcr12_zero"]))
                return out
            E.case(name, run)

        if on("cmdline"):
            # A command line passed in place of the UKI's own (here the image's with the CPU
            # mitigations off; `rdinit=/bin/sh` for a shell on the console enters the same way):
            # systemd-stub measures a passed command line into PCR 12.
            own = open(os.path.join(E.REPO, "seat", "image", "cmdline")).read().strip()
            not_the_published("cmdline", True, cmdline=own + " mitigations=off")
        if on("esp"):
            # Files beside the UKI on the ESP: systemd-stub hands credentials to the initrd and
            # measures them into PCR 12.
            not_the_published("esp", True, esp_extra={"EFI/BOOT/BOOTX64.EFI.extra.d/host.cred": b"a credential the host added\n",
                                                      "loader/credentials/host.cred": b"a credential the host added\n"})
        if on("debug"):
            # A debug TD (its memory is the host's to read): the program refuses its quote, so the
            # seat never registers, whatever it measures.
            def debug():
                vm, _ = E.boot_seat("debug", port=E.SEAT_PORT + 2, td_attributes="0100001000000000")
                vms.append(vm)
                seat = vm.event("seat", 240)["seat"]
                refused = vm.event("register_refused", 120)
                att = E.check_attestation(seat, vm.event("keys", 5))
                vm.stop()
                return {"seat": seat, "refusal": refused.get("error", "")[-400:], "attestation": att, "ok": att is None}
            E.case("debug", debug)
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
                                   "--pk", s1["keys"]["jorts_pk"], "--link-key", s1["keys"]["link_key_keccak"], "--genesis", R["genesis_hex"],
                                   "--expiry", str(s1["expiry"])])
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
                for i in E.all_proxies():
                    E.set_proxy(i, {"mode": "collude", "fork": url_b})
                sess = os.path.join(E.W, "sess-collude")
                commit = f"{E.bins()['sol']} commit --rpc {url_b} --program {R['program']} --keypair {E.kp('payer')} --request {req} --session \"$PQTLSN_SOL_SESSION\""
                p = E.bg("prover-collude", [E.bins()["pqtlsn"], "notarize-2pc", "--engine", "asymmetric", "--group", "hybrid", "--suite", "chacha20",
                                            "--url", E.URL, "--notary", f"127.0.0.1:{E.SEAT_PORT}", "--sol-request", req, "--sol-rpc",
                                            f"127.0.0.1:{E.PROVER_PROXY}", "--sol-program", R["program"], "--sol-session", sess,
                                            "--sol-keypair", E.kp("payer"), "--sol-commit-cmd", commit, "--sol-timeout", "240",
                                            "--out", os.path.join(E.W, "receipt-collude.pqtlsn")])
                rc = p.wait(timeout=600)
                for i in E.all_proxies():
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
        for i in E.all_proxies():
            E.stop(f"proxy-{i}")
        E.stop("fork")
        E.stop("validator")
        ok = "error" not in R and all(c.get("ok") for c in R["cases"].values())
        R["ok"] = ok
        with open(os.path.join(E.W, "report.json"), "w") as f:
            json.dump(R, f, indent=1)
        E.log(f"done: {'ALL PASS' if ok else 'FAILURES'}: " + ", ".join(f"{k} {'ok' if v.get('ok') else 'FAIL'}" for k, v in R["cases"].items()))
