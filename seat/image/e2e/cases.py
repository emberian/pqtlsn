"""The cases of the attested-seat end to end (`e2e.py` runs them, in this order). Each records what
was observed on-chain (account states, transactions, program logs) and on the seat's console."""
import base64
import json
import os
import re
import time

DAY = 86_400


def program_data_lines(text):
    """The program's attestation refusals in an error or log text: as `pqtlsn-sol` names a failed
    transaction's cause (`(its log: attestation refused: ...)`), or its `sol_log_data` entries,
    decoded where printable."""
    out = [m.group(1) for m in re.finditer(r"its log: (attestation[^)]*)", text)]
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
            E.log("build: pqtlsn, pqtlsn-sol, test_collateral, hostile_seat (host); the program (attest-test-root) and the consumer (SBF)")
            E.build_host()
            E.build_sbf()
        R["consumer"] = E.sh("consumer-id", [f"{E.AGAVE}/solana-keygen", "pubkey", os.path.join(E.W, "bin", "pqtlsn_sol_consumer-keypair.json")]).strip()
        R["consumer_pda"] = E.pda(R["consumer"], "string:consumer")
        R["policy_pda"] = E.pda(R["consumer"], "string:attested-policy")
        R["rpc"], R["genesis"], R["consumer_token"], R["payer_token"] = E.validator("e2e", E.RPC_PORT)
        R["mint"], R["builder"] = E.profile_of("e2e")["mint"], E.profile_of("e2e")["builder"]
        E.log(f"validator {R['rpc']} genesis {R['genesis']} program {R['program']} consumer {R['consumer']}")
        R["spki"] = re.search(r'"server_key_spki_sha256": *"([0-9a-f]{64})"', E.sh("probe", [E.bins()["pqtlsn"], "probe", "--json", f"{E.SERVER}:443"])).group(1)
        E.log("image: SEAT_VARIANT=test build (the genesis, program, RPC names and the test CA in the measured initrd)")
        E.build_image(R["genesis"])
        now = int(time.time())
        # The platform's certificates (in the quote) were issued a month ago; collateral is posted per case.
        R["quote_issued"] = now - 31 * DAY
        _, regs = E.td_registers(E.SHAPE, R["quote_issued"], "main")
        _, regs2 = E.td_registers(E.OTHER_SHAPE, R["quote_issued"], "other")
        # What a consumer pins (measurement version 3): the image, and the platform it runs on. The
        # other machine shape is another RTMR0: the same image on another platform.
        R["measurement"], R["measurement_other_shape"] = E.measured(regs), E.measured(regs2)
        R["registers"] = regs
        if R["measurement_other_shape"]["image"] != R["measurement"]["image"] or R["measurement_other_shape"]["platform"] == R["measurement"]["platform"]:
            raise RuntimeError(f"the other shape is not the same image on another platform: {R['measurement']} vs {R['measurement_other_shape']}")
        E.log(f"image sha256 {R['image_sha256']}; image {regs['image']}, platform {regs['platform']} (smp {E.SHAPE['smp']}); "
              f"other shape's platform {regs2['platform']}")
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
            keys = vm.keys(240)
            q = vm.event("quote", 120)
            seat = vm.event("seat", 120)
            s1.update(keys=keys, quote=q, seat=seat["seat"], expiry=seat["expiry_slot"])
            if E.measured(q) != R["measurement"]:
                raise RuntimeError(f"the quote's image and platform {E.measured(q)} are not the harness's {R['measurement']}")
            out = {"seat": seat["seat"], "measurement": E.measured(q), "jorts_pk": keys["jorts_pk"], "jorts_height": keys["jorts_height"], "refusals": {}}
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
            # The image's other deployment, which this host's input does not name: not run, and not
            # started again.
            b = vm.event("identity_exited", 60, identity="e2e-b/0")
            out.update(registration_signature=reg.get("signature"), tx=reg.get("tx"), attestation=att,
                       not_run={"why": b.get("why"), "action": b.get("action")})
            out["ok"] = bool(att and att["pk_is_seats"] and att["link_key_is_seats"] and E.measured(att) == R["measurement"] and att["measurement_version"] == 3
                             and all(any("attestation refused" in l for l in r["program_log"]) for r in out["refusals"].values())
                             and "names no identity" in b.get("why", "") and "not started again" in b.get("action", ""))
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
                pk = os.urandom(40).hex()
                # A seat of another release key naming the attested seat's link key, made by the host.
                other = re.search(r"^seat (\S+)", E.sh("other-seat", [E.bins()["hostile_seat"], "--profiles", os.path.join(E.W, "home", "profiles.toml"),
                                                                       "--profile", "e2e", "--keypair", E.kp("other-owner"), "--pk", pk,
                                                                       "--link-key-hash", s1["keys"]["link_key_keccak"], "--expiry", "1000000000"]),
                                  re.M).group(1)
                # The host replays the seat's quote for a seat of its own key: only the program decides.
                rc, out = E.sol("replay", "seat", "attest", "register", other, "--quote", qf, "--root", "test", "--endpoint", "127.0.0.1:1",
                                "--slot", str(s1["registered"]["slot"]), "--no-local-check", keypair="other-owner", check=False)
                why = program_data_lines(out)
                return {"other_seat": other, "exit": rc, "program_log": why, "attestation": E.check_attestation(other, {"jorts_pk": pk, "link_key_keccak": ""}),
                        "ok": rc != 0 and any("REPORTDATA" in l for l in why) and E.check_attestation(other, {"jorts_pk": pk, "link_key_keccak": ""}) is None}

            E.case("binding", binding)

        # --- The main path: a real session, released, accepted by measurement ----------------
        if on("main"):
            def main_case():
                E.consumer_init([R["measurement"]], "main")
                req, rc, st, receipt = E.session("main", seat1, E.HOST_PORT, next_nonce())
                out = {"request": req, "prover_exit": rc, "state": E.STATES.get(st, st)}
                rel = [e for e in s1["vm"].events() if e.get("ev") == "release_posted" and e.get("request") == req]
                out["release_signature"] = rel[-1]["signature"] if rel else None
                use = E.sol("use-main", "consumer", "use-attested", "--nonce", str(nonce[0]))
                out["consumer"] = use.strip().splitlines()[-1] if use.strip() else ""
                v = E.sh("verify-main", [E.bins()["pqtlsn"], "verify", receipt, "--pin", s1["keys"]["link_key_sha3"]])
                out["receipt_verified_pinned_to_link_key"] = s1["keys"]["link_key_sha3"]
                out["verify"] = v.strip()[:400]
                # `use-attested` settles and closes the request it takes: judged by the state the
                # session left, the account gone after (or still RELEASED/FULFILLED, not yet closed).
                after = E.request_state(req)
                out["state_after_use"] = E.STATES.get(after, after) if after is not None else "closed"
                out["ok"] = rc == 0 and out["release_signature"] is not None and st in (3, 4) and after in (None, 3, 4)
                return out

            E.case("main", main_case)

        # --- Another machine shape: the image on another platform, refused by the consumer -------
        if on("measurement"):
            def measurement():
                vm, _ = E.boot_seat("s2", shape=E.OTHER_SHAPE, port=E.HOST_PORT + 1)
                vms.append(vm)
                q = vm.event("quote", 240)
                seat = vm.event("seat", 60)["seat"]
                vm.event("registered", 180)
                req, rc, st, _ = E.session("other-shape", seat, E.HOST_PORT + 1, next_nonce())
                n_other = nonce[0]

                def use_other(tag, n):
                    rc, out = E.sol(tag, "consumer", "use-attested", "--nonce", str(n), check=False)
                    # The consumer's refusal: by the name `pqtlsn-sol` gives its code (`... (the example
                    # consumer <id>) failed: PLATFORM: ...`, code 14 = 10 + Refusal::Platform), or by
                    # the bare code where it names none (`error 14`, `custom program error: 0xe`).
                    named = re.search(r"\(the example consumer [^)]*\) failed: ([A-Z_]+):", out)
                    if named:
                        return rc, out, named.group(1)
                    code = re.search(r"(?:custom program error: (0x[0-9a-f]+))|(?:error (\d+))", out)
                    return rc, out, None if not code else f"Custom({int(code.group(1), 16) if code.group(1) else int(code.group(2))})"

                refused_by_platform = lambda why: why in ("PLATFORM", "Custom(14)")  # noqa: E731

                def set_policy(tag, ms):
                    E.sol(f"consumer-set-attested-{tag}", "consumer", "set-attested", "--root", "test", *E.policy_args(ms))

                rc2, use, code = use_other("use-other", n_other)
                # The host answers in another seat's place: a request names the first seat, and what
                # listens where the prover is sent is this VM (an attested seat too, with its own
                # keys). The prover holds the first seat's link key hash from its account and leaves
                # at the hello.
                req3, rc3, st3, _ = E.session("impostor", seat1, E.HOST_PORT + 1, next_nonce())
                plog = os.path.join(E.W, "logs", "prover-impostor.out")
                said = os.path.exists(plog) and "another link key than the seat" in open(plog, errors="replace").read()
                # A firmware roll, as the guide's procedure has it: the consumer's authority adds the
                # new platform beside the published one in one transaction (SetAttested) and the
                # answer it refused is taken; on disclosure day it drops it again, and a fresh answer
                # from the same seat is refused. The policy ends as it began.
                # Anyone else's SetAttested is refused (the prover's key is not the upgrade authority).
                rc_bad, _ = E.sol("consumer-set-attested-not-authority", "consumer", "set-attested", "--root", "test",
                                  *E.policy_args([R["measurement"], R["measurement_other_shape"]]), keypair="prover", check=False)
                set_policy("roll-add", [R["measurement"], R["measurement_other_shape"]])
                rc_add, use_add, _ = use_other("use-other-after-add", n_other)
                req4, rc4, _, _ = E.session("other-shape-2", seat, E.HOST_PORT + 1, next_nonce())
                set_policy("roll-drop", [R["measurement"]])
                rc_drop, use_drop, code_drop = use_other("use-other-after-drop", nonce[0])
                vm.stop()
                roll = {"not_authority_refused": rc_bad != 0, "added_then_used": rc_add == 0, "dropped_then_refused": rc_drop != 0 and refused_by_platform(code_drop),
                        "after_drop": code_drop or use_drop[-300:]}
                return {"roll": roll, "seat": seat, "measurement": E.measured(q), "request_state": E.STATES.get(E.request_state(req)), "consumer_exit": rc2,
                        "consumer_error": code or use[-400:],
                        "impostor": {"request": req3, "prover_exit": rc3, "state": E.STATES.get(st3, st3), "prover_names_the_link_key": said},
                        "ok": E.measured(q) == R["measurement_other_shape"] and rc2 != 0 and refused_by_platform(code) and rc3 != 0 and st3 not in (2, 3, 4) and said
                              and rc4 == 0 and roll["not_authority_refused"] and roll["added_then_used"] and roll["dropped_then_refused"]}

            E.case("measurement", measurement)

        # --- The end of a key (review A7): after its last endorsement the seat admits nothing, lets
        # the session in flight release, and stops; the image's supervisor closes its seat account
        # (nothing it served can still be released) and starts a successor: a fresh key, a fresh
        # quote, a new seat account, on the same port. The test platform gives this seat a budget of
        # one. The requests that name the old seat after its end are made while it still exists.
        if on("lastleaf"):
            def lastleaf():
                td, regs = E.td_registers(E.SHAPE, R["quote_issued"], "lastleaf")
                with open(td) as f:
                    j = json.load(f)
                j["endorsement_budget"] = 1
                with open(td, "w") as f:
                    json.dump(j, f)
                port = E.HOST_PORT + 4
                vm, _ = E.boot_seat("lastleaf", port=port, test_td=(td, regs))
                vms.append(vm)
                first = lambda e: e.get("generation") == 1  # noqa: E731
                seat = vm.event("seat", 240, first)["seat"]
                vm.event("registered", 180, first)
                req = E.consumer_ask("lastleaf", seat, next_nonce())
                # Asked now, served after the key's end: a consumer request and a better-paid pool
                # request (so a prover's round tries it first), both naming this seat.
                req2 = E.consumer_ask("lastleaf-after", seat, next_nonce())
                made = E.sol("lastleaf-stale", "--json", "request", "create", E.URL, "--pointer", E.POINTER, "--type", "number", "--pool", "--seat", seat,
                             "--prover-fee", "9000")
                stale = json.loads(made[made.index("{"):])["request"]
                req, rc, st, _ = E.session("lastleaf", seat, port, None, req=req)
                exited = vm.event("identity_exited", 240, first)
                closed = vm.event("seat_closed", 120, lambda e: e.get("seat") == seat)
                successor = vm.event("seat", 240, lambda e: e.get("generation") == 2)["seat"]
                vm.event("registered", 180, lambda e: e.get("generation") == 2)
                evs = [e for e in vm.events() if e.get("identity") == "e2e/0" and e.get("generation") == 1]
                names = [e.get("ev") for e in evs]
                sent = [i for i, e in enumerate(evs) if e.get("ev") == "release_posted" and e.get("request") == req]
                last = names.index("last_endorsement_signed") if "last_endorsement_signed" in names else None
                stopped = names.index("stopped") if "stopped" in names else None
                state = E.request_state(req)
                # The old seat's key and account are gone: a request naming it is not served (at its
                # port is the successor, whose link key is not the old seat's). Nothing is released.
                old_gone = E.account(seat) is None
                req2, rc2, st2, _ = E.session("lastleaf-after", seat, port, None, req=req2)
                # A prover's round with a request it cannot serve beside one it can: the pool request
                # naming the old seat, better paid (so tried first), and the consumer's naming the
                # successor. The first fails and is reported, the round goes on to the second and
                # answers it, and the bounded run exits 1 for the failure.
                fresh = E.consumer_ask("lastleaf-next", successor, next_nonce())
                # The prover names both seats (the old one at its old port, where its successor now
                # listens): a request listing no seat the prover reaches is passed over, not tried.
                profiles = E.prover_profiles("lastleaf-next", {"lastleaf-next": (successor, port), "lastleaf-old": (seat, port)})
                p = E.bg("prover-lastleaf-next", [E.bins()["sol"], "--profiles", profiles, "--profile", "e2e", "-y", "prover", "run", "--rounds", "1",
                                                  "--request", stale, "--request", fresh])
                rc3 = p.wait(timeout=600)
                plog = open(os.path.join(E.W, "logs", "prover-lastleaf-next.out"), errors="replace").read()
                st_stale, st_fresh = E.request_state(stale), E.request_state(fresh)
                vm.stop()
                round_goes_on = {"stale": stale, "fresh": fresh, "prover_exit": rc3, "stale_state": E.STATES.get(st_stale, st_stale),
                                 "fresh_state": E.STATES.get(st_fresh, st_fresh), "stale_failed_first": f"{stale}  FAILED" in plog
                                 and plog.index(f"{stale}  FAILED") < plog.find(f"{fresh}  answered")}
                return {"seat": seat, "request": req, "prover_exit": rc, "state": E.STATES.get(state, state), "events": names[-8:],
                        "release_sent_before_stopped": bool(sent) and stopped is not None and sent[0] < stopped,
                        "exited": {"why": exited.get("why"), "action": exited.get("action")}, "successor_seat": successor,
                        "old_seat_closed": {"tx": closed.get("tx"), "account_gone": old_gone},
                        "after": {"request": req2, "prover_exit": rc2, "state": E.STATES.get(st2, st2)}, "round_goes_on": round_goes_on,
                        "ok": rc == 0 and state in (3, 4) and last is not None and stopped is not None and last < stopped
                              and bool(sent) and sent[0] < stopped and "serves no more" in exited.get("why", "") and successor != seat and old_gone
                              and rc2 != 0 and st2 not in (3, 4)
                              and rc3 == 1 and st_stale == 0 and st_fresh in (3, 4) and round_goes_on["stale_failed_first"]}

            E.case("lastleaf", lastleaf)

        # --- Two identities in one TD (the image's two deployments, `e2e` on one port, `e2e-b` on
        # another): both register (one image and platform, two seats, two keys), both serve; then `e2e-b`
        # crashes (the test platform aborts its first process 30 s after it registered) and later
        # spends its key (a budget of one endorsement), and each time the supervisor starts a
        # successor with a fresh key and seat while `e2e` serves on, the same process throughout.
        # Needs `main` (the consumer).
        if on("twoseat"):
            def twoseat():
                td, regs = E.td_registers(E.SHAPE, R["quote_issued"], "twoseat")
                with open(td) as f:
                    j = json.load(f)
                j["endorsement_budget"] = {"e2e-b": 1}
                j["abort_after_s"] = {"e2e-b": 30}
                with open(td, "w") as f:
                    json.dump(j, f)
                pa, pb = E.HOST_PORT + 7, E.HOST_PORT + 8
                host = {"e2e": E.host_entry(f"127.0.0.1:{pa}"), "e2e-b": E.host_entry(f"127.0.0.1:{pb}")}
                vm, _ = E.boot_seat("twoseat", port=pa, port_b=pb, test_td=(td, regs), host=host)
                vms.append(vm)
                gen = lambda g: (lambda e: e.get("generation") == g)  # noqa: E731
                A, B = "e2e/0", "e2e-b/0"
                keys = {i: vm.keys(240, gen(1), identity=i) for i in (A, B)}
                seats = {i: vm.event("seat", 240, gen(1), identity=i)["seat"] for i in (A, B)}
                regd = {i: vm.event("registered", 240, gen(1), identity=i) for i in (A, B)}
                atts = {i: E.check_attestation(seats[i], keys[i]) for i in (A, B)}
                out = {"seats": seats, "measurements": {i: atts[i] and E.measured(atts[i]) for i in (A, B)},
                       "keys_are_each_seats_own": all(atts[i] and atts[i]["pk_is_seats"] and atts[i]["link_key_is_seats"] for i in (A, B))}
                # A serves while B's first process crashes (30 s after its registration) and its
                # successor starts (20 s later).
                t_a1 = time.time()
                a1, rc_a1, st_a1, _ = E.session("two-a1", seats[A], pa, next_nonce())
                crash = vm.event("identity_exited", 300, gen(1), identity=B)
                b2_seat = vm.event("seat", 300, gen(2), identity=B)["seat"]
                vm.event("registered", 240, gen(2), identity=B)
                out["a1"] = {"request": a1, "prover_exit": rc_a1, "state": E.STATES.get(st_a1, st_a1),
                             "session_s": round(time.time() - t_a1), "b_crashed_at_s": round(crash["t"] / 1000 - t_a1)}
                out["b_crash"] = {"why": crash.get("why"), "action": crash.get("action"), "successor_seat": b2_seat}
                # B's successor serves its one endorsement, spends its key and is succeeded at once.
                b2, rc_b2, st_b2, _ = E.session("two-b2", b2_seat, pb, next_nonce())
                spent = vm.event("identity_exited", 300, gen(2), identity=B)
                b3_seat = vm.event("seat", 300, gen(3), identity=B)["seat"]
                vm.event("registered", 240, gen(3), identity=B)
                # Read now: B's every generation has a budget of one, so after its session it too
                # ends and the supervisor's closer closes its seat and record.
                b3_att = E.check_attestation(b3_seat, vm.keys(5, gen(3), identity=B))
                out["b2"] = {"request": b2, "prover_exit": rc_b2, "state": E.STATES.get(st_b2, st_b2), "exit": {"why": spent.get("why"), "action": spent.get("action")},
                             "successor_seat": b3_seat}
                # A, still its first process, serves again; and B's third identity serves.
                a2, rc_a2, st_a2, _ = E.session("two-a2", seats[A], pa, next_nonce())
                b3, rc_b3, st_b3, _ = E.session("two-b3", b3_seat, pb, next_nonce())
                out["a2"] = {"request": a2, "prover_exit": rc_a2, "state": E.STATES.get(st_a2, st_a2)}
                out["b3"] = {"request": b3, "prover_exit": rc_b3, "state": E.STATES.get(st_b3, st_b3)}
                a_exits = [e for e in vm.events() if e.get("ev") == "identity_exited" and e.get("identity") == A]
                a_gens = sorted({e.get("generation") for e in vm.events() if e.get("identity") == A and e.get("generation") is not None})
                image = next((e for e in vm.events() if e.get("ev") == "image"), {})
                vm.stop()
                out.update(a_generations=a_gens, a_exits=len(a_exits), image={k: image.get(k) for k in ("deployments", "pool_sessions", "pool_mib", "mem_total_mib", "pool_fits")},
                           b3_measurement=b3_att and E.measured(b3_att))
                released = lambda rc, st: rc == 0 and st in (3, 4)  # noqa: E731
                out["ok"] = (out["keys_are_each_seats_own"] and all(m == R["measurement"] for m in out["measurements"].values()) and seats[A] != seats[B]
                             and released(rc_a1, st_a1) and "crashed (signal 6)" in crash.get("why", "") and b2_seat not in seats.values()
                             and released(rc_b2, st_b2) and "serves no more" in spent.get("why", "") and b3_seat not in (b2_seat, *seats.values())
                             and released(rc_a2, st_a2) and released(rc_b3, st_b3) and a_gens == [1] and not a_exits
                             and out["b3_measurement"] == R["measurement"])
                return out

            E.case("twoseat", twoseat)

        # --- Retiring a seat, as the guide's procedure has it: stop the instance (its keys go with its
        # memory), ExpireSeat and CloseSeat by the owner. The seat account is closed (all its rent to
        # the owner; a request records its serving seat's owner at Commit), its attestation record
        # with it (`CloseAttestation` in the same transaction); and an answer the seat gave before,
        # never taken, is still taken by the consumer afterwards: it is attested by the appraisal
        # its request copied at Commit, whatever became of the seat. Needs `main` (the consumer).
        if on("retire"):
            def retire():
                port = E.HOST_PORT + 6
                vm, _ = E.boot_seat("retire", port=port)
                vms.append(vm)
                keys = vm.keys(240)
                seat = vm.event("seat", 240)["seat"]
                vm.event("registered", 180)
                req, rc, st, _ = E.session("retire", seat, port, next_nonce())
                n = nonce[0]
                vm.stop()
                E.sol("expire-retire", "seat", "expire", seat, keypair="owner")
                E.sol("close-retire", "seat", "close", seat, keypair="owner")
                gone = E.account(seat) is None
                att = E.check_attestation(seat, keys)
                rc_use, use = E.sol("use-retired", "consumer", "use-attested", "--nonce", str(n), check=False)
                return {"seat": seat, "request": req, "prover_exit": rc, "state": E.STATES.get(st, st),
                        "consumer_after_retirement": use.strip().splitlines()[-1] if rc_use == 0 else use[-300:],
                        "seat_account_gone": gone, "attestation_closed": att is None,
                        "ok": rc == 0 and st in (3, 4) and gone and att is None and rc_use == 0}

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
                port = E.HOST_PORT + 5
                endpoint = f"127.0.0.1:{port}"
                host = {"e2e": E.host_entry(endpoint, owner=R["other-owner"])}
                vm, _ = E.boot_seat("outside", port=port, test_td=(td, regs), host=host)
                vms.append(vm)
                keys = vm.keys(240)
                seat = vm.event("seat", 240)
                hi = vm.event("host_input", 5)
                ask = vm.event("register_outside", 120)
                q = [e for e in vm.events() if e.get("ev") == "quote"][-1]
                qf = os.path.join(E.W, "outside-quote.bin")
                open(qf, "wb").write(bytes.fromhex(q["quote"]))
                # The operator's machine: the command the seat printed, with the owner's keypair.
                out = E.sol("register-outside", "seat", "attest", "register", "--create", "--expiry", str(seat["expiry_slot"]), "--slot", str(q["slot"]),
                            "--pk", keys["jorts_pk"], "--link-key-hash", keys["link_key_keccak"], "--quote", qf, "--endpoint", endpoint, "--root", "test",
                            keypair="other-owner")
                first = vm.event("registered", 120)
                att1 = E.check_attestation(seat["seat"], keys)
                renewed = vm.event("registered", 240, lambda e: "renewal" in e.get("by", ""))
                att2 = E.wait_for(lambda: (lambda a: a if a and a["quote_slot"] > att1["quote_slot"] else None)(E.check_attestation(seat["seat"], keys)),
                                  60, "the renewed attestation")
                vm.stop()
                return {"seat": seat["seat"], "owner_key_in_the_seat": hi.get("owner_key_in_the_seat"), "command_printed": ask.get("command", "")[:200],
                        "operator": out.strip().splitlines()[-1][:200], "first": {"by": first.get("by"), "quote_slot": att1 and att1["quote_slot"]},
                        "renewal": {"by": renewed.get("by"), "tx": renewed.get("tx"), "quote_slot": att2["quote_slot"],
                                    "valid_until": att2["valid_until"]},
                        "ok": hi.get("owner_key_in_the_seat") == "no" and "outside" in first.get("by", "") and bool(att1) and att1["pk_is_seats"]
                              and att2["quote_slot"] > att1["quote_slot"] and att2["valid_until"] >= att1["valid_until"]
                              and E.measured(att2) == R["measurement"]}

            E.case("outside", outside)

        # --- The image: what a host changes around it does not attest as the published image
        def not_the_published(name, expect_pcr12, **boot):
            def run():
                vm, _ = E.boot_seat(name, port=E.HOST_PORT + 2, **boot)
                vms.append(vm)
                out = {"published_measurement": R["measurement"]}
                try:
                    q = vm.event("quote", 240)
                    out["measurement"] = E.measured(q)
                except Exception as e:  # the test platform refused to quote: nothing attests at all
                    out["no_quote"] = str(e)[-300:]
                pcrs = vm.pcrs()
                out["pcrs"] = {k: pcrs.get(k) for k in (4, 9, 11, 12, 13)}
                out["pcr12_zero"] = pcrs.get(12) == "0" * 96
                vm.stop()
                # What the real firmware and systemd-stub measured: the host's addition is in PCR 12
                # (in a TD: RTMR2, part of the image), and the image, if there is a quote, is not the
                # published one.
                out["ok"] = (out.get("measurement") or {}).get("image") != R["measurement"]["image"] and (not expect_pcr12 or (12 in pcrs and not out["pcr12_zero"]))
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
                vm, _ = E.boot_seat("debug", port=E.HOST_PORT + 2, td_attributes="0100001000000000")
                vms.append(vm)
                seat = vm.event("seat", 240)["seat"]
                refused = vm.event("register_refused", 120)
                att = E.check_attestation(seat, vm.keys(5))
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

        if on("lie") and len(E.PROXIES) < 2:
            # Provider B lies and A and C do not: the seat refuses because its endpoints disagree.
            # With one provider there is nobody to disagree with; `collude` states what it trusts.
            R.setdefault("skipped", {})["lie"] = "one provider: nothing to disagree with (collude states what the seat trusts)"
            E.log(f"=== case lie: skipped ({R['skipped']['lie']})")
        elif on("lie"):
            def lie():
                # Provider B forges the commitment once the request is committed; A and C do not.
                # A read the endpoints disagree on fails as an outage does, and the seat's hold
                # outlasts a run of failed reads up to its backstop (an outage must not blind it):
                # it ends the session saying they disagree, having released nothing. The prover
                # waits for it that long; by then the release end has passed, so the prover
                # reopens the request (its bond back) with the silent seat struck from it.
                E.set_proxy(1, {"mode": "lie"})
                t = time.time()
                req, rc, st, _ = E.session("lie", seat1, E.HOST_PORT, next_nonce(), timeout=E.HOLD_WAIT_S + 300)
                E.set_proxy(1, {"mode": "honest"})
                forged = sum(1 for e in E.proxy_log(1, t) if e.get("forged"))
                attempt, struck = E.request_field(req, "ATTEMPT"), E.request_field(req, "STRUCK")
                r = no_release("lie", req, t)
                r.update(prover_exit=rc, forged_answers=forged, seat_ended=seat_end(s1["vm"], t), attempt=attempt, seat_struck=bool(struck & 1))
                r["ok"] = (r["nothing_released"] and forged > 0 and st == 0 and attempt >= 1 and struck & 1 == 1
                           and any("disagree" in (x["error"] or "") for x in r["seat_ended"]))
                return r

            E.case("lie", lie)

        INTERCEPT_S = 60
        HOLD_S = 15
        if on("mitm"):
            def mitm():
                # After the session, before the commitment lands, the host intercepts every provider
                # with a certificate under a CA the image does not pin: switched when the seat's
                # console shows the response phase ended, before the prover's commitment (its
                # uploads, then `Commit`, through its own provider) can have landed and been read. The
                # seat reads the request again to endorse: if that read fails too, nothing is
                # committed (OPEN); if not, the commitment lands and is never read (COMMITTED).
                # The prover reads and sends through its own provider (index 3), which holds each of its
                # transactions HOLD_S: its commitment lands well after the interception starts (on a
                # local validator the upload and `Commit` otherwise land within a second of the
                # response, before a console poll can switch anything).
                # The interception lasts INTERCEPT_S, then the host stops: an outage to the seat,
                # which holds its release through it (it is not blinded by one) and reads the real
                # chain again afterwards, where the prover's commitment is: it releases that, after
                # the interception, never during it.
                back = {}

                def flip():
                    for i in range(len(E.PROXIES)):
                        E.set_proxy(i, {"mode": "mitm"})
                    E.wait_for(lambda: any("tls_error" in e for i in range(len(E.PROXIES)) for e in E.proxy_log(i, t)), 120,
                               "the seat dialing a provider while intercepted")
                    time.sleep(INTERCEPT_S)
                    for i in range(len(E.PROXIES)):
                        E.set_proxy(i, {"mode": "honest"})
                    back["t"] = time.time()

                t = time.time()
                E.set_proxy(3, {"mode": "hold", "hold_s": HOLD_S})
                req, rc, st, _ = E.session("mitm", seat1, E.HOST_PORT, next_nonce(), after_response=flip, vm=s1["vm"],
                                           rpc=f"http://127.0.0.1:{E.PROVER_PROXY}")
                for i in E.all_proxies():
                    E.set_proxy(i, {"mode": "honest"})
                t_back = back.get("t", time.time())
                tls = sum(1 for i in range(len(E.PROXIES)) for e in E.proxy_log(i, t) if "tls_error" in e)
                r = no_release("mitm", req, t)
                # The seat payer's transactions on the request, by block time: none while intercepted.
                times = {s["signature"]: s.get("blockTime") for s in E.sigs_for(req)}
                during = [s for s in r["seat_payer_txs_on_request"] if times.get(s) is not None and times[s] < t_back - 2]
                r.update(prover_exit=rc, tls_failures=tls, seat_ended=seat_end(s1["vm"], t), intercepted_s=round(t_back - t),
                         released_while_intercepted=during, released_after=[s for s in r["seat_payer_txs_on_request"] if s not in during])
                # The seat reads chain time through its providers too, so its clock guard went stale
                # while they were intercepted and it refused every session: it serves again at its
                # next good reading (every 30 s). The next case starts after that, not inside it.
                if any(e.get("ev") == "clock_unread" and e.get("serving") == "no" and e["t"] / 1000 >= t for e in s1["vm"].events()):
                    back = s1["vm"].event("clock", 120, lambda e: e["t"] / 1000 >= t_back and e.get("serving") == "yes")
                    r["serving_again_after_s"] = round(back["t"] / 1000 - t_back)
                r["ok"] = tls > 0 and not during and rc == 0 and st in (3, 4) and bool(r["released_after"])
                return r

            E.case("mitm", mitm)

        if on("collude"):
            def collude():
                # The host owns every provider and runs its own validator (B) with the same program,
                # consumer, seat and request: the seat is shown a commitment that exists only on B.
                # B starts ahead of the real chain: the seat takes no account from a chain behind a
                # slot it has read (it has read the real chain's), so a host's fork must lead it.
                ahead = E.rpc("getSlot", [{"commitment": "confirmed"}])["result"] + 3000
                url_b, _, _, _ = E.validator("fork", E.FORK_RPC_PORT, warp_slot=ahead)
                E.consumer_init([R["measurement"]], "fork", profile="fork")
                E.sh("fork-seat", [E.bins()["hostile_seat"], "--profiles", os.path.join(E.W, "home", "profiles.toml"), "--profile", "fork",
                                   "--keypair", E.kp("owner"), "--pk", s1["keys"]["jorts_pk"], "--link-key-hash", s1["keys"]["link_key_keccak"],
                                   "--genesis", R["genesis"], "--expiry", str(s1["expiry"])])
                n = next_nonce()
                req = E.consumer_ask("collude", seat1, n)
                req_b = E.consumer_ask("collude-fork", seat1, n, profile="fork")
                if req_b != req:
                    raise RuntimeError(f"the fork's request {req_b} is not the real one's {req}")
                t = time.time()
                for i in E.all_proxies():
                    E.set_proxy(i, {"mode": "collude", "fork": url_b})
                # The colluding prover reads and sends through the host's provider (index 3): it
                # commits on B, which every provider shows the seat.
                profiles = E.prover_profiles("collude", {"collude": (seat1, E.HOST_PORT)}, rpc=f"http://127.0.0.1:{E.PROVER_PROXY}")
                p = E.bg("prover-collude", [E.bins()["sol"], "--profiles", profiles, "--profile", "e2e", "-y", "prover", "run", "--rounds", "1", "--request", req])
                rc = p.wait(timeout=600)
                for i in E.all_proxies():
                    E.set_proxy(i, {"mode": "honest"})
                fork_state = E.request_state(req, url_b)
                r = no_release("collude", req, t)
                rel = [e for e in s1["vm"].events() if e.get("ev") == "release_posted" and e.get("request") == req]
                r.update(prover_exit=rc, fork_state=E.STATES.get(fork_state, fork_state), seat_release_posted=[e.get("signature") for e in rel], fork_warped_to=ahead,
                         residual="the seat released for a commitment that exists only on the host's validator: with every pinned provider "
                                  "in the host's hands the seat sees the host's chain (no light client)")
                r["ok"] = r["nothing_released"] and fork_state in (3, 4) and bool(rel)
                E.validator_down("fork")
                return r

            E.case("collude", collude)

        if on("clock"):
            def clock():
                out = {}
                # Ahead by ten minutes: the certificates still verify, the guard refuses to serve.
                ahead = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + 600))
                vm, _ = E.boot_seat("s3", rtc=ahead, port=E.HOST_PORT + 2)
                vms.append(vm)
                ev = vm.event("clock", 300, lambda e: e.get("serving") == "no")
                seat = vm.event("seat", 120)["seat"]
                vm.event("registered", 180)
                t = time.time()
                req, rc, st, _ = E.session("clock", seat, E.HOST_PORT + 2, next_nonce())
                ended = seat_end(vm, t)
                vm.stop()
                out["ahead_600s"] = {"clock_event": ev, **no_release("clock", req, t), "prover_exit": rc, "seat_ended": ended}
                # Two days behind: the providers' certificates are not valid yet by the seat's clock,
                # so it cannot read the chain: nothing registers.
                behind = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 2 * DAY))
                vm2, _ = E.boot_seat("s4", rtc=behind, port=E.HOST_PORT + 3)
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
                keys = vm.keys(240)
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
        # Every step runs whatever the one before it raised: a run that fails leaves nothing behind.
        steps = [vm.stop for vm in vms] + [lambda i=i: E.stop(f"proxy-{i}") for i in E.all_proxies()]
        steps += [lambda: E.validator_down("fork"), lambda: E.validator_down("e2e")]
        for step in steps:
            try:
                step()
            except Exception as e:  # noqa: BLE001  recorded; the next step still runs
                R.setdefault("cleanup_errors", []).append(f"{type(e).__name__}: {e}"[-600:])
                E.log(f"cleanup: {type(e).__name__}: {e}")
        ok = "error" not in R and all(c.get("ok") for c in R["cases"].values())
        R["ok"] = ok
        with open(os.path.join(E.W, "report.json"), "w") as f:
            json.dump(R, f, indent=1)
        E.log(f"done: {'ALL PASS' if ok else 'FAILURES'}: " + ", ".join(f"{k} {'ok' if v.get('ok') else 'FAIL'}" for k, v in R["cases"].items()))
