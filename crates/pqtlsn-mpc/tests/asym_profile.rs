//! Component timings of the asymmetric engine on the real handshake circuit (measurement only).
//! `cargo test --release -p pqtlsn-mpc --test asym_profile -- --ignored --nocapture`

use pqtlsn_crypto::ot::hash::{hash, tweak};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::circuit::{Circuit, Gate};
use pqtlsn_mpc::halfgates;
use pqtlsn_mpc::quicksilver::{commit_ands, PBit, Prover, Verifier, MASK_BITS};
use pqtlsn_mpc::session::{handshake_stage, Config, Mode};
use std::time::Instant;

use peak_alloc::PeakAlloc;

#[global_allocator]
static HEAP: PeakAlloc = PeakAlloc;

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

/// Best of `n` timings in ms (the machine is shared; the minimum is the uncontended cost).
fn best<T>(n: usize, mut f: impl FnMut() -> T) -> (f64, T) {
    let mut out = None;
    let mut m = f64::MAX;
    for _ in 0..n {
        let t = Instant::now();
        let r = f();
        m = m.min(ms(t));
        out = Some(r);
    }
    (m, out.unwrap())
}

/// The largest number of wires whose value is still needed at some point of the gate order.
fn max_live(c: &Circuit, outputs: &[u32]) -> usize {
    let n = c.wires as usize;
    let mut last = vec![0usize; n];
    for (i, g) in c.gates.iter().enumerate() {
        match *g {
            Gate::Xor { a, b, .. } | Gate::And { a, b, .. } => {
                last[a as usize] = i;
                last[b as usize] = i;
            }
            Gate::Inv { a, .. } => last[a as usize] = i,
        }
    }
    for o in outputs {
        last[*o as usize] = usize::MAX;
    }
    let mut born = vec![usize::MAX; n];
    for (w, _) in &c.inputs {
        born[*w as usize] = 0;
    }
    let mut delta = vec![0i64; c.gates.len() + 2];
    for (i, g) in c.gates.iter().enumerate() {
        let out = match *g {
            Gate::Xor { out, .. } | Gate::And { out, .. } | Gate::Inv { out, .. } => out,
        };
        born[out as usize] = i;
    }
    for w in 0..n {
        if born[w] == usize::MAX {
            continue;
        }
        delta[born[w]] += 1;
        let end = if last[w] == usize::MAX { c.gates.len() + 1 } else { last[w] + 1 };
        if end >= born[w] {
            delta[end.min(c.gates.len() + 1)] -= 1;
        }
    }
    let (mut cur, mut best) = (0i64, 0i64);
    for d in delta {
        cur += d;
        best = best.max(cur);
    }
    best as usize
}

#[test]
#[ignore = "measurement"]
fn components() {
    for group in [NamedGroup::MlKem1024, NamedGroup::X25519MlKem768] {
        let cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        let t = Instant::now();
        let st = handshake_stage(&cfg, &[1; 32], &vec![2; group.server_share_len()], &[3; 32]);
        let build = ms(t);
        let c = &st.circuit;
        let (xors, invs) = c.gates.iter().fold((0, 0), |(x, i), g| match g {
            Gate::Xor { .. } => (x + 1, i),
            Gate::Inv { .. } => (x, i + 1),
            Gate::And { .. } => (x, i),
        });
        let kept: Vec<u32> = st.keep.iter().filter_map(|b| if let pqtlsn_mpc::circuit::Bit::Wire(w) = b { Some(*w) } else { None }).collect();
        println!(
            "0x{:04x} handshake: wires {} gates {} (AND {} XOR {} INV {}) inputs {}; build {:.0} ms; circuit {:.1} MB; max live wires {}",
            group.id(),
            c.wires,
            c.gates.len(),
            c.ands,
            xors,
            invs,
            c.inputs.len(),
            build,
            (c.gates.len() * std::mem::size_of::<Gate>()) as f64 / 1e6,
            max_live(c, &kept)
        );
        let mut prg = Prg::from_os();
        // Hash rate.
        let n = 1_000_000u64;
        let t = Instant::now();
        let mut acc = 0u128;
        for i in 0..n {
            acc ^= hash(acc ^ u128::from(i), tweak(1, 0, i));
        }
        let hr = n as f64 / t.elapsed().as_secs_f64();
        println!("  ot::hash: {:.2} M hashes/s ({acc:x})", hr / 1e6);
        let gh = pqtlsn_crypto::ot::aes_hash::GarbleHash::new(5);
        let t = Instant::now();
        for i in 0..n {
            acc ^= gh.hash(acc ^ u128::from(i), i);
        }
        let ar = n as f64 / t.elapsed().as_secs_f64();
        let t = Instant::now();
        for i in 0..n / 4 {
            let h = gh.hash_n([acc, acc ^ 1, acc ^ 2, acc ^ 3], [i, i, i + 1, i + 1]);
            acc ^= h[0] ^ h[1] ^ h[2] ^ h[3];
        }
        let ar4 = n as f64 / t.elapsed().as_secs_f64();
        println!(
            "  aes_hash: {:.1} M hashes/s one at a time, {:.1} M/s four per call (hardware AES: {}) ({acc:x})",
            ar / 1e6,
            ar4 / 1e6,
            pqtlsn_crypto::ot::aes_hash::hardware_accelerated()
        );
        let t = Instant::now();
        let (cc, _) = c.compile_slots(&kept);
        println!("  compile_slots {:.0} ms: {} slots", ms(t), cc.wires);
        for (name, c) in [("wire-indexed", c), ("slot-compiled", &cc)] {
            let delta = prg.next_u128() | 1;
            let h = pqtlsn_crypto::ot::aes_hash::GarbleHash::new(prg.next_u128());
            let mut l0 = vec![0u128; c.wires as usize];
            for (w, _) in &c.inputs {
                l0[*w as usize] = prg.next_u128();
            }
            let (g_ms, tables) = best(7, || halfgates::garble(c, &h, delta, &mut l0.clone(), 0));
            let _ = halfgates::garble(c, &h, delta, &mut l0, 0);
            let mut act: Vec<u128> = vec![0; c.wires as usize];
            let inputs: Vec<u8> = (0..c.inputs.len()).map(|_| u8::from(prg.next_bool())).collect();
            for ((w, _), x) in c.inputs.iter().zip(&inputs) {
                act[*w as usize] = l0[*w as usize] ^ if *x == 1 { delta } else { 0 };
            }
            let (e_ms, ()) = best(7, || halfgates::evaluate(c, &h, &mut act.clone(), &tables, 0));
            println!(
                "  {name}: garble {:.0} ms ({:.0} ns/AND), evaluate {:.0} ms ({:.0} ns/AND), tables {:.1} MB",
                g_ms,
                g_ms * 1e6 / c.ands as f64,
                e_ms,
                e_ms * 1e6 / c.ands as f64,
                tables.len() as f64 * 16.0 / 1e6
            );
            let dz = prg.next_u128();
            let mk = |prg: &mut Prg, k: usize| -> (Vec<PBit>, Vec<u128>) {
                (0..k)
                    .map(|_| {
                        let b = u8::from(prg.next_bool());
                        let key = prg.next_u128();
                        (PBit { bit: b, mac: key ^ if b == 1 { dz } else { 0 } }, key)
                    })
                    .unzip()
            };
            let (pin, vin) = mk(&mut prg, c.inputs.len());
            let (pv, vv) = mk(&mut prg, c.ands);
            let (pm, vm) = mk(&mut prg, MASK_BITS);
            let bits: Vec<u8> = pin.iter().map(|p| p.bit).collect();
            let vb: Vec<u8> = pv.iter().map(|p| p.bit).collect();
            let (p1, d) = best(5, || {
                let mut d = Vec::new();
                let _ = commit_ands(c, &bits, &vb, &mut d);
                d
            });
            let chi = prg.next_u128();
            let (p2, (u, vv2, o)) = best(5, || {
                let mut p = Prover::new(chi);
                let _w = p.circuit(c, &pin, &pv);
                p.finish(&pm)
            });
            let (vt, ok) = best(5, || {
                let mut v = Verifier::new(dz, chi);
                let _k = v.circuit(c, &vin, &vv, &d);
                v.check(&vm, u, vv2, &o)
            });
            println!(
                "  {name}: prove pass 1 {:.0} ms, pass 2 {:.0} ms ({:.0} ns/AND); verify {:.0} ms ({:.0} ns/AND); ok {ok}",
                p1,
                p2,
                (p1 + p2) * 1e6 / c.ands as f64,
                vt,
                vt * 1e6 / c.ands as f64
            );
        }
    }
}

fn mb(x: f32) -> f64 {
    f64::from(x) / 1e6
}

/// Heap (current at the end, peak during) of each step of a two-party asymmetric run on the real
/// stages, both parties in this process: the sum over parties.
#[test]
#[ignore = "measurement"]
fn heap_by_step() {
    use pqtlsn_mpc::garble::Stage;
    use pqtlsn_mpc::gtp::{Gtp, PROVER};
    use pqtlsn_mpc::party::{all_ok, local_parties, run_all, AsParty, Party};
    use pqtlsn_mpc::session::{application_stage, open_stage, preprocessing_budget, request_stage, Engine};
    struct Two {
        party: Party,
        gtp: Gtp,
    }
    impl AsParty for Two {
        fn party(&mut self) -> &mut Party {
            &mut self.party
        }
    }
    let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    cfg.engine = Engine::Asymmetric;
    let step = |name: &str, t: Instant| {
        println!(
            "  {:<22} {:>8.0} ms  heap now {:>8.1} MB  peak {:>8.1} MB",
            name,
            ms(t),
            mb(HEAP.current_usage() as f32),
            mb(HEAP.peak_usage() as f32)
        );
        HEAP.reset_peak_usage();
    };
    HEAP.reset_peak_usage();
    let t = Instant::now();
    let (parties, _) = local_parties(2);
    let mut ps: Vec<Two> = parties
        .into_iter()
        .map(|mut party| {
            party.pre.delta |= u128::from(party.me() == PROVER);
            Two { party, gtp: Gtp::new() }
        })
        .collect();
    step("parties", t);
    let t = Instant::now();
    all_ok(run_all(&mut ps, |p| p.party.setup_ot())).unwrap();
    step("base OT + Ferret setup", t);
    let (abits, _) = preprocessing_budget(&cfg);
    let t = Instant::now();
    all_ok(run_all(&mut ps, |p| p.party.ensure_abits(abits))).unwrap();
    step(&format!("abits ({abits})"), t);
    let t = Instant::now();
    let hs = handshake_stage(&cfg, &[1; 32], &vec![2; 1568], &[3; 32]);
    step("build handshake", t);
    let run = |ps: &mut Vec<Two>, st: &Stage, inputs: &(dyn Fn(usize) -> Vec<u8> + Sync)| {
        all_ok(run_all(ps, |p| {
            let me = p.party.me();
            p.gtp.run_stage(&mut p.party, st, &inputs(me))
        }))
        .unwrap()
    };
    let t = Instant::now();
    let hs_in = [hs.circuit.inputs_of(0), hs.circuit.inputs_of(1)];
    let r = run(&mut ps, &hs, &|me| vec![1; hs_in[me]]);
    step("handshake stage", t);
    drop(hs);
    let (sec, master) = r[0].kept.split_at(512);
    let t = Instant::now();
    run(&mut ps, &open_stage(&cfg, "o", sec, b""), &|_| vec![]);
    step("open stage", t);
    let t = Instant::now();
    let ap = application_stage(&cfg, master, &[4; 32]);
    let ap_in = [ap.circuit.inputs_of(0), ap.circuit.inputs_of(1)];
    let a = run(&mut ps, &ap, &|me| vec![0; ap_in[me]]);
    drop(ap);
    step("application stage", t);
    let t = Instant::now();
    let inner = vec![0x41u8; 135];
    let rq = request_stage(&cfg, &a[0].kept, 0, &inner, &[pqtlsn_tls::request::ByteClass::Printable; 135]);
    let rq_in = [rq.circuit.inputs_of(0), rq.circuit.inputs_of(1)];
    run(&mut ps, &rq, &|me| vec![0; rq_in[me]]);
    drop(rq);
    step("request stage", t);
    let t = Instant::now();
    let v =
        run_all(&mut ps, |p| if p.party.me() == 0 { p.gtp.prover_prove(&mut p.party) } else { p.gtp.notary_reveal_and_verify(&mut p.party, true) });
    assert!(v.iter().all(|x| *x == Ok(true)));
    step("reveal and prove", t);
    drop(ps);
    step("dropped", Instant::now());
}

/// What garbling before the ClientHello would cost: the handshake stage with the transcript
/// hash as 256 input wires (it only exists after the ServerHello) instead of folded constants.
#[test]
#[ignore = "measurement"]
fn offline_handshake_cost() {
    use pqtlsn_crypto::field::Fe25519;
    use pqtlsn_crypto::tls13;
    use pqtlsn_mpc::circuit::{const_bytes, Bit, Builder};
    use pqtlsn_mpc::gadgets;
    for group in [NamedGroup::MlKem1024, NamedGroup::X25519MlKem768] {
        let cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        let folded = handshake_stage(&cfg, &[1; 32], &vec![2; group.server_share_len()], &[3; 32]).circuit.ands;
        let alg = cfg.suite.hash();
        let hl = alg.out_len();
        let mut b = Builder::new();
        let n = 2;
        let width = gadgets::decode_rounding_bits(n).unwrap_or(12);
        let w_in: Vec<Vec<Vec<Bit>>> = (0..n).map(|p| (0..256).map(|_| b.inputs(p, width)).collect()).collect();
        let u_in: Option<Vec<Vec<Bit>>> = group.has_x25519().then(|| (0..n).map(|p| b.inputs(p, 255)).collect());
        let hello = b.inputs(0, 8 * hl);
        let m = match gadgets::decode_rounding_bits(n) {
            Some(k) => gadgets::mlkem_decode_rounded(&mut b, &w_in, k),
            None => gadgets::mlkem_decode(&mut b, &w_in),
        };
        let mut g_in = m;
        g_in.extend(const_bytes(&[1; 32]));
        let mut ikm = gadgets::sha3_512_short(&mut b, &g_in)[..256].to_vec();
        if let Some(u) = u_in {
            let p = Fe25519::modulus();
            let mut acc = u[0].clone();
            for s in &u[1..] {
                acc = gadgets::add_mod(&mut b, &acc, s, &p);
            }
            acc.push(Bit::ZERO);
            ikm.extend(acc);
        }
        let salt = gadgets::hmac_key(&mut b, alg, &const_bytes(&tls13::early_derived(alg)));
        let hs = gadgets::hmac(&mut b, &salt, &ikm);
        let hs_key = gadgets::hmac_key(&mut b, alg, &hs);
        let label_with = |b: &mut Builder, label: &str| {
            // HkdfLabel = len (2) || len("tls13 " label) || "tls13 " label || len(ctx) || ctx, then 0x01.
            let full = format!("tls13 {label}");
            let mut pre = (hl as u16).to_be_bytes().to_vec();
            pre.push(full.len() as u8);
            pre.extend_from_slice(full.as_bytes());
            pre.push(hl as u8);
            let mut info = const_bytes(&pre);
            info.extend(hello.iter().copied());
            info.extend(const_bytes(&[1]));
            let mut out = gadgets::hmac(b, &hs_key, &info);
            out.truncate(8 * hl);
            out
        };
        let _c = label_with(&mut b, "c hs traffic");
        let _s = label_with(&mut b, "s hs traffic");
        let derived = gadgets::hkdf_expand_label(&mut b, &hs_key, "derived", &alg.hash(b""), hl);
        let d_key = gadgets::hmac_key(&mut b, alg, &derived);
        let _ms = gadgets::hmac(&mut b, &d_key, &const_bytes(&vec![0u8; hl]));
        let c = b.finish();
        println!(
            "0x{:04x}: handshake stage {} AND with the transcript hash folded, {} AND with it as 256 input wires (+{}, +{:.2}%)",
            group.id(),
            folded,
            c.ands,
            c.ands - folded,
            100.0 * (c.ands - folded) as f64 / folded as f64
        );
    }
}

/// AND counts and AND depths of the session's stages: the inputs to the rounds-versus-bytes trade
/// (a GMW evaluation takes one round per AND level).
#[test]
#[ignore = "measurement"]
fn and_depths() {
    use pqtlsn_mpc::session::{application_stage, request_stage};
    let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    let hs = handshake_stage(&cfg, &[1; 32], &vec![2; 1568], &[3; 32]);
    let ap = application_stage(&cfg, &vec![0; 256], &[4; 32]);
    let rq = request_stage(&cfg, &[0; 352], 0, &[0x41; 135], &[pqtlsn_tls::request::ByteClass::Printable; 135]);
    for (name, c) in [("handshake", &hs.circuit), ("application", &ap.circuit), ("request 134 B", &rq.circuit)] {
        println!("{name}: {} AND, AND depth {}", c.ands, c.and_depth());
    }
}
