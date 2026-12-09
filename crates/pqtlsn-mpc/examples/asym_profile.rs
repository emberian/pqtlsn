//! Component timings of the asymmetric engine on the real handshake circuit, and the AND counts
//! and depths of the session's stages (measurement):
//! `cargo run --release -p pqtlsn-mpc --example asym_profile`

use pqtlsn_crypto::ot::hash::{hash, tweak};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::circuit::{Circuit, Gate};
use pqtlsn_mpc::quicksilver::{commit_ands, PBit, Prover, Verifier, MASK_BITS};
use pqtlsn_mpc::session::{handshake_stage, Config, Mode};
use pqtlsn_mpc::threehalves;
use std::time::Instant;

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

/// Circuit shape, hash rates, three-halves garbling and QuickSilver proving on the handshake stage.
fn components() {
    for group in [NamedGroup::MlKem1024, NamedGroup::X25519MlKem768] {
        let cfg = Config::new(group, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        let t = Instant::now();
        let st = handshake_stage(&cfg, &[1; 32]);
        let build = ms(t);
        let c = &st.circuit;
        let (xors, invs) = c.gates.iter().fold((0, 0), |(x, i), g| match g {
            Gate::Xor { .. } => (x + 1, i),
            Gate::Inv { .. } => (x, i + 1),
            Gate::And { .. } => (x, i),
        });
        let kept: Vec<u32> = st.keep.iter().filter_map(|b| if let pqtlsn_mpc::circuit::Bit::Wire(w) = b { Some(*w) } else { None }).collect();
        println!(
            "0x{:04x} handshake: wires {} gates {} (AND {} XOR {} INV {}) inputs {}; build {:.0} ms; circuit {:.1} MB; max live wires {}; AND depth {}",
            group.id(),
            c.wires,
            c.gates.len(),
            c.ands,
            xors,
            invs,
            c.inputs.len(),
            build,
            (c.gates.len() * std::mem::size_of::<Gate>()) as f64 / 1e6,
            max_live(c, &kept),
            c.and_depth()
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
            let h = pqtlsn_crypto::ot::rtccr::SlicedHash::new(prg.next_u128(), prg.next_u128());
            let mut l0 = vec![0u128; c.wires as usize];
            for (w, _) in &c.inputs {
                l0[*w as usize] = prg.next_u128();
            }
            let seed = prg.seed();
            let (g_ms, tables) = best(7, || threehalves::garble(c, &h, delta, &mut l0.clone(), 0, &mut Prg::new(&seed, 0)));
            let mut act: Vec<u128> = vec![0; c.wires as usize];
            let inputs: Vec<u8> = (0..c.inputs.len()).map(|_| u8::from(prg.next_bool())).collect();
            for ((w, _), x) in c.inputs.iter().zip(&inputs) {
                act[*w as usize] = l0[*w as usize] ^ if *x == 1 { delta } else { 0 };
            }
            let (e_ms, ()) = best(7, || threehalves::evaluate(c, &h, &mut act.clone(), &tables, 0));
            println!(
                "  {name}: three-halves garble {:.0} ms ({:.0} ns/AND), evaluate {:.0} ms ({:.0} ns/AND), tables {:.2} MB",
                g_ms,
                g_ms * 1e6 / c.ands as f64,
                e_ms,
                e_ms * 1e6 / c.ands as f64,
                threehalves::table_bytes(c.ands) as f64 / 1e6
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

/// AND counts and AND depths of the session's stages: the inputs to the rounds-versus-bytes trade
/// (a GMW evaluation takes one round per AND level).
fn and_depths() {
    use pqtlsn_mpc::session::{application_stage, request_stage};
    let cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
    let hs = handshake_stage(&cfg, &[1; 32]);
    let ap = application_stage(&cfg, &vec![0; 256]);
    let rq = request_stage(&cfg, &[0; 352], 0, &[0x41; 135], &[pqtlsn_tls::request::ByteClass::Printable; 135]);
    for (name, c) in [("handshake", &hs.circuit), ("application", &ap.circuit), ("request 134 B", &rq.circuit)] {
        println!("{name}: {} AND, AND depth {}", c.ands, c.and_depth());
    }
}

fn main() {
    components();
    and_depths();
}
