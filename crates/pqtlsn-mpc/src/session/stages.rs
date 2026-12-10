//! The stages a session evaluates, built from the Lean-emitted programs and circuits: key
//! generation, handshake, the opened secrets, application keys, request records and tags, and
//! the preprocessing they need.

use super::*;

pub(crate) fn to_bits(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1)).collect()
}

pub(super) fn from_bits(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | ((b & 1) << i))).collect()
}

pub(crate) fn stage_id(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut all: Vec<&[u8]> = vec![b"pqtlsn/stage/", tag.as_bytes()];
    let lens: Vec<[u8; 8]> = parts.iter().map(|p| (p.len() as u64).to_le_bytes()).collect();
    for (p, l) in parts.iter().zip(&lens) {
        all.push(l);
        all.push(p);
    }
    sha3_256_parts(&all)
}

pub(super) fn everyone(n: usize) -> Vec<usize> {
    (0..n).collect()
}

/// Decode, G, HKDF-Extract and the handshake-phase Derive-Secrets. Opens nothing: keeps
/// `CHTS || SHTS` (opened by [`open_stage`] once every party holds the server flight) and the
/// master secret. The transcript hash through the `ServerHello` is the seats' input
/// ([`transcript_input`], declared after the key shares; with several seats their disagreement
/// flag is the one output), so the stage depends only on `H(ek)` and is built, and under the
/// asymmetric engine garbled, before the `ClientHello` ([`SessionParty::garble_ahead`]).
#[must_use]
pub fn handshake_stage(cfg: &Config, ek_hash: &[u8; 32]) -> Stage {
    if cfg.key_exchange == KeyExchange::SplitHybrid {
        return crate::split_hybrid::handshake_stage(cfg);
    }
    let n = cfg.computing();
    let alg = cfg.suite.hash();
    let hl = alg.out_len();
    let mut b = Builder::new();
    let width = gadgets::decode_rounding_bits(n).expect("Config::check refuses more than five computing parties");
    let w_in: Vec<Vec<Bits>> = (0..n).map(|p| (0..256).map(|_| b.inputs(p, width)).collect()).collect();
    let id = stage_id("handshake", &[&cfg.group.id().to_be_bytes(), &cfg.suite.id().to_be_bytes(), &[n as u8], ek_hash]);
    // ML-KEM groups with SHA-256: the Lean-emitted program `handshake_mlkem_sha256_n*_k*.prog`,
    // proved to output CHTS ‖ SHTS ‖ MS of RFC 8446 §7.1 on K = SHA3-512(m ‖ H(ek))[..32], where
    // m is the decode of the rounded shares (`PqTlsn.Circuit.Handshake.handshake_eval`, composed
    // with `PqTlsn.Circuit.Decode.decode_n*_k*` for the FIPS 203 bit). Its input layout is party
    // `p`'s bit `j` of coefficient `i` at `(256 p + i) width + j`, as `w_in` above.
    //
    // X25519MLKEM768 with SHA-256: `handshake_x25519mlkem_sha256_n*_k*.prog`, the same schedule
    // on `K ‖ le32(Σ u_p mod 2^255 - 19)` with the X25519 shares summed by the proved
    // `add_mod_p25519` (`PqTlsn.Circuit.Hybrid.hybrid_eval`); its X25519 inputs follow the
    // transcript hash, party `p`'s 255 bits at `255 p + j`.
    //
    // ML-KEM groups with SHA-384: `handshake_mlkem_sha384_n*_k*.prog`
    // (`PqTlsn.Circuit.Stages384.hs384_eval`), 48-byte transcript hash and secrets.
    let hybrid = cfg.group.has_x25519();
    let program = match (alg, hybrid) {
        (pqtlsn_crypto::kdf::HashAlg::Sha256, true) => crate::xorand::Program::hybrid(n, width),
        (pqtlsn_crypto::kdf::HashAlg::Sha256, false) => crate::xorand::Program::handshake(n, width),
        (pqtlsn_crypto::kdf::HashAlg::Sha384, false) => crate::xorand::Program::handshake384(n, width),
        (pqtlsn_crypto::kdf::HashAlg::Sha384, true) => None,
    };
    if let Some(program) = program {
        let u_in: Vec<Bits> = if hybrid { (0..n).map(|p| b.inputs(p, 255)).collect() } else { Vec::new() };
        let (hello_hash, agree) = transcript_input(&mut b, n, hl);
        let mut x: Bits = w_in.into_iter().flatten().flatten().collect();
        x.extend(const_bytes(ek_hash));
        x.extend(hello_hash);
        x.extend(u_in.into_iter().flatten());
        let keep = program.prog().instantiate(&mut b, &x);
        return Stage { id, circuit: b.finish(), carried: vec![], outputs: agree_output(agree, n), keep };
    }
    let u_in: Option<Vec<Bits>> = cfg.group.has_x25519().then(|| (0..n).map(|p| b.inputs(p, 255)).collect());
    let (hello_hash, agree) = transcript_input(&mut b, n, hl);
    // X25519MLKEM768 with SHA-384 has no emitted program yet: the same schedule from the proved
    // circuits (rounded decode, Keccak-f, SHA-512 compression, the mod-p adder) composed here.
    let mut g_in = gadgets::mlkem_decode_rounded(&mut b, &w_in, width);
    g_in.extend(const_bytes(ek_hash));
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
    let mut secrets = gadgets::hkdf_expand_label_bits(&mut b, &hs_key, "c hs traffic", &hello_hash, hl);
    secrets.extend(gadgets::hkdf_expand_label_bits(&mut b, &hs_key, "s hs traffic", &hello_hash, hl));
    let derived = gadgets::hkdf_expand_label(&mut b, &hs_key, "derived", &alg.hash(b""), hl);
    let d_key = gadgets::hmac_key(&mut b, alg, &derived);
    let ms = gadgets::hmac(&mut b, &d_key, &const_bytes(&vec![0u8; hl]));
    Stage { id, circuit: b.finish(), carried: vec![], outputs: agree_output(agree, n), keep: secrets.into_iter().chain(ms).collect() }
}

/// A transcript hash of `len` bytes as circuit input, so that a stage can be built, and garbled,
/// before the hash exists (the handshake stage before the `ClientHello`). The bits are seat 1's
/// input; the prover supplies none, so it cannot substitute another transcript. With several
/// seats every seat inputs the hash and the returned flag (opened to every party by
/// [`agree_output`]) is set unless all seats input the same bits; each party then refuses. Its
/// cost is `8 len` AND gates per seat beyond the first. A seat that inputs a wrong hash only makes the
/// derived secrets wrong (the server flight then fails to verify), which any seat can do by
/// aborting.
pub(crate) fn transcript_input(b: &mut Builder, n: usize, len: usize) -> (Bits, Option<Bit>) {
    let first = b.inputs(1, 8 * len);
    let mut differ: Option<Bit> = None;
    for seat in 2..n {
        let other = b.inputs(seat, 8 * len);
        for (x, y) in first.iter().zip(&other) {
            let d = b.xor(*x, *y);
            differ = Some(match differ {
                None => d,
                Some(acc) => {
                    let both = b.and(acc, d);
                    let either = b.xor(acc, d);
                    b.xor(either, both)
                }
            });
        }
    }
    (first, differ)
}

/// The seats-disagree flag of [`transcript_input`], opened to every party (none with one seat).
pub(crate) fn agree_output(differ: Option<Bit>, n: usize) -> Vec<Output> {
    differ.map(|d| Output { bits: vec![d], to: everyone(n) }).into_iter().collect()
}

/// This party's input bits for a transcript hash taken by [`transcript_input`]: the hash at every
/// seat, nothing at the prover.
#[must_use]
pub fn transcript_bits(me: usize, hash: &[u8]) -> Vec<u8> {
    if me == 0 {
        Vec::new()
    } else {
        to_bits(hash)
    }
}

/// Refuse a stage whose seats input different transcript hashes (output `at`, present with more
/// than one seat).
pub(super) fn check_agree(out: &crate::garble::StageResult, at: usize, n: usize) -> Result<()> {
    if n > 2 && out.outputs.get(at).and_then(|o| o.as_deref()) != Some(&[0]) {
        return Err(MpcError::Cheat { check: Check::PublicInput, peer: None });
    }
    Ok(())
}

/// The noise of key generation: for each of the `2 k 256` coefficients of `s || e`, every party's
/// XOR shares of four uniform bits and every seat's uniform mask `r_j`, to one `CBD_2` value in
/// additive shares modulo `q` ([`gadgets::cbd2_to_additive`]); the prover's share is its private
/// output, each seat's share is `-r_j` (and `-2` more at seat 1).
#[must_use]
pub fn keygen_stage(cfg: &Config, rho: &[u8; 32]) -> Stage {
    let n = cfg.computing();
    let coeffs = 2 * cfg.params().k * 256;
    let mut b = Builder::new();
    let mut out = Vec::with_capacity(12 * coeffs);
    for _ in 0..coeffs {
        let mut bits = Vec::with_capacity(n);
        let mut masks = Vec::with_capacity(n - 1);
        for p in 0..n {
            bits.push(<[Bit; 4]>::try_from(b.inputs(p, 4)).expect("four bits"));
            if p > 0 {
                masks.push(b.inputs(p, 12));
            }
        }
        out.extend(gadgets::cbd2_to_additive(&mut b, &bits, &masks));
    }
    Stage {
        id: stage_id("keygen-cbd2", &[&cfg.group.id().to_be_bytes(), &[n as u8], rho]),
        circuit: b.finish(),
        carried: vec![],
        outputs: vec![Output { bits: out, to: vec![0] }],
        keep: vec![],
    }
}

/// Open session secrets to every party: no gates.
#[must_use]
pub fn open_stage(cfg: &Config, tag: &str, handles: &[Handle], binding: &[u8]) -> Stage {
    let n = cfg.computing();
    let mut b = Builder::new();
    let bits = b.carried(handles.len());
    Stage {
        id: stage_id(tag, &[&[n as u8], binding]),
        circuit: b.finish(),
        carried: handles.to_vec(),
        outputs: vec![Output { bits, to: everyone(n) }],
        keep: vec![],
    }
}

/// From the master secret: the client write key and IV (kept), `SATS_0 xor pad` as Shamir
/// shares, one private output per seat, and [`crate::quorum::sats_commitment`] of `SATS_0` to
/// every party (output index `seats`; under chain-ordered release followed there by
/// [`crate::quorum::pad_commitment`]). The transcript hash through the server `Finished` is the
/// seats' input ([`transcript_input`]; with several seats their disagreement flag is output
/// `seats + 1`), so the stage can be built before the hash exists.
#[must_use]
pub fn application_stage(cfg: &Config, master: &[Handle]) -> Stage {
    let n = cfg.computing();
    let alg = cfg.suite.hash();
    let hl = alg.out_len();
    let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
    let mut b = Builder::new();
    let ms = b.carried(8 * hl);
    // The transcript hash through the server Finished: the seats' first inputs.
    let (handshake_hash, agree) = transcript_input(&mut b, n, hl);
    // RFC 8446 §7.1/§7.3: SATS_0, the client write key and IV, and the commitment
    // Keccak-256("pqtlsn/sats" ‖ SATS_0) ([`crate::quorum::sats_commitment`]): the Lean-emitted
    // program `app_stage_sha256.prog` / `app_stage_sha384.prog`, proved to output
    // CATS_0 ‖ SATS_0 ‖ key ‖ iv ‖ commitment (`PqTlsn.Circuit.AppStage.appStage_eval`,
    // `PqTlsn.Circuit.Stages384.app384_eval`). Kept: CATS_0 ‖ key ‖ iv ‖ SATS_0 (CATS_0 for a client
    // KeyUpdate, [`keyupdate::key_update_stage`]; keeping costs no gate).
    // `app_stage_sha256_k16.prog` is the same program with the 16-byte key of
    // `TLS_AES_128_GCM_SHA256` (the length is inside the HkdfLabel).
    let key_len = cfg.suite.aead().key_len();
    let program = match (alg, key_len) {
        (pqtlsn_crypto::kdf::HashAlg::Sha256, 32) => crate::xorand::Program::AppStageSha256,
        (pqtlsn_crypto::kdf::HashAlg::Sha256, 16) => crate::xorand::Program::AppStageSha256K16,
        (pqtlsn_crypto::kdf::HashAlg::Sha384, 32) => crate::xorand::Program::AppStageSha384,
        (alg, key_len) => unreachable!("no TLS 1.3 suite with {alg:?} and a {key_len}-byte key"),
    };
    let (sats, keep, commitment) = {
        let (s, kv) = (8 * hl, 8 * (key_len + 12));
        let mut x = ms.clone();
        x.extend_from_slice(&handshake_hash);
        let out = program.prog().instantiate(&mut b, &x);
        let mut keep = out[..s].to_vec();
        keep.extend_from_slice(&out[2 * s..2 * s + kv]);
        // SATS_0 last: a fact proved after the reveal derives the server key from it
        // (`crate::fact`); the session splits it off the client keys.
        keep.extend_from_slice(&out[s..2 * s]);
        (out[s..2 * s].to_vec(), keep, out[2 * s + kv..].to_vec())
    };
    let mut outputs = sats_release(&mut b, cfg, &sats, &commitment);
    outputs.extend(agree_output(agree, n));
    let mut id_parts: Vec<&[u8]> = Vec::with_capacity(3);
    let suite_id = cfg.suite.id().to_be_bytes();
    let shape = [n as u8, seats as u8, t as u8];
    id_parts.push(&suite_id);
    id_parts.push(&shape);
    // The release circuit (`sats_release`) in the id.
    let release = release_id_part(cfg);
    if !release.is_empty() {
        id_parts.push(release);
    }
    Stage { id: stage_id("application", &id_parts), circuit: b.finish(), carried: master.to_vec(), outputs, keep }
}

/// Bytes of the prover's inputs to the release ([`sats_release`]): its pad (the hash length),
/// and under chain-ordered release a 32-byte salt for the pad commitment.
#[must_use]
pub(crate) fn prover_release_len(cfg: &Config) -> usize {
    let salt = if cfg.release == crate::quorum::ReleaseOrder::ChainOrdered { 32 } else { 0 };
    cfg.suite.hash().out_len() + salt
}

/// The part of a stage id that names the circuit [`sats_release`] builds for `cfg`: one seat
/// (the masked secret) or Shamir shares, with or without the pad commitment.
pub(crate) fn release_id_part(cfg: &Config) -> &'static [u8] {
    match (cfg.mode.seats() == 1, cfg.release == crate::quorum::ReleaseOrder::ChainOrdered) {
        (true, true) => b"chain-ordered/pad-commit/one-seat-masked",
        (true, false) => b"one-seat-masked",
        (false, true) => b"chain-ordered/pad-commit",
        (false, false) => b"",
    }
}

/// The release outputs of an application stage: `SATS_0 xor pad` (outputs `0 .. seats`, each
/// seat's to that seat alone), and the commitment to `SATS_0` to every party (output `seats`).
/// Declares, in order, the prover's pad (and salt, under chain-ordered release) and the seats'
/// coefficient inputs (none with one seat).
///
/// With one seat (every session on the Solana path) its output is `SATS_0 xor pad` itself, the
/// Lean-emitted `release_masked_h32` / `release_masked_h48`
/// (`PqTlsn.Circuit.Release.mask_eval`): the masked secret the seat signs and posts. With more,
/// the outputs are Shamir shares, the Lean-emitted `release_shares_h32` / `release_shares_h48`
/// (`PqTlsn.Circuit.Release.release_eval`): the polynomial with constant term `SATS_0 xor pad`
/// and the seats' coefficients, zero above degree `t - 1`, at the points `1 ..= 16`.
///
/// Under chain-ordered release output `seats` is followed by
/// `Keccak-256("pqtlsn/pad" || pad || salt)` (`pad_commit_h32` / `pad_commit_h48`,
/// `PqTlsn.Circuit.Release.padCommit_eval`), which the seats sign. The prover posts the pad and the
/// salt with its response commitment, the Solana program refuses them unless they open this
/// commitment, and only then can a seat's release land; the secret is the seats' shares combined,
/// xor the pad. So no coalition of seats holds `SATS_0` before the response is fixed on-chain (a
/// seat that did could seal records for an on-path party to inject), and a reconstruction that
/// fails the SATS commitment is the seats' doing, never a wrong pad.
pub(crate) fn sats_release(b: &mut Builder, cfg: &Config, sats: &[Bit], commitment: &[Bit]) -> Vec<Output> {
    use crate::xorand::Program;
    let n = cfg.computing();
    let hl = cfg.suite.hash().out_len();
    let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
    assert!(seats <= SHARE_POINTS, "Config::check refuses more than {SHARE_POINTS} seats");
    let pad = b.inputs(0, 8 * hl);
    let chain = cfg.release == crate::quorum::ReleaseOrder::ChainOrdered;
    let pad_commit = chain.then(|| {
        let mut x = pad.clone();
        x.extend(b.inputs(0, 256));
        let program = if hl == 32 { Program::PadCommitH32 } else { Program::PadCommitH48 };
        program.prog().instantiate(b, &x)
    });
    let mut x = sats.to_vec();
    x.extend_from_slice(&pad);
    if seats == 1 {
        let program = if hl == 32 { Program::ReleaseMaskedH32 } else { Program::ReleaseMaskedH48 };
        let masked = program.prog().instantiate(b, &x);
        let mut public = commitment.to_vec();
        public.extend(pad_commit.into_iter().flatten());
        return vec![Output { bits: masked, to: vec![1] }, Output { bits: public, to: everyone(n) }];
    }
    // Every seat contributes to every coefficient: unknown unless all seats collude.
    for k in 1..SHARE_POINTS {
        if k < t {
            let mut c = b.inputs(1, 8 * hl);
            for s in 2..n {
                let more = b.inputs(s, 8 * hl);
                c = b.xor_many(&c, &more);
            }
            x.extend(c);
        } else {
            x.extend(core::iter::repeat_n(Bit::ZERO, 8 * hl));
        }
    }
    let program = if hl == 32 { Program::ReleaseSharesH32 } else { Program::ReleaseSharesH48 };
    let all = program.prog().instantiate(b, &x);
    // Output `j - 1` is seat `j`'s share, to seat `j` alone.
    let mut outputs: Vec<Output> =
        all.chunks(8 * hl).take(seats).enumerate().map(|(j, bits)| Output { bits: bits.to_vec(), to: vec![j + 1] }).collect();
    let mut public = commitment.to_vec();
    public.extend(pad_commit.into_iter().flatten());
    outputs.push(Output { bits: public, to: everyone(n) });
    outputs
}

/// The points the release program shares at (`PqTlsn.Circuit.Release.points`): seats `1 ..= 16`.
pub const SHARE_POINTS: usize = 16;

/// The plaintext bits of a request record: public bytes as constants, private bytes as the
/// prover's inputs, and the conjunction of every `Printable` private byte's class check
/// (`pqtlsn_tls::request`), which the record stages open to every party so that a seat refuses
/// a hole the prover filled with a line break.
pub(crate) fn request_plaintext(b: &mut Builder, inner: &[u8], classes: &[ByteClass]) -> (Bits, Option<Bit>) {
    let mut pt = Vec::with_capacity(8 * inner.len());
    let mut valid: Option<Bit> = None;
    for (byte, class) in inner.iter().zip(classes) {
        if class.is_private() {
            let x = b.inputs(0, 8);
            if *class == ByteClass::Printable {
                let ok = gadgets::printable_ascii(b, &x);
                valid = Some(match valid {
                    None => ok,
                    Some(v) => b.and(v, ok),
                });
            }
            pt.extend(x);
        } else {
            pt.extend(const_bytes(&[*byte]));
        }
    }
    (pt, valid)
}

/// ChaCha20 for one record: opens the ciphertext to everyone, gives the prover its additive
/// share of the Poly1305 `r`, keeps the Poly1305 `s`. `inner` is the TLS inner plaintext
/// (content and content type); bytes flagged in `private` are the prover's inputs, the rest are
/// public constants.
#[must_use]
pub fn request_stage(cfg: &Config, key_iv: &[Handle], seq: u64, inner: &[u8], classes: &[ByteClass]) -> Stage {
    let n = cfg.computing();
    let mut b = Builder::new();
    let key = b.carried(256);
    let iv = b.carried(96);
    let mut seq_pad = [0u8; 12];
    seq_pad[4..].copy_from_slice(&seq.to_be_bytes());
    let nonce = b.xor_many(&iv, &const_bytes(&seq_pad));
    let block0 = gadgets::chacha20_block(&mut b, &key, 0, &nonce);
    let clamp = const_bytes(&poly1305::clamp_r(&[0xff; 16]));
    let mut r: Bits = (0..128).map(|i| b.and(block0[i], clamp[i])).collect();
    r.extend([Bit::ZERO, Bit::ZERO]);
    let s = block0[128..256].to_vec();
    let mut ks = Vec::with_capacity(8 * inner.len());
    for j in 0..inner.len().div_ceil(64) {
        ks.extend(gadgets::chacha20_block(&mut b, &key, 1 + j as u32, &nonce));
    }
    let (pt, valid) = request_plaintext(&mut b, inner, classes);
    let ct = b.xor_many(&ks[..pt.len()], &pt);
    let p = Fe1305::modulus();
    let mut others = b.inputs(1, 130);
    for g in 2..n {
        let more = b.inputs(g, 130);
        others = gadgets::add_mod(&mut b, &others, &more, &p);
    }
    let r0 = gadgets::sub_mod(&mut b, &r, &others, &p);
    let public: Vec<u8> = inner.iter().zip(classes).map(|(v, c)| if c.is_private() { 0 } else { *v }).collect();
    let flags: Vec<u8> = classes.iter().map(|c| c.code()).collect();
    let mut outputs = vec![Output { bits: ct, to: everyone(n) }, Output { bits: r0, to: vec![0] }];
    if let Some(v) = valid {
        outputs.push(Output { bits: vec![v], to: everyone(n) });
    }
    Stage {
        id: stage_id("request", &[&[n as u8], &seq.to_be_bytes(), &public, &flags]),
        circuit: b.finish(),
        carried: key_iv.to_vec(),
        outputs,
        keep: s,
    }
}

/// The Poly1305 tag from every party's share of the accumulator and the kept `s`.
#[must_use]
pub fn tag_stage(cfg: &Config, s: &[Handle], seq: u64, ciphertext: &[u8]) -> Stage {
    let n = cfg.computing();
    let mut b = Builder::new();
    let s_bits = b.carried(128);
    let p = Fe1305::modulus();
    let mut acc = b.inputs(0, 130);
    for g in 1..n {
        let more = b.inputs(g, 130);
        acc = gadgets::add_mod(&mut b, &acc, &more, &p);
    }
    let tag = gadgets::add_2e128(&mut b, &acc[..128], &s_bits);
    Stage {
        id: stage_id("tag", &[&[n as u8], &seq.to_be_bytes(), ciphertext]),
        circuit: b.finish(),
        carried: s.to_vec(),
        outputs: vec![Output { bits: tag, to: everyone(n) }],
        keep: vec![],
    }
}

pub(super) fn fe1305_bits(v: &Fe1305) -> Vec<u8> {
    (0..130).map(|i| u8::from(v.bit(i))).collect()
}

/// The two gate-bearing stages of one request record of the inner plaintext `inner` under
/// `cfg.suite`, with placeholder handles: for sizing the preprocessing.
pub(super) fn record_stages(cfg: &Config, seq: u64, inner: &[u8], classes: &[ByteClass]) -> Vec<Stage> {
    match crate::aesgcm::key_bits(cfg.suite) {
        None => vec![request_stage(cfg, &[0; 352], seq, inner, classes), tag_stage(cfg, &[0; 128], seq, &[])],
        Some(k) => vec![
            crate::aesgcm::request_stage(cfg, &vec![0; k + 96], seq, inner, classes),
            crate::aesgcm::tag_stage(cfg, &[0; 256], seq, &tls13::record_aad(inner.len() + 16), &vec![0; inner.len()]),
        ],
    }
}

/// Authenticated bits and AND triples a whole session consumes, with a margin: the exact gate
/// count depends slightly on the public constants folded into the circuits.
#[must_use]
pub fn preprocessing_budget(cfg: &Config) -> (usize, usize) {
    if cfg.engine == Engine::Resumption {
        return crate::resumption::preprocessing_budget(cfg);
    }
    let n = cfg.computing();
    let hl = cfg.suite.hash().out_len();
    let mut stages = if crate::kschedule::applies(cfg) {
        vec![
            keygen_stage(cfg, &[0x5a; 32]),
            crate::kschedule::h1_stage(cfg, &[0x5a; 32]),
            crate::kschedule::h2_stage(cfg, &[0; 256]),
            crate::kschedule::ms_stage(cfg, &[0; 768]),
            crate::kschedule::a1_stage(cfg, &[0; 256]),
            crate::kschedule::a2_stage(cfg, &[0; 256]),
        ]
    } else {
        vec![keygen_stage(cfg, &[0x5a; 32]), handshake_stage(cfg, &[0x5a; 32]), application_stage(cfg, &vec![0; 8 * hl])]
    };
    stages.extend(record_stages(cfg, 0, &vec![0x5a; cfg.max_request_len + 1], &vec![ByteClass::Printable; cfg.max_request_len + 1]));
    let asymmetric = cfg.engine == Engine::Asymmetric;
    let (mut abits, mut triples) = (0usize, 0usize);
    for (i, s) in stages.iter().enumerate() {
        if i == 0 && (cfg.keygen != Keygen::Exact || cfg.key_exchange == KeyExchange::SplitHybrid) {
            continue;
        }
        if asymmetric {
            abits += crate::gtp::abits_for(s);
        } else {
            triples += s.circuit.ands;
            abits += s.circuit.ands + s.circuit.inputs.len() - s.circuit.carried();
        }
    }
    // A key update: the KeyUpdate record (one keystream block), its tag, and the derivation.
    if cfg.request_split != RequestSplit::Joint {
        let ku = keyupdate::key_update_inner(false);
        let mut more = record_stages(cfg, 1, &ku, &vec![ByteClass::Public; ku.len()]);
        more.push(keyupdate::key_update_stage(cfg, &vec![0; 8 * hl]));
        for s in &more {
            if asymmetric {
                abits += crate::gtp::abits_for(s);
            } else {
                triples += s.circuit.ands;
                abits += s.circuit.ands + s.circuit.inputs.len() - s.circuit.carried();
            }
        }
        if cfg.suite == CipherSuite::ChaCha20Poly1305Sha256 {
            abits += 130 * 3;
        }
    }
    if asymmetric {
        abits += crate::quicksilver::MASK_BITS;
    }
    if cfg.group.has_x25519() && cfg.key_exchange == KeyExchange::Shared {
        abits += 255 * (4 * (n - 1) - 1);
    }
    if cfg.suite == CipherSuite::ChaCha20Poly1305Sha256 {
        let poly_blocks = 2 + (cfg.max_request_len + 1).div_ceil(16);
        abits += 130 * (poly_blocks - 1);
    }
    let triples = if asymmetric { 0 } else { triples + triples / 50 + 512 };
    (abits + abits / 50 + 1024, triples)
}
