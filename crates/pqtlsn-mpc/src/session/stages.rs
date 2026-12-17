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
/// master secret. The transcript hash through the `ServerHello` is every party's input
/// ([`transcript_input`], declared after the key shares; the differ bits are the one output), so
/// the stage depends only on `H(ek)` and is built, and under the asymmetric engine garbled, before
/// the `ClientHello` ([`SessionParty::garble_ahead`]).
#[must_use]
pub fn handshake_stage(cfg: &Config, ek_hash: &[u8; 32]) -> Stage {
    let n = cfg.computing();
    let alg = cfg.suite.hash();
    let hl = alg.out_len();
    let mut b = Builder::new();
    let width = gadgets::decode_rounding_bits(n).expect("Config::check refuses more than five computing parties");
    let w_in: Vec<Vec<Bits>> = (0..n).map(|p| (0..256).map(|_| b.inputs(p, width)).collect()).collect();
    let id = stage_id("handshake", &[&cfg.group.id().to_be_bytes(), &cfg.suite.id().to_be_bytes(), &[n as u8], ek_hash, AGREED]);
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
    //
    // X25519MLKEM768 with SHA-384: `handshake_x25519mlkem_sha384_n*_k*.prog`
    // (`PqTlsn.Circuit.Hybrid384.hybrid384_eval`), the hybrid schedule on SHA-384.
    let hybrid = cfg.group.has_x25519();
    let program = match (alg, hybrid) {
        (pqtlsn_crypto::kdf::HashAlg::Sha256, true) => crate::xorand::Program::hybrid(n, width),
        (pqtlsn_crypto::kdf::HashAlg::Sha256, false) => crate::xorand::Program::handshake(n, width),
        (pqtlsn_crypto::kdf::HashAlg::Sha384, false) => crate::xorand::Program::handshake384(n, width),
        (pqtlsn_crypto::kdf::HashAlg::Sha384, true) => crate::xorand::Program::hybrid384(n, width),
    }
    .expect("a handshake program is emitted for every group, suite and party count Config::check admits");
    let u_in: Vec<Bits> = if hybrid { (0..n).map(|p| b.inputs(p, 255)).collect() } else { Vec::new() };
    let (hello_hash, agree) = transcript_input(&mut b, n, hl);
    let mut x: Bits = w_in.into_iter().flatten().flatten().collect();
    x.extend(const_bytes(ek_hash));
    x.extend(hello_hash);
    x.extend(u_in.into_iter().flatten());
    let keep = program.prog().instantiate(&mut b, &x);
    Stage { id, circuit: b.finish(), carried: vec![], outputs: vec![agree_output(agree, n)], keep }
}

/// In the id of every stage that takes the transcript hash through [`transcript_input`]: the
/// prover's hash is compared too.
const AGREED: &[u8] = b"transcript/prover-and-seats";

/// A transcript hash of `len` bytes as circuit input, so that a stage can be built, and garbled,
/// before the hash exists (the handshake stage before the `ClientHello`). Every party inputs the
/// hash it computed itself; the stage computes with seat 1's bits, and the returned differ bits
/// compare the prover's with seat 1's and seat 1's with each further seat's, each by the
/// Lean-emitted `transcript_differ_h32` / `transcript_differ_h48`
/// (`PqTlsn.Circuit.Agree.differ_eval`: set exactly when the two inputs differ). [`agree_output`]
/// opens them to every party and [`check_agree`] refuses the stage unless every one is clear, so
/// neither a seat nor the prover can make the stage's secrets from another transcript than the
/// one every other party holds. Cost: `8 len - 1` AND gates per seat.
pub(crate) fn transcript_input(b: &mut Builder, n: usize, len: usize) -> (Bits, Vec<Bit>) {
    let program = match len {
        32 => crate::xorand::Program::TranscriptDifferH32,
        48 => crate::xorand::Program::TranscriptDifferH48,
        _ => unreachable!("no TLS 1.3 hash of {len} bytes"),
    };
    let differ = |b: &mut Builder, x: &[Bit], y: &[Bit]| {
        let mut io = x.to_vec();
        io.extend_from_slice(y);
        program.prog().instantiate(b, &io)
    };
    let prover = b.inputs(0, 8 * len);
    let first = b.inputs(1, 8 * len);
    let mut bits = differ(b, &prover, &first);
    for seat in 2..n {
        let other = b.inputs(seat, 8 * len);
        bits.extend(differ(b, &first, &other));
    }
    (first, bits)
}

/// The differ bits of [`transcript_input`], opened to every party.
pub(crate) fn agree_output(differ: Vec<Bit>, n: usize) -> Output {
    Output { bits: differ, to: everyone(n) }
}

/// This party's input bits for a transcript hash taken by [`transcript_input`]: every party
/// inputs the hash it holds.
#[must_use]
pub fn transcript_bits(hash: &[u8]) -> Vec<u8> {
    to_bits(hash)
}

/// Refuse a stage in which two parties input different transcript hashes (output `at`, the
/// differ bits of [`transcript_input`]), before any secret it keeps is used.
pub(super) fn check_agree(out: &crate::garble::StageResult, at: usize) -> Result<()> {
    match out.outputs.get(at).and_then(|o| o.as_deref()) {
        Some(bits) if !bits.is_empty() && bits.iter().all(|b| *b == 0) => Ok(()),
        _ => Err(MpcError::Cheat { check: Check::PublicInput, peer: None }),
    }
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
/// every party (output index `seats`; under deferred release followed there by
/// [`crate::quorum::pad_commitment`], under sealed release by
/// [`pqtlsn_wire::digest::masked_commitment`] of the seat's release). The transcript hash through the server `Finished` is every
/// party's input ([`transcript_input`]; the differ bits are output `seats + 1`), so the stage can
/// be built before the hash exists.
#[must_use]
pub fn application_stage(cfg: &Config, master: &[Handle]) -> Stage {
    let n = cfg.computing();
    let alg = cfg.suite.hash();
    let hl = alg.out_len();
    let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
    let mut b = Builder::new();
    let ms = b.carried(8 * hl);
    // The transcript hash through the server Finished: every party's first inputs.
    let (handshake_hash, agree) = transcript_input(&mut b, n, hl);
    // RFC 8446 §7.1/§7.3: SATS_0, the client write key and IV, and the commitments
    // Keccak-256("pqtlsn/sats" ‖ SATS_0) and Keccak-256("pqtlsn/cats" ‖ CATS_0)
    // ([`crate::quorum::sats_commitment`], [`crate::quorum::cats_commitment`]): the Lean-emitted
    // program `app_stage_sha256.prog` / `app_stage_sha384.prog`, proved to output
    // CATS_0 ‖ SATS_0 ‖ key ‖ iv ‖ both commitments (`PqTlsn.Circuit.AppStage.appStage_eval`,
    // `PqTlsn.Circuit.Stages384.app384_eval`). Kept: CATS_0 ‖ key ‖ iv ‖ SATS_0 (CATS_0 for a
    // client KeyUpdate, [`keyupdate::key_update_stage`]; keeping costs no gate).
    // `app_stage_sha256_k16.prog` is the same program with the 16-byte key of
    // `TLS_AES_128_GCM_SHA256` (the length is inside the HkdfLabel).
    let key_len = cfg.suite.aead().key_len();
    let program = match (alg, key_len) {
        (pqtlsn_crypto::kdf::HashAlg::Sha256, 32) => crate::xorand::Program::AppStageSha256,
        (pqtlsn_crypto::kdf::HashAlg::Sha256, 16) => crate::xorand::Program::AppStageSha256K16,
        (pqtlsn_crypto::kdf::HashAlg::Sha384, 32) => crate::xorand::Program::AppStageSha384,
        (alg, key_len) => unreachable!("no TLS 1.3 suite with {alg:?} and a {key_len}-byte key"),
    };
    let (secrets, keep) = {
        let (s, kv) = (8 * hl, 8 * (key_len + 12));
        let mut x = ms.clone();
        x.extend_from_slice(&handshake_hash);
        let out = program.prog().instantiate(&mut b, &x);
        let mut keep = out[..s].to_vec();
        keep.extend_from_slice(&out[2 * s..2 * s + kv]);
        // SATS_0 last: the response check derives the server key from it
        // (`crate::respcheck`); the session splits it off the client keys.
        keep.extend_from_slice(&out[s..2 * s]);
        let c = 2 * s + kv;
        let secrets = Secrets {
            sats: out[s..2 * s].to_vec(),
            cats: out[..s].to_vec(),
            sats_commitment: out[c..c + 256].to_vec(),
            cats_commitment: out[c + 256..].to_vec(),
        };
        (secrets, keep)
    };
    let mut outputs = release_secrets(&mut b, cfg, &secrets);
    outputs.push(agree_output(agree, n));
    let mut id_parts: Vec<&[u8]> = Vec::with_capacity(4);
    let suite_id = cfg.suite.id().to_be_bytes();
    let shape = [n as u8, seats as u8, t as u8];
    id_parts.push(&suite_id);
    id_parts.push(&shape);
    id_parts.push(AGREED);
    // The release circuit (`release_secrets`) in the id.
    id_parts.push(release_id_part(cfg));
    Stage { id: stage_id("application", &id_parts), circuit: b.finish(), carried: master.to_vec(), outputs, keep }
}

/// Bytes of the prover's inputs to the release ([`release_secrets`]): its pad on `SATS_0` (the hash
/// length), under deferred release a 32-byte salt for the pad commitment (none under sealed
/// release, which commits to the masked secret instead), then its pad on `CATS_0` (the hash
/// length).
#[must_use]
pub(crate) fn prover_release_len(cfg: &Config) -> usize {
    let salt = if cfg.release == pqtlsn_wire::table::Release::Deferred { 32 } else { 0 };
    2 * cfg.suite.hash().out_len() + salt
}

/// Bytes of a seat's inputs to the release ([`release_secrets`]): its coefficients of the two Shamir
/// polynomials, `t - 1` of the hash length each (none with one seat).
#[must_use]
pub(crate) fn seat_release_len(cfg: &Config) -> usize {
    2 * (cfg.mode.threshold() - 1) * cfg.suite.hash().out_len()
}

/// The part of a stage id that names the circuit [`release_secrets`] builds for `cfg`: one seat
/// (the masked secrets) or Shamir shares, with or without the pad commitment, or the masked
/// secret with its commitment (sealed release); every one releases `SATS_0` and `CATS_0`.
pub(crate) fn release_id_part(cfg: &Config) -> &'static [u8] {
    use pqtlsn_wire::table::Release;
    match (cfg.mode.seats() == 1, cfg.release) {
        (true, Release::Sealed) => b"sats+cats/sealed/masked-commit/one-seat-masked",
        (true, Release::Deferred) => b"sats+cats/deferred/pad-commit/one-seat-masked",
        (true, Release::Relayed) => b"sats+cats/one-seat-masked",
        (false, Release::Deferred | Release::Sealed) => b"sats+cats/deferred/pad-commit",
        (false, Release::Relayed) => b"sats+cats/shares",
    }
}

/// The application stage's two first traffic secrets and their commitments, as wires.
pub(crate) struct Secrets {
    pub(crate) sats: Vec<Bit>,
    pub(crate) cats: Vec<Bit>,
    pub(crate) sats_commitment: Vec<Bit>,
    pub(crate) cats_commitment: Vec<Bit>,
}

/// The release outputs of an application stage: `SATS_0 xor pad ‖ CATS_0 xor pad_c` (outputs
/// `0 .. seats`, each seat's to that seat alone, as Shamir shares of each with more than one
/// seat), and to every party the commitments to `SATS_0` and `CATS_0` (output `seats`). Declares,
/// in order, the prover's pad on `SATS_0` (and salt, under deferred release) and its pad on
/// `CATS_0`, and the seats' coefficient inputs of the two polynomials (none with one seat).
///
/// The two secrets are released alike, once the response is committed: `SATS_0` so that the
/// response can be read, `CATS_0` so that the prover can open its request records to a relying
/// party (`crate::receipt`). Neither is held by any party before then: a prover that held
/// `CATS_0` while the server answered could seal request records of its own under the session's
/// key, and one that held `SATS_0` could read the response before committing to it.
///
/// With one seat (every deferred session) its output is each secret xor its pad, the
/// Lean-emitted `release_masked_h32` / `release_masked_h48` (`PqTlsn.Circuit.Release.mask_eval`):
/// the masked `SATS_0` the seat signs and posts, then the masked `CATS_0`. With more, the outputs
/// are Shamir shares, the Lean-emitted `release_shares_h32` / `release_shares_h48`
/// (`PqTlsn.Circuit.Release.release_eval`): for each secret the polynomial with constant term the
/// masked secret and the seats' coefficients, zero above degree `t - 1`, at the points `1 ..= 16`.
///
/// Under deferred release the public output is followed by
/// `Keccak-256("pqtlsn/pad" || pad || salt)` (`pad_commit_h32` / `pad_commit_h48`,
/// `PqTlsn.Circuit.Release.padCommit_eval`), which the seats sign. The prover hands the pad and
/// the salt to the application with its response commitment, the application refuses them unless
/// they open this commitment, and only then can a seat's release land; the secret is the seats'
/// shares combined, xor the pad. So no coalition of seats holds `SATS_0` before the response is
/// fixed (a seat that did could seal records for an on-path party to inject), and a
/// reconstruction that fails the SATS commitment is the seats' doing, never a wrong pad.
///
/// Under sealed release (one seat) the public output is followed instead by
/// `Keccak-256("pqtlsn/masked" || masked)` of the seat's masked `SATS_0` wires (`masked_commit_h32`
/// / `masked_commit_h48`, `PqTlsn.Circuit.Release.maskedCommit_eval`), and the prover inputs no
/// salt: the prover never posts its pad, so nothing would ever open a pad commitment, and the
/// application checks the seat's release against this commitment. With the masked secret fixed by
/// it, a pad opens the SATS commitment against it only if it is the prover's own, so whoever the
/// prover hands its pad to checks it with no further commitment.
///
/// What an application posts and checks is the masked `SATS_0` alone; the masked `CATS_0` goes
/// from the seat to the prover only ([`crate::quorum`]).
pub(crate) fn release_secrets(b: &mut Builder, cfg: &Config, secrets: &Secrets) -> Vec<Output> {
    use crate::xorand::Program;
    let n = cfg.computing();
    let hl = cfg.suite.hash().out_len();
    let (seats, t) = (cfg.mode.seats(), cfg.mode.threshold());
    assert!(seats <= SHARE_POINTS, "Config::check refuses more than {SHARE_POINTS} seats");
    let pad = b.inputs(0, 8 * hl);
    let sealed = cfg.release == pqtlsn_wire::table::Release::Sealed;
    let pad_commit = (cfg.release == pqtlsn_wire::table::Release::Deferred).then(|| {
        let mut x = pad.clone();
        x.extend(b.inputs(0, 256));
        let program = if hl == 32 { Program::PadCommitH32 } else { Program::PadCommitH48 };
        program.prog().instantiate(b, &x)
    });
    let pad_c = b.inputs(0, 8 * hl);
    let mut public = secrets.sats_commitment.clone();
    public.extend_from_slice(&secrets.cats_commitment);
    public.extend(pad_commit.into_iter().flatten());
    if seats == 1 {
        let program = if hl == 32 { Program::ReleaseMaskedH32 } else { Program::ReleaseMaskedH48 };
        let masked = program.prog().instantiate(b, &[secrets.sats.as_slice(), &pad].concat());
        let masked_c = program.prog().instantiate(b, &[secrets.cats.as_slice(), &pad_c].concat());
        if sealed {
            let program = if hl == 32 { Program::MaskedCommitH32 } else { Program::MaskedCommitH48 };
            public.extend(program.prog().instantiate(b, &masked));
        }
        return vec![Output { bits: [masked, masked_c].concat(), to: vec![1] }, Output { bits: public, to: everyone(n) }];
    }
    let shares = |b: &mut Builder, secret: &[Bit], pad: &[Bit]| -> Vec<Bit> {
        let mut x = secret.to_vec();
        x.extend_from_slice(pad);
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
        program.prog().instantiate(b, &x)
    };
    let all_s = shares(b, &secrets.sats, &pad);
    let all_c = shares(b, &secrets.cats, &pad_c);
    // Output `j - 1` is seat `j`'s two shares, to seat `j` alone.
    let mut outputs: Vec<Output> = all_s
        .chunks(8 * hl)
        .zip(all_c.chunks(8 * hl))
        .take(seats)
        .enumerate()
        .map(|(j, (s, c))| Output { bits: [s, c].concat(), to: vec![j + 1] })
        .collect();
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
    let mut keep = r;
    keep.extend(s);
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
        keep,
    }
}

pub(super) fn fe1305_bits(v: &Fe1305) -> Vec<u8> {
    (0..130).map(|i| u8::from(v.bit(i))).collect()
}

/// The stages of one request record of the inner plaintext `inner` under `cfg.suite`, with
/// placeholder handles: for sizing the preprocessing. Under ChaCha20-Poly1305 the tag is the
/// checked one of [`crate::reqtag`].
pub(super) fn record_stages(cfg: &Config, seq: u64, inner: &[u8], classes: &[ByteClass]) -> Vec<Stage> {
    match crate::aesgcm::key_bits(cfg.suite) {
        None => {
            let mut v = vec![request_stage(cfg, &[0; 352], seq, inner, classes)];
            v.extend(crate::reqtag::sizing_stages(cfg.computing()));
            v
        }
        Some(k) => vec![
            crate::aesgcm::request_stage(cfg, &vec![0; k + 96], seq, inner, classes),
            crate::aesgcm::tag_stage(cfg, &[0; 256], seq, &tls13::record_aad(inner.len() + 16), &vec![0; inner.len()]),
        ],
    }
}

/// Whether a session made under `cfg` runs the response check ([`crate::respcheck`]): a
/// two-party deferred ChaCha20-Poly1305 or AES-128-GCM session whose configuration asks for it,
/// or a prepared one ([`BindAt::Message`]), which learns at its bind whether it does.
pub(crate) fn may_check_response(cfg: &Config) -> bool {
    cfg.release.deferred()
        && cfg.computing() == 2
        && matches!(cfg.suite, CipherSuite::ChaCha20Poly1305Sha256 | CipherSuite::Aes128GcmSha256)
        && (cfg.response_check != ResponseCheck::Off || cfg.bind == BindAt::Message)
}

/// Authenticated bits and AND triples a whole session consumes, with a margin: the exact gate
/// count depends slightly on the public constants folded into the circuits. [`Config::requests`]
/// request records of `max_request_len` bytes, at sequence numbers `0..requests`. A session that
/// may run the response check ([`may_check_response`]) includes it for a response of
/// [`pqtlsn_wire::records::EXPECTED_RESPONSE`] per request (T3: its material made before the server
/// answers); a response with more or longer records makes the rest on demand.
///
/// Counting builds every stage of the session (0.3 s for the ChaCha20 suite, 0.65 s for
/// X25519MLKEM768 with AES-256-GCM, mostly the handshake and application stages), so the stages
/// are built on worker threads, and the result is remembered per configuration for the life of
/// the process: a seat daemon pays it once per kind of session it serves.
#[must_use]
pub fn preprocessing_budget(cfg: &Config) -> (usize, usize) {
    static BUDGETS: std::sync::Mutex<Vec<(Config, (usize, usize))>> = std::sync::Mutex::new(Vec::new());
    /// Distinct configurations remembered; a daemon serves a handful, and a stream of odd ones
    /// (every hello names its own) only starts the list over.
    const REMEMBERED: usize = 64;
    // The application context is the one field that differs from session to session and no stage
    // reads; every other field of the configuration is part of the key.
    let key = Config { context: [0; 32], ..*cfg };
    if let Some((_, b)) = BUDGETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().find(|(c, _)| *c == key) {
        return *b;
    }
    let budget = count_budget(&key);
    let mut budgets = BUDGETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if budgets.len() >= REMEMBERED {
        budgets.clear();
    }
    if !budgets.iter().any(|(c, _)| *c == key) {
        budgets.push((key, budget));
    }
    budget
}

/// [`preprocessing_budget`], computed: each group of stages is built, counted and dropped on its
/// own worker thread.
fn count_budget(cfg: &Config) -> (usize, usize) {
    if cfg.engine == Engine::Resumption {
        return crate::resumption::preprocessing_budget(cfg);
    }
    let n = cfg.computing();
    let hl = cfg.suite.hash().out_len();
    let requests = usize::from(cfg.requests.max(1));
    // Each job yields stages to count and authenticated bits beyond them.
    type Job<'a> = Box<dyn Fn() -> (Vec<Stage>, usize) + Send + Sync + 'a>;
    let mut jobs: Vec<Job<'_>> = vec![
        Box::new(|| (vec![keygen_stage(cfg, &[0x5a; 32])], 0)),
        Box::new(|| (vec![handshake_stage(cfg, &[0x5a; 32])], 0)),
        Box::new(|| (vec![application_stage(cfg, &vec![0; 8 * hl])], 0)),
    ];
    for seq in 0..requests {
        jobs.push(Box::new(move || {
            (record_stages(cfg, seq as u64, &vec![0x5a; cfg.max_request_len + 1], &vec![ByteClass::Printable; cfg.max_request_len + 1]), 0)
        }));
    }
    // A key update: the KeyUpdate record (one keystream block), its tag, and the derivation.
    if cfg.request_split != RequestSplit::Joint {
        jobs.push(Box::new(|| {
            let ku = keyupdate::key_update_inner(false);
            let mut stages = record_stages(cfg, 1, &ku, &vec![ByteClass::Public; ku.len()]);
            stages.push(keyupdate::key_update_stage(cfg, &vec![0; 8 * hl]));
            let extra = if cfg.suite == CipherSuite::ChaCha20Poly1305Sha256 { 130 * 3 + crate::reqtag::commit_abits(n, 4) } else { 0 };
            (stages, extra)
        }));
    }
    if may_check_response(cfg) {
        jobs.push(Box::new(|| {
            let expected: Vec<usize> = pqtlsn_wire::records::EXPECTED_RESPONSE.repeat(requests);
            let (check, products) = crate::respcheck::sizing(cfg.suite, &expected);
            (check, 130 * products)
        }));
    }
    let asymmetric = cfg.engine == Engine::Asymmetric;
    let counted = pqtlsn_crypto::platform::each(jobs, |job| {
        let (stages, mut abits) = job();
        let mut triples = 0usize;
        for s in &stages {
            if asymmetric {
                abits += crate::gtp::abits_for(s);
            } else {
                triples += s.circuit.ands;
                abits += s.circuit.ands + s.circuit.inputs.len() - s.circuit.carried();
            }
        }
        (abits, triples)
    });
    let (mut abits, triples) = counted.into_iter().fold((0, 0), |(a, t), (da, dt)| (a + da, t + dt));
    if asymmetric {
        abits += crate::quicksilver::MASK_BITS;
    }
    if cfg.group.has_x25519() {
        abits += 255 * (4 * (n - 1) - 1);
    }
    if cfg.suite == CipherSuite::ChaCha20Poly1305Sha256 {
        let poly_blocks = 2 + (cfg.max_request_len + 1).div_ceil(16);
        abits += requests * (130 * (poly_blocks - 1) + crate::reqtag::commit_abits(n, poly_blocks));
    }
    let triples = if asymmetric { 0 } else { triples + triples / 50 + 512 };
    (abits + abits / 50 + 1024, triples)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A remembered budget is the computed one for the configuration asked about, in whatever
    /// order configurations come (the suite and the response check are in the key), and a
    /// different application context shares it.
    #[test]
    fn remembered_budgets_follow_the_configuration() {
        let base = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        let mut aes = base;
        aes.suite = CipherSuite::Aes128GcmSha256;
        let mut checked = base;
        checked.release = table::Release::Deferred;
        checked.response_check = ResponseCheck::TagsAndClose;
        let variants = [base, aes, checked];
        let computed: Vec<(usize, usize)> = variants.iter().map(count_budget).collect();
        assert!(computed[0] != computed[1] && computed[0] != computed[2]);
        for _ in 0..2 {
            for (v, want) in variants.iter().zip(&computed) {
                assert_eq!(preprocessing_budget(v), *want);
            }
        }
        let mut other = checked;
        other.context = [3; 32];
        assert_eq!(preprocessing_budget(&other), computed[2]);
    }
}
