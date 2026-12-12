//! Compute-unit probes: each instruction runs one primitive `n` times on its input, so the
//! difference between two `n` is the primitive's cost. Data: `op u8, n u16, input`.
#![cfg_attr(target_os = "solana", no_std)]

#[cfg(target_os = "solana")]
mod probe {
    use pinocchio::cpi::{Seed, Signer};
    use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult, Resize};
    use pinocchio_system::instructions::CreateAccount;
    use pqtlsn_sbf_crypto::{chacha20, hkdf, poly1305::Poly1305, record::RecordOpen};
    use pqtlsn_sol_extract::{Extractor, Query};
    use pqtlsn_sol_program::chain::{SolKeccak, SolSha};
    use pqtlsn_wire::records::RecordStream;

    pinocchio::no_allocator!();
    pinocchio::program_entrypoint!(process, 3);

    pub const CHACHA: u8 = 0;
    pub const POLY: u8 = 1;
    pub const AEAD: u8 = 2;
    pub const EXTRACT: u8 = 3;
    pub const MERKLE: u8 = 4;
    pub const HKDF: u8 = 5;
    pub const STREAM_RW: u8 = 6;
    /// SHA-256 (`sol_sha256`) of account 0's data, then P-256 ECDSA of that digest in software
    /// (`p256`): input `pk (x ‖ y, 64) ‖ sig (r ‖ s, 64)`; fails unless the signature verifies.
    pub const P256: u8 = 7;
    /// The SHA-256 of account 0's data alone.
    pub const SHA_ACCOUNT: u8 = 8;
    /// P-256 group operations (`p256`, projective): `n` doublings, `n` additions, `n` field
    /// multiplications, `n` scalar inversions, `n` scalar multiplications (of the generator).
    pub const P256_DOUBLE: u8 = 9;
    pub const P256_ADD: u8 = 10;
    pub const P256_FIELD_MUL: u8 = 11;
    pub const P256_SCALAR_INV: u8 = 12;
    pub const P256_SCALAR_MUL: u8 = 13;
    /// A 256 × 256 → 512-bit product in 32-bit limbs (u64 accumulators), no reduction: what a field
    /// multiplication written for SBF (which has 64-bit multiplies) costs before reduction.
    pub const MUL256_U32: u8 = 14;
    /// The same in 64-bit limbs with u128 products (what `p256`'s fiat-crypto field does).
    pub const MUL256_U64: u8 = 15;
    /// Not a cost probe: the largest account this program creates in one instruction. Accounts
    /// `[payer s w, target w, system]`; creates `target`, the PDA of `["probe", n (u16, LE)]`,
    /// owned by this program, of `n` bytes, by a `CreateAccount` it invokes and signs for.
    pub const CREATE: u8 = 16;
    /// Not a cost probe: the most an account of this program grows in one instruction. Accounts
    /// `[target w]` (this program's, funded beforehand); its data grows by `n` bytes.
    pub const GROW: u8 = 17;

    pub fn process(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let bad = || ProgramError::InvalidInstructionData;
        let op = *d.first().ok_or_else(bad)?;
        let n = u16::from_le_bytes([*d.get(1).ok_or_else(bad)?, *d.get(2).ok_or_else(bad)?]) as usize;
        let input = &d[3..];
        let mut sink = 0u8;
        match op {
            CHACHA => {
                let k = chacha20::Key::new(&[1; 32], &[2; 12]);
                let mut out = [0u8; 64];
                for i in 0..n {
                    chacha20::block(&k, i as u32, &mut out);
                    sink ^= out[0];
                }
            }
            POLY => {
                let mut p = Poly1305::new(&[3; 32]);
                for _ in 0..n {
                    p.update(&input[..64]);
                }
                sink ^= p.finish()[0];
            }
            AEAD => {
                let mut r = RecordOpen::begin(&[1; 32], &[2; 12], 0, &[23, 3, 3, 0, 0]);
                let mut out = [0u8; 64];
                for _ in 0..n {
                    let _ = r.update(&input[..64], &mut out);
                    sink ^= out[0];
                }
                sink ^= r.finish(&[0; 16]) as u8;
            }
            EXTRACT => {
                // input: query (196 B) then the response bytes, fed in 64-byte pieces `n` times over.
                let q = Query::decode(&input[..Query::SIZE]).map_err(|_| bad())?;
                let body = &input[Query::SIZE..];
                let mut x = Extractor::new();
                for _ in 0..n {
                    x = Extractor::new();
                    for c in body.chunks(64) {
                        let _ = x.feed(&q, c);
                    }
                }
                sink ^= x.finish(&q).map(|o| o.len).unwrap_or(1);
            }
            MERKLE => {
                let mut s = RecordStream::new();
                let len = (n * 64 + 16) as u16;
                let _ = s.begin(&SolKeccak, &[23, 3, 3, (len >> 8) as u8, len as u8], &[0; 16]);
                for _ in 0..n {
                    let _ = s.chunk(&SolKeccak, &input[..64]);
                }
                sink ^= s.records() as u8;
            }
            HKDF => {
                for _ in 0..n {
                    let (k, iv) = hkdf::traffic_key_iv::<_, 32>(&SolSha, &[4; 32]);
                    sink ^= k[0] ^ iv[0];
                }
            }
            STREAM_RW => {
                let mut buf = [0u8; RecordStream::BYTES];
                RecordStream::new().write(&mut buf);
                for _ in 0..n {
                    let s = RecordStream::read(&buf).ok_or_else(bad)?;
                    s.write(&mut buf);
                }
                sink ^= buf[0];
            }
            P256 | SHA_ACCOUNT => {
                use p256::ecdsa::signature::hazmat::PrehashVerifier;
                use pqtlsn_sbf_crypto::hkdf::Sha256 as _;
                let acct = a.first().ok_or_else(bad)?;
                let msg = acct.try_borrow()?;
                let mut sec1 = [4u8; 65];
                sec1[1..].copy_from_slice(input.get(..64).ok_or_else(bad)?);
                let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| bad())?;
                let sig = p256::ecdsa::Signature::from_slice(input.get(64..128).ok_or_else(bad)?).map_err(|_| bad())?;
                for _ in 0..n {
                    let digest = SolSha.hashv(&[&msg]);
                    if op == P256 {
                        vk.verify_prehash(&digest, &sig).map_err(|_| ProgramError::Custom(7))?;
                    }
                    sink ^= digest[0];
                }
            }
            P256_DOUBLE | P256_ADD | P256_FIELD_MUL | P256_SCALAR_INV | P256_SCALAR_MUL => {
                use p256::elliptic_curve::ff::PrimeField;
                use p256::elliptic_curve::group::{Curve as _, Group};
                use p256::elliptic_curve::point::AffineCoordinates;
                let g = p256::ProjectivePoint::GENERATOR;
                let mut p = g.double();
                let mut f = p256::FieldElement::from_u128(input.len() as u128 + 3);
                let mut s = p256::Scalar::from_u128(0x1234_5678_9abc_def0_0fed_cba9_8765_4321 ^ input.len() as u128);
                for _ in 0..n {
                    match op {
                        P256_DOUBLE => p = p.double(),
                        P256_ADD => p += g,
                        P256_FIELD_MUL => f = f * f + f,
                        P256_SCALAR_INV => s = s.invert().unwrap_or(s) + p256::Scalar::ONE,
                        _ => p = g * s + p,
                    }
                }
                sink ^= p.to_affine().x()[0] ^ f.to_repr()[0] ^ s.to_repr()[0];
            }
            MUL256_U32 => {
                let mut x = [0x9abc_def1u32 ^ input.len() as u32; 8];
                for _ in 0..n {
                    let mut t = [0u64; 16];
                    for i in 0..8 {
                        let mut carry = 0u64;
                        for j in 0..8 {
                            let v = u64::from(x[i]) * u64::from(x[j]) + (t[i + j] & 0xffff_ffff) + carry;
                            t[i + j] = v & 0xffff_ffff;
                            carry = v >> 32;
                        }
                        t[i + 8] = carry;
                    }
                    for i in 0..8 {
                        x[i] = (t[i] ^ t[i + 8]) as u32 | 1;
                    }
                }
                sink ^= x[0] as u8;
            }
            MUL256_U64 => {
                let mut x = [0x9abc_def1_2345_6789u64 ^ input.len() as u64; 4];
                for _ in 0..n {
                    let mut t = [0u64; 8];
                    for i in 0..4 {
                        let mut carry = 0u128;
                        for j in 0..4 {
                            let v = u128::from(x[i]) * u128::from(x[j]) + u128::from(t[i + j]) + carry;
                            t[i + j] = v as u64;
                            carry = v >> 64;
                        }
                        t[i + 4] = carry as u64;
                    }
                    for i in 0..4 {
                        x[i] = t[i] ^ t[i + 4] | 1;
                    }
                }
                sink ^= x[0] as u8;
            }
            CREATE => {
                let [payer, target, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
                let len = (n as u16).to_le_bytes();
                let (addr, bump) = Address::find_program_address(&[b"probe", &len], id);
                if target.address() != &addr {
                    return Err(ProgramError::InvalidSeeds);
                }
                let b = [bump];
                let seeds = [Seed::from(b"probe"), Seed::from(&len), Seed::from(&b)];
                CreateAccount::with_minimum_balance(payer, target, n as u64, id, None)?.invoke_signed(&[Signer::from(&seeds)])?;
            }
            GROW => {
                let [target] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
                target.resize(target.data_len() + n)?;
            }
            _ => return Err(bad()),
        }
        // Keeps the work observable to the optimiser; never taken for these inputs.
        if sink == 0xa5 && n == 0xffff {
            return Err(ProgramError::Custom(u32::from(sink)));
        }
        Ok(())
    }
}
