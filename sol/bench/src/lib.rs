//! Compute-unit probes: each instruction runs one primitive `n` times on its input, so the
//! difference between two `n` is the primitive's cost. Data: `op u8, n u16, input`.
#![cfg_attr(target_os = "solana", no_std)]

#[cfg(target_os = "solana")]
mod probe {
    use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
    use pqtlsn_sbf_crypto::{chacha20, hkdf, poly1305::Poly1305, record::RecordOpen};
    use pqtlsn_sol_extract::{Extractor, Query};
    use pqtlsn_sol_program::chain::{SolKeccak, SolSha};
    use pqtlsn_sol_wire::records::RecordStream;

    pinocchio::no_allocator!();
    pinocchio::program_entrypoint!(process, 1);

    pub const CHACHA: u8 = 0;
    pub const POLY: u8 = 1;
    pub const AEAD: u8 = 2;
    pub const EXTRACT: u8 = 3;
    pub const MERKLE: u8 = 4;
    pub const HKDF: u8 = 5;
    pub const STREAM_RW: u8 = 6;

    pub fn process(_id: &Address, _a: &mut [AccountView], d: &[u8]) -> ProgramResult {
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
                    let (k, iv) = hkdf::traffic_key_iv(&SolSha, &[4; 32]);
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
            _ => return Err(bad()),
        }
        // Keeps the work observable to the optimiser; never taken for these inputs.
        if sink == 0xa5 && n == 0xffff {
            return Err(ProgramError::Custom(u32::from(sink)));
        }
        Ok(())
    }
}
