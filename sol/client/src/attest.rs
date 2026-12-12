//! Attested seats (Intel TDX): the instructions that post Intel's collateral and register a seat's
//! quote, each with the secp256r1 precompile instruction that verifies its P-256 signatures. Each
//! transaction is one v1 transaction (as `crate::net::Chain::send` chooses, up to 4,096 B): the precompile
//! instruction first, then the program's. The precompile carries keys and low-S signatures and
//! points at messages inside the program instruction's data, so no message travels twice.
//! Layouts: `pqtlsn_sol_wire::attest`; the check: `pqtlsn-attest`.

use pqtlsn_attest::collateral as col;
use pqtlsn_attest::host::CollateralV3;
use pqtlsn_attest::precompile::{self, Sig};
use pqtlsn_attest::quote::Quote;
use pqtlsn_attest::x509::{Cert, Crl};
use pqtlsn_sol_seat::soltx::{AccountMeta, Address, Instruction};
use pqtlsn_sol_wire::attest as wa;

/// The instructions sysvar.
pub const INSTRUCTIONS_SYSVAR: Address = [
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0x7b, 0xd1, 0x66, 0x35, 0xda, 0xd4, 0x04, 0x55, 0xfd, 0xc2, 0xc0, 0xc1, 0x24, 0xc6, 0x8f, 0x21, 0x56, 0x75, 0xa5,
    0xdb, 0xba, 0xcb, 0x5f, 0x08, 0x00, 0x00, 0x00,
];

/// The precompile instruction for `sigs`, whose messages lie in instruction `program_ix`'s data
/// (`pqtlsn_attest::precompile::instruction_data`, which the main workspace's transaction path uses too).
fn precompile_ix(sigs: &[Sig], program_ix: u16) -> Instruction {
    precompile_ix_data(precompile::instruction_data(sigs, program_ix))
}

fn precompile_ix_data(data: Vec<u8>) -> Instruction {
    Instruction { program: wa::SECP256R1_PROGRAM, accounts: vec![], data }
}

/// Offset of `inner` in `outer` (a subslice of it).
fn offset_in(outer: &[u8], inner: &[u8]) -> usize {
    let off = inner.as_ptr() as usize - outer.as_ptr() as usize;
    assert!(off + inner.len() <= outer.len(), "a subslice");
    off
}

fn pda(program: &Address, seeds: &[&[u8]]) -> Address {
    crate::pda(seeds, program)
}

fn sha256(b: &[u8]) -> [u8; 32] {
    pqtlsn_attest::Sha256::hashv(&pqtlsn_attest::host::HostSha, &[b])
}

/// The held CA account of a CA with key `key`.
#[must_use]
pub fn ca_address(program: &Address, key: &[u8; 64]) -> Address {
    pda(program, &[wa::CA_SEED, &sha256(key)])
}

/// The held CRL account of issuer seed `issuer` ([`wa::ROOT_ISSUER`] or a CA account's address).
#[must_use]
pub fn crl_address(program: &Address, issuer: &[u8; 32]) -> Address {
    pda(program, &[wa::CRL_SEED, issuer])
}

#[must_use]
pub fn tcb_address(program: &Address, fmspc: &[u8; 6]) -> Address {
    pda(program, &[wa::TCB_SEED, fmspc])
}

#[must_use]
pub fn qe_address(program: &Address) -> Address {
    pda(program, &[wa::QE_SEED])
}

pub use pqtlsn_sol_seat::commit::attestation_address;

/// `CloseAttestation`: `[attestation w, seat, payer w]`, no signer: anyone closes the attestation
/// record of `seat` once the seat can never commit or release again (its account closed, or its
/// expiry passed), the record's rent to `payer`, which must be the record's
/// (`pqtlsn_sol_wire::attest::attestation::PAYER`).
#[must_use]
pub fn close_attestation(program: &Address, seat: &Address, payer: &Address) -> Instruction {
    Instruction {
        program: *program,
        accounts: vec![AccountMeta::writable(attestation_address(program, seat)), AccountMeta::readonly(*seat), AccountMeta::writable(*payer)],
        data: vec![wa::CLOSE_ATTESTATION],
    }
}

fn data(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut d = vec![tag];
    for p in parts {
        d.extend_from_slice(p);
    }
    d
}

/// `[precompile, POST_TDX_CA]` for an intermediate CA certificate under `root_key`.
pub fn post_ca(program: &Address, payer: &Address, cert_der: &[u8], root_key: &[u8; 64]) -> Result<Vec<Instruction>, pqtlsn_attest::Error> {
    let c = Cert::parse(cert_der)?;
    let d = data(wa::POST_TDX_CA, &[cert_der]);
    let tbs = offset_in(cert_der, c.tbs) + 1;
    Ok(vec![
        precompile_ix(&[Sig { key: *root_key, sig: c.sig, msg_off: tbs, msg_len: c.tbs.len() }], 1),
        Instruction {
            program: *program,
            accounts: vec![
                AccountMeta::writable_signer(*payer),
                AccountMeta::writable(ca_address(program, &c.key)),
                AccountMeta::readonly(crate::SYSTEM),
                AccountMeta::readonly(INSTRUCTIONS_SYSVAR),
            ],
            data: d,
        },
    ])
}

/// `[precompile, POST_TDX_CRL]`: the root's CRL (`issuer` `None`, signed by `issuer_key` the
/// root's) or the CRL of the held CA account `issuer`.
pub fn post_crl(
    program: &Address,
    payer: &Address,
    crl_der: &[u8],
    issuer: Option<&Address>,
    issuer_key: &[u8; 64],
) -> Result<Vec<Instruction>, pqtlsn_attest::Error> {
    let c = Crl::parse(crl_der)?;
    let seed: [u8; 32] = issuer.map_or(wa::ROOT_ISSUER, |a| *a);
    let tbs = offset_in(crl_der, c.tbs) + 1;
    Ok(vec![
        precompile_ix(&[Sig { key: *issuer_key, sig: c.sig, msg_off: tbs, msg_len: c.tbs.len() }], 1),
        Instruction {
            program: *program,
            accounts: vec![
                AccountMeta::writable_signer(*payer),
                AccountMeta::writable(crl_address(program, &seed)),
                AccountMeta::readonly(*issuer.unwrap_or(&INSTRUCTIONS_SYSVAR)),
                AccountMeta::readonly(crate::SYSTEM),
                AccountMeta::readonly(INSTRUCTIONS_SYSVAR),
            ],
            data: data(wa::POST_TDX_CRL, &[crl_der]),
        },
    ])
}

/// `[precompile, POST_TDX_TCB_INFO]` (with `fmspc`) or `[precompile, POST_TDX_QE_IDENTITY]`
/// (`fmspc` `None`): Intel's signed JSON under the held TCB Signing CA `signing` (key `key`).
pub fn post_json(
    program: &Address,
    payer: &Address,
    fmspc: Option<&[u8; 6]>,
    doc: &[u8],
    sig: &[u8; 64],
    signing: &Address,
    key: &[u8; 64],
) -> Vec<Instruction> {
    let (tag, acct, prefix): (u8, Address, &[u8]) = match fmspc {
        Some(f) => (wa::POST_TDX_TCB_INFO, tcb_address(program, f), f),
        None => (wa::POST_TDX_QE_IDENTITY, qe_address(program), &[]),
    };
    let d = data(tag, &[prefix, sig, doc]);
    let doc_off = 1 + prefix.len() + 64;
    vec![
        precompile_ix(&[Sig { key: *key, sig: *sig, msg_off: doc_off, msg_len: doc.len() }], 1),
        Instruction {
            program: *program,
            accounts: vec![
                AccountMeta::writable_signer(*payer),
                AccountMeta::writable(acct),
                AccountMeta::readonly(*signing),
                AccountMeta::readonly(crl_address(program, &wa::ROOT_ISSUER)),
                AccountMeta::readonly(crate::SYSTEM),
                AccountMeta::readonly(INSTRUCTIONS_SYSVAR),
            ],
            data: d,
        },
    ]
}

/// How one collateral item reaches the program.
pub enum Tx {
    /// One transaction: the precompile instruction and the post.
    One(Vec<Instruction>),
    /// A document too large for one transaction with the precompile: written into a buffer, then
    /// posted by `post` sent again and again until the buffer is gone (each call runs part of a
    /// software P-256 verification; `pqtlsn_sol_wire::attest::TDX_BUFFER_POST`).
    Buffered { buffer: Address, writes: Vec<Vec<Instruction>>, post: Vec<Instruction> },
}

/// One collateral item: what it posts, the held account it writes, and its transactions.
pub struct Item {
    pub label: &'static str,
    pub held: Address,
    pub tx: Tx,
}

/// Bytes of a document per buffer write: a v1 transaction of 4,096 B less the payer's signature,
/// the message's header, blockhash and limits, four keys and the write's own 41 bytes.
pub const BUFFER_CHUNK: usize = 3_700;

/// At most this many posts of one buffer: the software verification takes about 10M CU, some 9
/// transactions of 1.4M CU.
pub const MAX_BUFFERED_POSTS: usize = 24;

/// The buffer `poster` writes a document whose SHA-256 is `hash` into.
#[must_use]
pub fn buffer_address(program: &Address, poster: &Address, hash: &[u8; 32]) -> Address {
    pda(program, &[wa::BUFFER_SEED, poster.as_ref(), hash])
}

/// `TDX_BUFFER_CLOSE`: the poster closes a buffer it will not post (its rent back).
#[must_use]
pub fn buffer_close(program: &Address, poster: &Address, buffer: &Address) -> Instruction {
    Instruction {
        program: *program,
        accounts: vec![AccountMeta::writable_signer(*poster), AccountMeta::writable(*buffer)],
        data: vec![wa::TDX_BUFFER_CLOSE],
    }
}

/// The size of a v1 transaction of `ixs` paid by `payer` (signed by a stand-in: the bytes are the
/// same length).
fn v1_size(ixs: &[Instruction], payer: &Address) -> usize {
    crate::v1_size(ixs, payer)
}

/// The buffered form of a document item: `kind` (`buffer::KIND_*`), the document `body`, the
/// post's data after the kind and before `w` (`fmspc ‖ signature` for TCB info, the signature
/// for QE identity, nothing for a CRL), the signature (for `w`), and the post's accounts after
/// the buffer.
fn buffered(
    program: &Address,
    payer: &Address,
    kind: u8,
    body: &[u8],
    head: &[u8],
    sig: &[u8; 64],
    after: Vec<AccountMeta>,
) -> Result<Tx, pqtlsn_attest::Error> {
    let hash = sha256(body);
    let buffer = buffer_address(program, payer, &hash);
    let writes = body
        .chunks(BUFFER_CHUNK)
        .enumerate()
        .map(|(i, c)| {
            vec![Instruction {
                program: *program,
                accounts: vec![AccountMeta::writable_signer(*payer), AccountMeta::writable(buffer), AccountMeta::readonly(crate::SYSTEM)],
                data: data(wa::TDX_BUFFER_WRITE, &[&hash, &(body.len() as u32).to_le_bytes(), &((i * BUFFER_CHUNK) as u32).to_le_bytes(), c]),
            }]
        })
        .collect();
    let w = pqtlsn_attest::host::s_inverse(sig).ok_or(pqtlsn_attest::Error::Signature("s out of range"))?;
    let mut accounts = vec![AccountMeta::writable_signer(*payer), AccountMeta::writable(buffer)];
    accounts.extend(after);
    let post = vec![Instruction { program: *program, accounts, data: data(wa::TDX_BUFFER_POST, &[&[kind], head, &w]) }];
    Ok(Tx::Buffered { buffer, writes, post })
}

/// Every item of collateral `c`, in the order they must land: the PCK CA and TCB Signing
/// certificates, the root CRL, the PCK CA's CRL, the TCB info (of the FMSPC it names), the QE
/// identity. The PCK CA is the first certificate of `c`'s PCK CRL issuer chain, the TCB Signing CA
/// the first of its TCB info issuer chain; both are checked under `root_key` on-chain. A document
/// whose precompile transaction would exceed 4,096 B is buffered ([`Tx::Buffered`]).
pub fn collateral_items(program: &Address, payer: &Address, c: &CollateralV3, root_key: &[u8; 64]) -> Result<Vec<Item>, pqtlsn_attest::Error> {
    use wa::buffer as bf;
    let first = |chain: &str| -> Result<Vec<u8>, pqtlsn_attest::Error> {
        pqtlsn_attest::host::pem_certs(chain.as_bytes())?.into_iter().next().ok_or(pqtlsn_attest::Error::Malformed("issuer chain"))
    };
    let ca = first(&c.pck_crl_issuer_chain)?;
    let tcb = first(&c.tcb_info_issuer_chain)?;
    let (ca_key, tcb_key) = (Cert::parse(&ca)?.key, Cert::parse(&tcb)?.key);
    let fmspc = tcb_info_of(c)?.1;
    let (ca_acct, tcb_acct) = (ca_address(program, &ca_key), ca_address(program, &tcb_key));
    let (root_crl, pck_crl) = (crl_address(program, &wa::ROOT_ISSUER), crl_address(program, &ca_acct));
    let (tcb_held, qe_held) = (tcb_address(program, &fmspc), qe_address(program));
    let fits = |ixs: &[Instruction]| v1_size(ixs, payer) <= pqtlsn_sol_seat::soltx::V1_MAX;
    let r = |a: Address| AccountMeta::readonly(a);
    let w = |a: Address| AccountMeta::writable(a);
    let one_or = |ixs: Vec<Instruction>, alt: &dyn Fn() -> Result<Tx, pqtlsn_attest::Error>| -> Result<Tx, pqtlsn_attest::Error> {
        if fits(&ixs) {
            Ok(Tx::One(ixs))
        } else {
            alt()
        }
    };
    let root_crl_tx = one_or(post_crl(program, payer, &c.root_ca_crl, None, root_key)?, &|| {
        buffered(program, payer, bf::KIND_ROOT_CRL, &c.root_ca_crl, &[], &Crl::parse(&c.root_ca_crl)?.sig, vec![w(root_crl), r(crate::SYSTEM)])
    })?;
    let pck_crl_tx = one_or(post_crl(program, payer, &c.pck_crl, Some(&ca_acct), &ca_key)?, &|| {
        buffered(program, payer, bf::KIND_PCK_CRL, &c.pck_crl, &[], &Crl::parse(&c.pck_crl)?.sig, vec![w(pck_crl), r(ca_acct), r(crate::SYSTEM)])
    })?;
    let tcb_tx = one_or(post_json(program, payer, Some(&fmspc), c.tcb_info.as_bytes(), &c.tcb_info_signature, &tcb_acct, &tcb_key), &|| {
        let head = [&fmspc[..], &c.tcb_info_signature].concat();
        buffered(
            program,
            payer,
            bf::KIND_TCB_INFO,
            c.tcb_info.as_bytes(),
            &head,
            &c.tcb_info_signature,
            vec![w(tcb_held), r(tcb_acct), r(root_crl), r(crate::SYSTEM)],
        )
    })?;
    let qe_tx = one_or(post_json(program, payer, None, c.qe_identity.as_bytes(), &c.qe_identity_signature, &tcb_acct, &tcb_key), &|| {
        buffered(
            program,
            payer,
            bf::KIND_QE_IDENTITY,
            c.qe_identity.as_bytes(),
            &c.qe_identity_signature,
            &c.qe_identity_signature,
            vec![w(qe_held), r(tcb_acct), r(root_crl), r(crate::SYSTEM)],
        )
    })?;
    Ok(vec![
        Item { label: "PostTdxCa (PCK CA)", held: ca_acct, tx: Tx::One(post_ca(program, payer, &ca, root_key)?) },
        Item { label: "PostTdxCa (TCB Signing)", held: tcb_acct, tx: Tx::One(post_ca(program, payer, &tcb, root_key)?) },
        Item { label: "PostTdxCrl (root)", held: root_crl, tx: root_crl_tx },
        Item { label: "PostTdxCrl (PCK CA)", held: pck_crl, tx: pck_crl_tx },
        Item { label: "PostTdxTcbInfo", held: tcb_held, tx: tcb_tx },
        Item { label: "PostTdxQeIdentity", held: qe_held, tx: qe_tx },
    ])
}

/// `c`'s TCB info in the held layout, and its FMSPC.
fn tcb_info_of(c: &CollateralV3) -> Result<(Box<[u8; col::tcb_info::LEN]>, [u8; 6]), pqtlsn_attest::Error> {
    let mut b = Box::new([0u8; col::tcb_info::LEN]);
    col::parse_tcb_info(c.tcb_info.as_bytes(), &mut b)?;
    let f = col::TcbInfo::new(&b[..])?.fmspc();
    Ok((b, f))
}

/// [`post_plan`]'s answer: the items to send, in order, and the skipped ones with the reason.
pub type PostPlan = (Vec<Item>, Vec<(&'static str, String)>);

/// How old a held TCB info, QE identity or PCK CRL is let grow before a keeper posts Intel's
/// re-issue of the same verdict (`collateral keep`): three days. A registration takes collateral
/// at most `pqtlsn_attest::MAX_COLLATERAL_AGE_S` (7 days) old, and a seat registers every 12 hours,
/// so what a registration meets is at most three days and one keeper round old, and a keeper may
/// miss rounds for more than three days before registrations stop. A document that says something
/// the held one does not (a revocation, a TCB verdict) is posted at once, whatever the held one's
/// age ([`refresh_due`]).
pub const REFRESH_AGE_S: i64 = 3 * 86_400;

/// Whether a held document issued at `held_issued` (Unix time; a CRL's thisUpdate) is replaced at
/// `now` by a newer one of Intel's: when the newer one `changes` the verdict (a CRL revoking a
/// serial the held one does not, a TCB info or QE identity whose levels, statuses, advisories or
/// identity differ in anything but its dates), or when the held one is `refresh_age_s` old. With
/// `refresh_age_s` 0, whenever there is a newer one (`collateral post`).
#[must_use]
pub fn refresh_due(held_issued: i64, now: i64, changes: bool, refresh_age_s: i64) -> bool {
    changes || now.saturating_sub(held_issued) >= refresh_age_s
}

/// A held TCB info or QE identity body (the held layout, its first `len` bytes) with its issue and
/// next-update dates zeroed: what it says, for comparing two issues of it.
fn verdict(body: &[u8], len: usize, issue: usize, next_update: usize) -> Vec<u8> {
    let mut v = body[..body.len().min(len)].to_vec();
    for at in [issue, next_update] {
        if let Some(d) = v.get_mut(at..at + 8) {
            d.fill(0);
        }
    }
    v
}

/// What to post of `c` at Unix time `now` given what the program holds (`held(address)`: the
/// account's data if it exists): an item is posted only if its account is missing or what `c`
/// carries is newer (a CRL with a later thisUpdate; a TCB info or QE identity with a later issue
/// date and an evaluation number not lower), since the program refuses anything else, and of a
/// newer TCB info, QE identity or PCK CRL only when [`refresh_due`] at `refresh_age_s` (a keeper's
/// [`REFRESH_AGE_S`]; 0 posts every newer one). One exception, the program's own
/// (`pqtlsn_attest::collateral::replaces`): a held TCB info or QE identity whose signer (the TCB
/// Signing certificate recorded beside it) is revoked by the root CRL or has expired is replaced
/// by any valid document, so it is posted then whatever its date, number and age. The root CRL
/// consulted is the later of the held one and `c`'s, which is the one the program holds once the
/// items before have landed. Returns the items to send, in order, and the skipped ones with the
/// reason.
pub fn post_plan(
    program: &Address,
    payer: &Address,
    c: &CollateralV3,
    root_key: &[u8; 64],
    now: i64,
    refresh_age_s: i64,
    held: impl Fn(&Address) -> Option<Vec<u8>>,
) -> Result<PostPlan, pqtlsn_attest::Error> {
    let items = collateral_items(program, payer, c, root_key)?;
    // The root CRL the program will hold when the documents are posted.
    let held_root = held(&items[2].held);
    let held_root_der = held_root.as_deref().and_then(|d| {
        let n = usize::from(u16::from_le_bytes([*d.get(wa::crl::DER_LEN)?, *d.get(wa::crl::DER_LEN + 1)?]));
        d.get(wa::crl::DER..wa::crl::DER + n)
    });
    let new_root = Crl::parse(&c.root_ca_crl)?;
    let root_crl = match held_root_der.and_then(|d| Crl::parse(d).ok()) {
        Some(h) if h.this_update >= new_root.this_update => h,
        _ => new_root,
    };
    // Whether the signer recorded beside a held document (`record`) no longer counts.
    let signer_gone = |record: Option<&[u8]>| record.and_then(|r| col::Ca::new(r).ok()).is_some_and(|ca| ca.usable(now, &root_crl).is_err());
    let (tcb_new, _) = tcb_info_of(c)?;
    let mut qe_new = Box::new([0u8; col::qe_identity::LEN]);
    col::parse_qe_identity(c.qe_identity.as_bytes(), &mut qe_new)?;
    let (mut send, mut skip) = (Vec::new(), Vec::new());
    for (i, item) in items.into_iter().enumerate() {
        let why = match held(&item.held) {
            None => None,
            Some(d) => match i {
                0 | 1 => Some("held already (a CA is held once)".to_string()),
                2 | 3 => {
                    let new = Crl::parse(if i == 2 { &c.root_ca_crl } else { &c.pck_crl })?;
                    let n = d.get(wa::crl::DER_LEN..wa::crl::DER).map_or(0, |b| usize::from(u16::from_le_bytes([b[0], b[1]])));
                    let old = d.get(wa::crl::DER..wa::crl::DER + n).and_then(|b| Crl::parse(b).ok());
                    match old {
                        Some(o) if o.this_update >= new.this_update => Some(format!("held CRL is as new (thisUpdate {})", o.this_update)),
                        // The root CRL is not held to an age (Intel issues it about yearly; its
                        // nextUpdate bounds it): a newer one is posted.
                        Some(o)
                            if i == 3
                                && !refresh_due(o.this_update, now, new.serials().any(|s| !o.serials().any(|h| h == s)), refresh_age_s) =>
                        {
                            Some(format!("held CRL revokes the same and is {} h old (thisUpdate {})", (now - o.this_update) / 3600, o.this_update))
                        }
                        _ => None,
                    }
                }
                4 => match d.get(wa::tcb::BODY..).and_then(|b| col::TcbInfo::new(b).ok()) {
                    Some(o) if !col::TcbInfo::new(&tcb_new[..])?.supersedes(&o) && !signer_gone(d.get(wa::tcb::SIGNER..wa::tcb::BODY)) => {
                        Some(format!("held TCB info is as new (issued {}, evaluation {})", o.issue(), o.eval()))
                    }
                    Some(o)
                        if !signer_gone(d.get(wa::tcb::SIGNER..wa::tcb::BODY))
                            && !refresh_due(
                                o.issue(),
                                now,
                                verdict(o.0, col::tcb_info::LEN, col::tcb_info::ISSUE, col::tcb_info::NEXT_UPDATE)
                                    != verdict(&tcb_new[..], col::tcb_info::LEN, col::tcb_info::ISSUE, col::tcb_info::NEXT_UPDATE),
                                refresh_age_s,
                            ) =>
                    {
                        Some(format!("held TCB info says the same and is {} h old (issued {})", (now - o.issue()) / 3600, o.issue()))
                    }
                    _ => None,
                },
                _ => match d.get(wa::qe::BODY..).and_then(|b| col::QeIdentity::new(b).ok()) {
                    Some(o) if !col::QeIdentity::new(&qe_new[..])?.supersedes(&o) && !signer_gone(d.get(wa::qe::SIGNER..wa::qe::BODY)) => {
                        Some(format!("held QE identity is as new (issued {}, evaluation {})", o.issue(), o.eval()))
                    }
                    Some(o)
                        if !signer_gone(d.get(wa::qe::SIGNER..wa::qe::BODY))
                            && !refresh_due(
                                o.issue(),
                                now,
                                verdict(o.0, col::qe_identity::LEN, col::qe_identity::ISSUE, col::qe_identity::NEXT_UPDATE)
                                    != verdict(&qe_new[..], col::qe_identity::LEN, col::qe_identity::ISSUE, col::qe_identity::NEXT_UPDATE),
                                refresh_age_s,
                            ) =>
                    {
                        Some(format!("held QE identity says the same and is {} h old (issued {})", (now - o.issue()) / 3600, o.issue()))
                    }
                    _ => None,
                },
            },
        };
        match why {
            Some(w) => skip.push((item.label, w)),
            None => send.push(item),
        }
    }
    Ok((send, skip))
}

/// Whether collateral `c` is for the platform of the full quote `quote`: its PCK CRL's issuer is
/// the quote's PCK CA (by key) and its TCB info names the quote's FMSPC.
pub fn collateral_is_for(quote: &[u8], c: &CollateralV3, root_key: &[u8; 64]) -> Result<(), pqtlsn_attest::Error> {
    let q = Quote::parse(quote)?;
    let (leaf, ca) = pqtlsn_attest::host::pck_chain(&q, root_key)?;
    let fmspc =
        pqtlsn_attest::x509::SgxExtension::from_extensions(Cert::parse(&leaf)?.extensions.ok_or(pqtlsn_attest::Error::Malformed("PCK extensions"))?)?
            .fmspc;
    let crl_ca = pqtlsn_attest::host::pem_certs(c.pck_crl_issuer_chain.as_bytes())?
        .into_iter()
        .next()
        .ok_or(pqtlsn_attest::Error::Malformed("issuer chain"))?;
    if Cert::parse(&crl_ca)?.key != Cert::parse(&ca)?.key || tcb_info_of(c)?.1 != fmspc {
        return Err(pqtlsn_attest::Error::Mismatch("the collateral is not for the quote's PCK CA and FMSPC"));
    }
    Ok(())
}

/// The one transaction of each collateral item of a full quote `quote` ([`collateral_items`],
/// [`collateral_is_for`]); an item that needs a buffer is refused here.
pub fn post_collateral(
    program: &Address,
    payer: &Address,
    quote: &[u8],
    c: &CollateralV3,
    root_key: &[u8; 64],
) -> Result<Vec<Vec<Instruction>>, pqtlsn_attest::Error> {
    collateral_is_for(quote, c, root_key)?;
    collateral_items(program, payer, c, root_key)?
        .into_iter()
        .map(|i| match i.tx {
            Tx::One(ixs) => Ok(ixs),
            Tx::Buffered { .. } => Err(pqtlsn_attest::Error::Malformed("a buffered item takes several transactions: use collateral_items")),
        })
        .collect()
}

/// `[precompile, REGISTER_ATTESTED_SEAT]`: `signer` registers the full quote `quote` for `seat`,
/// with its link key's hash, an endpoint hint (at most 64 bytes) and `slot`, the slot whose hash
/// the quote's `REPORTDATA` binds (the `SlotHashes` sysvar must still hold it when the transaction
/// lands: 512 slots, about 3.4 minutes).
///
/// `signer` is the seat's owner for a first registration (of a seat that never rotated and never
/// released), and for a renewal that changes the endpoint hint. Any other renewal, fresh evidence
/// of the TD the record names with an appraisal no worse, may be signed by anyone: `signer` is
/// then just the fee payer, so a seat renews itself with a key that holds no authority. Nobody
/// registers evidence of another TD for a seat that has a record.
///
/// The data of both instructions is `pqtlsn_attest::host::registration`'s, which the seat's own
/// transaction path in the main workspace builds too.
#[allow(clippy::too_many_arguments)]
pub fn register(
    program: &Address,
    signer: &Address,
    seat: &Address,
    quote: &[u8],
    link_key_hash: &[u8; 32],
    endpoint: &[u8],
    slot: u64,
    root_key: &[u8; 64],
) -> Result<Vec<Instruction>, pqtlsn_attest::Error> {
    register_at(program, signer, seat, quote, link_key_hash, endpoint, slot, root_key, 1)
}

/// [`register`] for a transaction where the program instruction is instruction `msg_ix` (the
/// precompile instruction just before it).
#[allow(clippy::too_many_arguments)]
fn register_at(
    program: &Address,
    signer: &Address,
    seat: &Address,
    quote: &[u8],
    link_key_hash: &[u8; 32],
    endpoint: &[u8],
    slot: u64,
    root_key: &[u8; 64],
    msg_ix: u16,
) -> Result<Vec<Instruction>, pqtlsn_attest::Error> {
    let r = pqtlsn_attest::host::registration(quote, link_key_hash, endpoint, slot, root_key, msg_ix)?;
    let ca_acct = ca_address(program, &r.pck_ca_key);
    Ok(vec![
        precompile_ix_data(r.precompile),
        Instruction {
            program: *program,
            accounts: vec![
                AccountMeta::writable_signer(*signer),
                AccountMeta::writable(*seat),
                AccountMeta::writable(attestation_address(program, seat)),
                AccountMeta::readonly(ca_acct),
                AccountMeta::readonly(crl_address(program, &wa::ROOT_ISSUER)),
                AccountMeta::readonly(crl_address(program, &ca_acct)),
                AccountMeta::readonly(tcb_address(program, &r.fmspc)),
                AccountMeta::readonly(qe_address(program)),
                AccountMeta::readonly(wa::SLOT_HASHES),
                AccountMeta::readonly(crate::SYSTEM),
                AccountMeta::readonly(INSTRUCTIONS_SYSVAR),
            ],
            data: r.data,
        },
    ])
}

/// The slot whose hash in the `SlotHashes` sysvar's data is `hash`, if it holds one: how a
/// registrar finds the slot a quote binds from the hash in its `REPORTDATA`.
#[must_use]
pub fn slot_of_hash(slot_hashes: &[u8], hash: &[u8; 32]) -> Option<u64> {
    let n = usize::try_from(u64::from_le_bytes(slot_hashes.get(..8)?.try_into().ok()?)).ok()?;
    slot_hashes
        .get(8..8usize.checked_add(n.checked_mul(40)?)?)?
        .chunks_exact(40)
        .find(|e| e[8..] == hash[..])
        .map(|e| u64::from_le_bytes(e[..8].try_into().expect("8")))
}

/// The seat a registration names: one that exists, or one [`register_seat`] creates in the same
/// transaction (`CreateSeat` with these arguments and the registration's link key hash; its
/// address follows from them).
pub enum SeatArg {
    Existing(Address),
    Create { genesis: [u8; 32], pk: [u8; 40], height: u8, expiry: u64 },
}

/// One transaction's instructions that register `quote` for a seat: `CreateSeat` first if asked
/// (then `signer` is the seat's owner), then `[precompile, REGISTER_ATTESTED_SEAT]` ([`register`]),
/// and the seat's address. The precompile instruction's messages point into the instruction after
/// it, wherever it sits.
#[allow(clippy::too_many_arguments)]
pub fn register_seat(
    ix: &crate::Ix,
    signer: &Address,
    seat: &SeatArg,
    quote: &[u8],
    link_key_hash: &[u8; 32],
    endpoint: &[u8],
    slot: u64,
    root_key: &[u8; 64],
) -> Result<(Address, Vec<Instruction>), pqtlsn_attest::Error> {
    let program = &ix.pdas.program;
    let (addr, mut ixs) = match seat {
        SeatArg::Existing(a) => (*a, Vec::new()),
        SeatArg::Create { genesis, pk, height, expiry } => (
            ix.pdas.seat(signer, genesis, pk, *height, *expiry, link_key_hash),
            vec![ix.create_seat(*signer, genesis, pk, *height, *expiry, link_key_hash)],
        ),
    };
    let msg_ix = ixs.len() as u16 + 1;
    ixs.extend(register_at(program, signer, &addr, quote, link_key_hash, endpoint, slot, root_key, msg_ix)?);
    Ok((addr, ixs))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Item 2 of the waste audit, the decision: a held document is posted again once it is
    /// [`REFRESH_AGE_S`] old, or at once when the newer one changes the verdict; at age 0
    /// (`collateral post`) whenever a newer one exists.
    #[test]
    fn a_held_document_is_posted_again_when_it_is_three_days_old_or_says_less() {
        let issued = 1_796_936_002;
        let h = 3_600;
        assert!(!refresh_due(issued, issued + 12 * h, false, REFRESH_AGE_S), "half a day old, the same verdict: skipped");
        assert!(!refresh_due(issued, issued + REFRESH_AGE_S - 1, false, REFRESH_AGE_S));
        assert!(refresh_due(issued, issued + REFRESH_AGE_S, false, REFRESH_AGE_S), "three days old: posted");
        assert!(refresh_due(issued, issued + h, true, REFRESH_AGE_S), "a changed verdict: posted at once");
        assert!(refresh_due(issued, issued + 1, false, 0), "collateral post: every newer one");
        // Three days and a 12-hour round, the oldest a registration meets, is inside the program's
        // seven.
        assert!(REFRESH_AGE_S + 12 * h < pqtlsn_attest::MAX_COLLATERAL_AGE_S);
        // Two issues of one document differ in their dates alone: the same verdict.
        let (len, issue, next) = (col::qe_identity::LEN, col::qe_identity::ISSUE, col::qe_identity::NEXT_UPDATE);
        let mut a = vec![7u8; len];
        let mut b = a.clone();
        b[issue..issue + 8].copy_from_slice(&1i64.to_le_bytes());
        b[next..next + 8].copy_from_slice(&2i64.to_le_bytes());
        assert_eq!(verdict(&a, len, issue, next), verdict(&b, len, issue, next));
        a[col::qe_identity::LEVELS] ^= 1;
        assert_ne!(verdict(&a, len, issue, next), verdict(&b, len, issue, next));
    }
}
