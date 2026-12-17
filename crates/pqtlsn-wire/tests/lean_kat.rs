//! The known answers of `lean/PqTlsn/Spec/WireKat.lean`, computed here by this crate's own
//! functions: the Lean specifications `PqTlsn.Spec.Wire` and `PqTlsn.Spec.Records` and this crate
//! agree on every value below (each constant appears, and is computed independently, in both).

use pqtlsn_wire::digest::{cats_commitment, sats_commitment, server_id, share_root, transcript_id};
use pqtlsn_wire::records::{commitment, record_root, REQUEST_DOMAIN, RESPONSE_DOMAIN};
use pqtlsn_wire::signed::{encode, Signed, Transcript};
use pqtlsn_wire::statement::{Core, NotaryPosition, Release, Resumed, Shared, Statement};
use pqtlsn_wire::template::{self, Template};
use pqtlsn_wire::Keccak;

struct H;
impl Keccak for H {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        pqtlsn_crypto::keccak::keccak256_parts(parts)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn core() -> Core {
    Core {
        sid: [3; 32],
        context: [4; 32],
        time_unix: 1_765_000_000,
        group: 0x11ec,
        suite: 0x1303,
        server_id: [5; 32],
        template: [8; 32],
        req_commit: [9; 32],
        sats_commit: [7; 32],
        cats_commit: [16; 32],
        seat_keys: [14; 32],
        share_root: [10; 32],
    }
}

fn shared(engine: u8, binding: u8, split: u8, seats: u8, threshold: u8, release: Release) -> Statement {
    Statement::Shared(Shared { core: core(), engine, binding, split, seats, threshold, transcript_id: [6; 32], release })
}

#[test]
fn statements_and_their_digests() {
    let relayed = shared(1, 2, 1, 3, 2, Release::Relayed { resp_commit: [11; 32] });
    let deferred = shared(1, 0, 0, 1, 1, Release::Deferred { pad_commit: [13; 32] });
    let resumed = Statement::Resumed(Resumed { core: core(), position: NotaryPosition::OffPath, resp_commit: [12; 32] });
    let Statement::Shared(mut sealed) = shared(2, 0, 5, 1, 1, Release::Sealed { masked_commit: [15; 32] }) else { unreachable!() };
    sealed.core.suite = 0x1302;
    let sealed = Statement::Shared(sealed);
    for (s, want) in [
        (relayed, "f37f5f8da1e87c0bde85b8bc712bc13d470b449070611afa3900a402e3bc3b15"),
        (deferred, "92ee91dcce3e2d1c350f963924aa2f5cb7d0be118317a65d729a44f30b4e007b"),
        (resumed, "fe7c702863141b20a349b87af048ad202ee21b458fb6cca2ed279947c8b630a9"),
        (sealed, "59fbb53b3458d054fef4171adc8a393447989ddd62c6ab30360d4949d54781fb"),
    ] {
        assert_eq!(hex(&s.digest(&H)), want);
        assert_eq!(Statement::from_bytes(&s.to_bytes()), Ok(s));
    }
}

#[test]
fn a_multi_block_keccak() {
    let m: Vec<u8> = (0..200u8).collect();
    assert_eq!(hex(&H.hash(&m)), "bfb0aa97863e797943cf7c33bb7e880bb4543f3d2703c0923c6901c2af57b890");
}

fn records() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let a = [&[0x17, 3, 3, 0, 26][..], &(0..26u8).collect::<Vec<_>>()].concat();
    let b = [&[0x17, 3, 3, 0, 216][..], &(0..216u32).map(|i| (i * 7 + 1) as u8).collect::<Vec<_>>()].concat();
    let c = [&[0x17, 3, 3, 0, 17][..], &[0xee; 17]].concat();
    (a, b, c)
}

#[test]
fn record_commitments() {
    let (a, b, c) = records();
    assert_eq!(hex(&record_root(&H, 0, &b).unwrap()), "08d71942836303a43a5eb05e0421a65285a54593c5809bcf2d41c915f3e6dac6");
    let req = commitment(&H, REQUEST_DOMAIN, &[3; 32], [&a[..], &b, &c]).unwrap();
    assert_eq!(hex(&req), "679c410c30932ac9330f8cf904e6efdf7cc4f6d19806ec5e7feae2a4daf2c4c6");
    let resp = commitment(&H, RESPONSE_DOMAIN, &[3; 32], [&b[..], &a]).unwrap();
    assert_eq!(hex(&resp), "e25e2999b3ca7e72ae3519a3edbbb9860bc7a05ee6290f325314837c4fbb29f3");
}

#[test]
fn digests() {
    assert_eq!(hex(&server_id(&H, b"api.anthropic.com", &[5; 32]).unwrap()), "b92fdc4e6039f0e6d87f22901f7f69cb4dae6b81841385ea61cb1796eb5adb9b");
    assert_eq!(hex(&cats_commitment(&H, &[9; 32])), "78b752b8ec25e59058a56e3cd252a2bf52bc4973453e64f8765f71e7b9552c22");
    assert_eq!(hex(&sats_commitment(&H, &[9; 48])), "c88d4e5fb231c21e4bce0c44945c36e13ad4bdf70f16ce8ad2bd591a6631dfe1");
    let list = template::encode_list(&[
        Template { text: b"GET / HTTP/1.1\r\nx: \0\0\r\n\r\n".to_vec(), private: vec![19..21] },
        Template { text: b"GET /b HTTP/1.1\r\n\r\n".to_vec(), private: vec![] },
    ]);
    assert_eq!(hex(&template::list_digest(&H, &list).unwrap()), "750fe9a2cc2132db63deab8baa37dc72dbde4c850a68cac9bd09ba6776c79a0c");
}

#[test]
fn a_signed_message() {
    let t = Transcript { hello_hash: &[1; 32], handshake_hash: &[2; 32], shts: &[33; 32] };
    let shares = [[21u8; 32], [22; 32]];
    let Statement::Shared(mut s) = shared(1, 0, 0, 2, 2, Release::Relayed { resp_commit: [11; 32] }) else { unreachable!() };
    s.core.server_id = server_id(&H, b"example.com", &[5; 32]).unwrap();
    s.core.share_root = share_root(&H, &shares);
    s.transcript_id = transcript_id(&H, t.hello_hash, t.handshake_hash, t.shts).unwrap();
    let st = Statement::Shared(s);
    let m = encode(&st, b"example.com", &[5; 32], Some(t), &shares);
    assert_eq!(hex(&H.hash(&m)), "306358e1bb33f29dd1ff6faed83d9a256a553620413da0fe3318a95d2131e24f");
    let p = Signed::parse(&H, &m).unwrap();
    assert_eq!((p.statement, p.server_name, p.transcript), (st, &b"example.com"[..], Some(t)));
}
