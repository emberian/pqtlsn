//! `seat/image/RELEASES.json` checked from its evidence by the client (`releases::Releases::load`,
//! what `pqtlsn-sol measurements check` and `follow` run): the published file checks, with the
//! image and platform hashes the quotes give; and a copy with any one value its evidence does not
//! give is refused whole.

use pqtlsn_crypto::hex;
use pqtlsn_sol_client::releases::{replay, Releases};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn image_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../seat/image")
}

const DEVNET_IMAGE: &str = "e093b1b8af90d8ad21ab88692a22b78ae8f2cd5d1fdda4ff71bad6e7cc2580e5";
const PUBLIC_IMAGE: &str = "6f96088cefebe1ce26bd2131928a70eca3afa21f829c353732a7872d7db674c8";
const MAINNET_IMAGE_V15: &str = "e94dfabae4cec8512b3b95d9ab280f98d9160819d4091e6679bb503ddfd0ad11";
const MAINNET_IMAGE: &str = "09be30c9a47e9c6de1b8473c06d44a831c5fc244b1ab52d58fcbae56d0aed726";
const C4_F21E: &str = "4b804665513c118e154d351f96d043bb78837b21c2a0f1eb6350f2a7340979c4";
const C4_8FD7: &str = "4b2fa09feed8ea84e87361155ad7aebff43024d1fb1c169f6716ff5b813ff22e";
const C3_F21E: &str = "c650051e98b170cf1a0620c308d2aa6f82c0e45f6e985c9cbc84efd415be6542";

#[test]
fn the_published_releases_check_from_their_evidence() {
    let r = Releases::load(&image_dir().join("RELEASES.json")).unwrap();
    let images: Vec<(String, String)> = r.images.iter().map(|i| (i.deployment.clone(), hex(&i.image))).collect();
    assert_eq!(
        images,
        [
            ("devnet".to_string(), DEVNET_IMAGE.to_string()),
            ("devnet-public".to_string(), PUBLIC_IMAGE.to_string()),
            ("devnet-mainnet".to_string(), MAINNET_IMAGE_V15.to_string()),
            ("devnet-mainnet".to_string(), MAINNET_IMAGE.to_string())
        ]
    );
    let platforms: Vec<(&str, String, u8, u32)> = r.platforms.iter().map(|p| (p.name.as_str(), hex(&p.platform), p.tcb_status, p.tcb_eval)).collect();
    assert_eq!(
        platforms,
        [
            ("c4-standard-2/f21e6b48", C4_F21E.to_string(), 0, 22),
            ("c4-standard-2/8fd75eca", C4_8FD7.to_string(), 0, 22),
            ("c3-standard-4/f21e6b48", C3_F21E.to_string(), 0, 22)
        ],
        "Intel rates every evidence machine UpToDate under evaluation 22 at the entries' checked_at"
    );
    let (i, p) = r.current("devnet-public");
    assert_eq!((i.len(), p.len()), (1, 3));
    assert_eq!(hex(&i[0]), PUBLIC_IMAGE);
    assert!(r.current("mainnet").0.is_empty(), "no image of mainnet released");
}

/// A temporary copy of `seat/image`'s release file and evidence, removed when dropped.
struct Copy(PathBuf, String);

impl Copy {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pqtlsn-releases-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for entry in std::fs::read_dir(image_dir()).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("gcp-") && entry.file_type().unwrap().is_dir() {
                std::fs::create_dir_all(dir.join(&name)).unwrap();
                for e in std::fs::read_dir(entry.path()).unwrap() {
                    let e = e.unwrap();
                    std::fs::copy(e.path(), dir.join(&name).join(e.file_name())).unwrap();
                }
            }
        }
        let original = std::fs::read_to_string(image_dir().join("RELEASES.json")).unwrap();
        Self(dir, original)
    }

    fn doc(&self) -> Value {
        serde_json::from_str(&self.1).unwrap()
    }

    /// Load after `edit` changed the original document (each edit alone).
    fn load_with(&self, edit: impl FnOnce(&mut Value)) -> Result<Releases, String> {
        let mut d = self.doc();
        edit(&mut d);
        std::fs::write(self.0.join("RELEASES.json"), serde_json::to_string_pretty(&d).unwrap()).unwrap();
        Releases::load(&self.0.join("RELEASES.json"))
    }

    /// Flip one byte at `at` of the evidence file `f`.
    fn flip(&self, f: &str, at: usize) {
        let p = self.0.join(f);
        let mut b = std::fs::read(&p).unwrap();
        b[at] ^= 1;
        std::fs::write(&p, b).unwrap();
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[track_caller]
fn refused(r: Result<Releases, String>, want: &str) {
    match r {
        Ok(_) => panic!("accepted; expected a refusal naming {want:?}"),
        Err(e) => assert!(e.contains(want), "refused for {e:?}, expected {want:?}"),
    }
}

#[test]
fn a_value_its_evidence_does_not_give_refuses_the_file() {
    let c = Copy::new("values");
    assert!(c.load_with(|_| {}).is_ok(), "the copy checks as the original does");
    let flip_hex = |v: &mut Value| {
        let s = v.as_str().unwrap().to_string();
        let last = if s.ends_with('0') { "1" } else { "0" };
        *v = Value::String(format!("{}{last}", &s[..s.len() - 1]));
    };
    refused(c.load_with(|d| flip_hex(&mut d["platforms"][0]["rtmr0"])), "MRTD, RTMR0, TDATTRIBUTES or XFAM is not the entry's");
    refused(c.load_with(|d| flip_hex(&mut d["platforms"][1]["platform"])), "its registers give platform");
    refused(c.load_with(|d| flip_hex(&mut d["images"][0]["rtmr2"])), "its registers give image");
    refused(c.load_with(|d| flip_hex(&mut d["images"][0]["image"])), "its registers give image");
    // The c3 machine's quote against the c4 machines' collateral (another FMSPC).
    refused(
        c.load_with(|d| d["platforms"][2]["evidence"]["collateral"] = "gcp-2026-12-12/collateral-20A06D080000.json".into()),
        "Intel's verification",
    );
    // Ten days after the collateral was issued: older than Intel's verdict is taken.
    refused(c.load_with(|d| d["platforms"][0]["evidence"]["checked_at"] = (1_797_049_768i64 + 10 * 86_400).into()), "Intel's verification");
    refused(c.load_with(|d| d["platforms"][1]["evidence"]["launch_endorsement"] = "gcp-2026-12-12/tdvf-f21e6b48.binarypb".into()), "endorsement");
    refused(c.load_with(|d| d["platforms"][0]["withdrawn"] = serde_json::json!({"date": "2026-12-09", "reason": "x"})), "withdrawn");
    refused(c.load_with(|d| d["platforms"][0]["withdrawn"] = serde_json::json!({"date": "2026-12-12"})), "reason");
    // A boot of another image listed as this image's.
    refused(
        c.load_with(|d| d["images"][0]["seen"] = serde_json::json!(["gcp-2026-12-11/devnet-public.c4-standard-2.f21e6b48.quote"])),
        "not this one",
    );
    refused(c.load_with(|d| d["format"] = 1.into()), "format 3");
    let withdrawn = c.load_with(|d| d["platforms"][2]["withdrawn"] = serde_json::json!({"date": "2026-12-12", "reason": "superseded"})).unwrap();
    assert_eq!(withdrawn.current("devnet-public").1.len(), 2, "a withdrawn platform is not in force");
}

/// Where the SHA-384 digest of the first RTMR0 event (MR index 1, not `EV_NO_ACTION`) of a CCEL log is.
fn rtmr0_digest_at(log: &[u8]) -> usize {
    let u32_at = |o: usize| u32::from_le_bytes(log[o..o + 4].try_into().unwrap()) as usize;
    let mut off = 32 + u32_at(28);
    loop {
        let (reg, typ, count) = (u32_at(off), u32_at(off + 4), u32_at(off + 8));
        let mut o = off + 12;
        for _ in 0..count {
            let alg = u16::from_le_bytes([log[o], log[o + 1]]);
            let size = match alg {
                0x4 => 20,
                0xB => 32,
                0xC => 48,
                _ => 64,
            };
            if alg == 0xC && reg == 1 && typ != 3 {
                return o + 2;
            }
            o += 2 + size;
        }
        off = o + 4 + u32_at(o);
    }
}

#[test]
fn evidence_files_that_do_not_give_the_entry_refuse_the_file() {
    let c = Copy::new("files");
    // One byte of an RTMR0 event's SHA-384 digest in the log: the log no longer replays to the quote.
    let log = "gcp-2026-12-10/c4-standard-2.8fd75eca.ccel";
    let b = std::fs::read(c.0.join(log)).unwrap();
    assert!(replay(&b).is_some());
    c.flip(log, rtmr0_digest_at(&b));
    refused(c.load_with(|_| {}), "the event log replays RTMR0");
    let c = Copy::new("quote");
    // One byte of the TD report's REPORTDATA: Intel's signature over the report fails.
    c.flip("gcp-2026-12-10/c3-standard-4.f21e6b48.quote", 48 + 520);
    refused(c.load_with(|_| {}), "Intel's verification");
    let c = Copy::new("seen");
    c.flip("gcp-2026-12-11/devnet-public.c4-standard-2.f21e6b48.quote", 48 + 520);
    refused(c.load_with(|_| {}), "devnet-public");
}

/// A throwaway RSA-2048 key (made by `seat/image/releases_test.py`'s `Rsa(1)`): modulus and private
/// exponent, public exponent 65537. It signs as root and as signer in the tests below.
const TEST_N: &[&str] = &[
    "c9efd5e2bf12d5a2a65a064b1b15feb220108848375176cb7f3f59a5c11e5254e5071fa8f5ff32880242d67bf454573d",
    "ee08345bed1cc3a313625db8c4da7f01c6da73d0b003e0fe15f0f460feba0370ebf004862773852055869666e17b099a",
    "c1a57a80d312522cd9f27d72feec3f237b3041f4b57edc418ad5ea42bf3fbcbd810f07e4b7c0360cc5b3f47497f33e0c",
    "014167d279e74da4d40572b18d0dff0aede1df80e654fd87d42a20b98ea2b56ade2e2db58a80345f37f6d11186bf81fc",
    "5053adf42c45f8dd56968ffd0bfc31f4a95349a84079e02d0b9390defa2849183236d837727f007a667e87e86aa63bf2",
    "1ad4b588cebb8029b5dc337205cbadf1",
];
const TEST_D: &[&str] = &[
    "6de18863ea8ec81aca24205a8bf18af6c805d6f25ccf8231b71af4a002168abc5127702dd335bafc5126a76929891f33",
    "beab4e3a5b2a94b5cedd6e9c14d9c3d466ad05ea1f6cece7b56eb8bb72c02b112e011ba518207ee71a42b2e2667d39bb",
    "b0f5675464060b1b06b93153faacf8aa48e4f86ebcb7bc081a10ce78e5723c33764e9ec851983c6d389633e9c9aaa265",
    "75f03aba8cda18b3d8a9c907b94ea1a85a0c9599cf39a433b33061b6294f0ec64c52d30b1849d1b72d54b38fed2b9d64",
    "c8da60cf58d4fb1454477edd183a83b253e18df92e2a3fcbb525c1a6aac512f6dfc58328c2890e6ce53e1a2f374f0bd9",
    "bd3b546f5ce4edd3293a233e7969b8e5",
];

mod tamper {
    //! Google's launch endorsements, rebuilt: protobuf and DER written back, certificates and
    //! goldens signed again (RSASSA-PSS/SHA-256, salt 32, RFC 8017 9.1.1) under [`super::TEST_N`].
    use pqtlsn_crypto::sha2::sha256;
    use rsa::BigUint;

    pub type Fields = Vec<(u64, u8, Vec<u8>)>;

    fn varint(b: &[u8], i: &mut usize) -> u64 {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let c = b[*i];
            *i += 1;
            v |= u64::from(c & 0x7f) << shift;
            if c & 0x80 == 0 {
                break;
            }
        }
        v
    }

    fn put_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            out.push((v as u8 & 0x7f) | if v > 0x7f { 0x80 } else { 0 });
            v >>= 7;
            if v == 0 {
                return;
            }
        }
    }

    /// The fields of a well-formed message: (number, wire type, the bytes after the key).
    pub fn decode(b: &[u8]) -> Fields {
        let (mut i, mut out) = (0, Vec::new());
        while i < b.len() {
            let key = varint(b, &mut i);
            let start = i;
            let v = match key & 7 {
                0 => {
                    varint(b, &mut i);
                    b[start..i].to_vec()
                }
                1 => {
                    i += 8;
                    b[start..i].to_vec()
                }
                5 => {
                    i += 4;
                    b[start..i].to_vec()
                }
                _ => {
                    let n = varint(b, &mut i) as usize;
                    i += n;
                    b[i - n..i].to_vec()
                }
            };
            out.push((key >> 3, (key & 7) as u8, v));
        }
        out
    }

    pub fn encode(f: &Fields) -> Vec<u8> {
        let mut out = Vec::new();
        for (n, w, v) in f {
            put_varint(n << 3 | u64::from(*w), &mut out);
            if *w == 2 {
                put_varint(v.len() as u64, &mut out);
            }
            out.extend(v);
        }
        out
    }

    pub fn get(f: &Fields, n: u64) -> Vec<u8> {
        f.iter().find(|x| x.0 == n).expect("field").2.clone()
    }

    /// `f` with field `n` set to `v` (length-delimited), or dropped if `v` is `None`.
    pub fn set(f: &Fields, n: u64, v: Option<Vec<u8>>) -> Fields {
        f.iter().filter_map(|x| if x.0 != n { Some(x.clone()) } else { v.clone().map(|v| (n, 2, v)) }).collect()
    }

    /// The endorsement `e` as (top-level fields, golden fields).
    pub fn split(e: &[u8]) -> (Fields, Fields) {
        let top = decode(e);
        let golden = decode(&get(&top, 1));
        (top, golden)
    }

    pub fn join(golden: &Fields, signature: Vec<u8>) -> Vec<u8> {
        encode(&vec![(1, 2, encode(golden)), (2, 2, signature)])
    }

    fn der(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = c.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let len = n.to_be_bytes().iter().copied().skip_while(|&x| x == 0).collect::<Vec<_>>();
            out.push(0x80 | len.len() as u8);
            out.extend(len);
        }
        out.extend(c);
        out
    }

    /// The elements of a constructed TLV's contents, each with its header.
    fn elements(tlv: &[u8]) -> Vec<&[u8]> {
        let one = |b: &[u8]| -> (usize, usize) {
            let l0 = b[1] as usize;
            if l0 < 0x80 {
                (2, l0)
            } else {
                let k = l0 & 0x7f;
                (2 + k, b[2..2 + k].iter().fold(0, |a, &x| a << 8 | x as usize))
            }
        };
        let (h, n) = one(tlv);
        let (mut rest, mut out) = (&tlv[h..h + n], Vec::new());
        while !rest.is_empty() {
            let (h, n) = one(rest);
            out.push(&rest[..h + n]);
            rest = &rest[h + n..];
        }
        out
    }

    pub struct Key {
        n: BigUint,
        d: BigUint,
        salt: u8,
    }

    impl Key {
        pub fn test() -> Self {
            let big = |s: &[&str]| BigUint::parse_bytes(s.concat().as_bytes(), 16).expect("hex");
            Self { n: big(super::TEST_N), d: big(super::TEST_D), salt: 0 }
        }

        fn spki(&self) -> Vec<u8> {
            let int = |b: Vec<u8>| der(0x02, &[if b[0] & 0x80 != 0 { vec![0] } else { vec![] }, b].concat());
            let alg = der(0x30, &[der(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1]), der(0x05, &[])].concat());
            let rsa = der(0x30, &[int(self.n.to_bytes_be()), int(vec![1, 0, 1])].concat());
            der(0x30, &[alg, der(0x03, &[vec![0], rsa].concat())].concat())
        }

        pub fn sign(&mut self, msg: &[u8]) -> Vec<u8> {
            self.salt += 1;
            let salt = [self.salt; 32];
            let em_bits = self.n.bits() - 1;
            let em_len = em_bits.div_ceil(8);
            let h = sha256(&[&[0u8; 8][..], &sha256(msg), &salt].concat());
            let mut db = vec![0u8; em_len - 66];
            db.push(1);
            db.extend(salt);
            let mask: Vec<u8> = (0u32..).flat_map(|i| sha256(&[&h[..], &i.to_be_bytes()].concat())).take(db.len()).collect();
            db.iter_mut().zip(mask).for_each(|(a, m)| *a ^= m);
            db[0] &= 0xff >> (8 * em_len - em_bits);
            let em = BigUint::from_bytes_be(&[db, h.to_vec(), vec![0xbc]].concat());
            let s = em.modpow(&self.d, &self.n).to_bytes_be();
            [vec![0; self.n.bits().div_ceil(8) - s.len()], s].concat()
        }

        /// `cert` with this key in place of its own, signed by `signer`.
        pub fn recertify(&self, cert: &[u8], signer: &mut Key) -> Vec<u8> {
            let top = elements(cert);
            let mut tbs: Vec<Vec<u8>> = elements(top[0]).into_iter().map(<[u8]>::to_vec).collect();
            tbs[6] = self.spki();
            let tbs = der(0x30, &tbs.concat());
            let sig = signer.sign(&tbs);
            der(0x30, &[tbs.clone(), top[1].to_vec(), der(0x03, &[vec![0], sig].concat())].concat())
        }
    }
}

const F21E: &str = "gcp-2026-12-12/tdvf-f21e6b48.binarypb";
const F21E_PLATFORM: usize = 0;
const CHECKED_AT: i64 = 1_797_049_768;

fn mrtd_of(d: &Value, platform: usize) -> [u8; 48] {
    pqtlsn_crypto::parse_hex_array(d["platforms"][platform]["mrtd"].as_str().unwrap()).unwrap()
}

#[test]
fn google_signs_each_published_endorsement_for_its_mrtd() {
    use pqtlsn_sol_client::endorsement::check;
    let c = Copy::new("endorsed");
    let d = c.doc();
    for (p, f) in [(0, F21E), (1, "gcp-2026-12-12/tdvf-8fd75eca.binarypb"), (2, F21E)] {
        let e = std::fs::read(image_dir().join(f)).unwrap();
        assert_eq!(check(&e, &mrtd_of(&d, p), CHECKED_AT), Ok(()), "{f}");
        let other = if f == F21E { 1 } else { 0 };
        assert!(check(&e, &mrtd_of(&d, other), CHECKED_AT).unwrap_err().contains("do not include the MRTD"), "{f} for another MRTD");
    }
    // The signer certificate of the f21e6b48 endorsement is valid from 2026-07-07T20:00:42Z.
    let e = std::fs::read(image_dir().join(F21E)).unwrap();
    assert_eq!(check(&e, &mrtd_of(&d, 0), 1_783_454_442), Ok(()));
    assert!(check(&e, &mrtd_of(&d, 0), 1_783_454_441).unwrap_err().contains("not valid at"));
}

/// The release file loaded with the f21e6b48 endorsement replaced by what `make` builds from the
/// original's top-level and golden fields (in a copy of its own, `tag`).
fn with_endorsement(tag: &str, make: impl FnOnce(&tamper::Fields, &tamper::Fields) -> Vec<u8>) -> Result<Releases, String> {
    let c = Copy::new(tag);
    let (top, golden) = tamper::split(&std::fs::read(image_dir().join(F21E)).unwrap());
    std::fs::write(c.0.join(F21E), make(&top, &golden)).unwrap();
    c.load_with(|_| {})
}

#[test]
fn an_endorsement_decoded_and_encoded_again_still_checks() {
    // The control for the tests below: their protobuf writer gives the same bytes.
    use tamper::*;
    let original = std::fs::read(image_dir().join(F21E)).unwrap();
    let (top, golden) = split(&original);
    assert_eq!(join(&golden, get(&top, 2)), original);
    assert!(with_endorsement("endorsement-same", |top, golden| join(golden, get(top, 2))).is_ok());
}

#[test]
fn an_endorsement_resigned_under_another_root_refuses_the_file() {
    // A root with Google's root's name, a signer it certifies, the golden signed by that signer.
    // Under its own root it is a good endorsement; under Google's it is not.
    use tamper::*;
    let mrtd = mrtd_of(&Copy::new("endorsement-mrtd").doc(), F21E_PLATFORM);
    let mut k = Key::test();
    let root = Key::test().recertify(pqtlsn_sol_client::endorsement::GCE_TCB_ROOT, &mut k);
    let (_, golden) = split(&std::fs::read(image_dir().join(F21E)).unwrap());
    let resigned = set(&golden, 4, Some(Key::test().recertify(&get(&golden, 4), &mut k)));
    let e = join(&resigned, k.sign(&encode(&resigned)));
    assert_eq!(pqtlsn_sol_client::endorsement::check_under(&root, &e, &mrtd, CHECKED_AT), Ok(()));
    refused(with_endorsement("endorsement-resigned", |_, _| e), "not signed by Google's root");
}

#[test]
fn a_genuine_endorsement_of_another_firmware_with_this_mrtd_written_in_refuses_the_file() {
    use tamper::*;
    let d = Copy::new("endorsement-mrtds").doc();
    let (mine, theirs) = (mrtd_of(&d, F21E_PLATFORM), mrtd_of(&d, 1));
    let (top, _) = split(&std::fs::read(image_dir().join("gcp-2026-12-12/tdvf-8fd75eca.binarypb")).unwrap());
    let g = get(&top, 1);
    let at = g.windows(48).position(|w| w == theirs).unwrap();
    let rewritten = [&g[..at], &mine[..], &g[at + 48..]].concat();
    let e = encode(&vec![(1, 2, rewritten), (2, 2, get(&top, 2))]);
    refused(with_endorsement("endorsement-rewritten", |_, _| e), "signature does not verify under the signer certificate");
}

#[test]
fn an_endorsement_without_its_signer_certificate_refuses_the_file() {
    use tamper::*;
    refused(with_endorsement("endorsement-nocert", |top, golden| join(&set(golden, 4, None), get(top, 2))), "no signer certificate");
}

#[test]
fn an_endorsement_with_the_root_in_its_signers_place_refuses_the_file() {
    // Google's own root, self-signed, passes as a certificate; the golden is not signed by its key.
    use tamper::*;
    let root = pqtlsn_sol_client::endorsement::GCE_TCB_ROOT.to_vec();
    refused(
        with_endorsement("endorsement-rootcert", |top, golden| join(&set(golden, 4, Some(root)), get(top, 2))),
        "signature does not verify under the signer certificate",
    );
}

#[test]
fn an_endorsement_whose_signer_certificate_is_cut_short_refuses_the_file() {
    use tamper::*;
    refused(
        with_endorsement("endorsement-short", |top, golden| {
            let cert = get(golden, 4);
            join(&set(golden, 4, Some(cert[..cert.len() - 40].to_vec())), get(top, 2))
        }),
        "certificate: DER",
    );
}

/// `accept::MAX_LISTED` is what fits a legacy transaction: the sentry's `Init` with its largest
/// other terms (eight pinned keys, a 64-byte name), its compute limit and price instructions and 18
/// entries is one legacy transaction, with 19 it is not; its `SetTerms` (re-sent at each release and
/// firmware roll by `measurements follow`) with 18 is one too. So no list an application keeps needs
/// a v1 transaction to change.
#[test]
fn max_lists_fit_one_legacy_transaction() {
    use pqtlsn_registry_sentry::layout::sentry as S;
    use pqtlsn_sol_client::sentry::{terms, Lists, SentryIx};
    use pqtlsn_sol_seat::soltx::{Instruction, Keypair};
    use pqtlsn_sol_wire::accept::{Accept, Floors, MAX_LISTED, MAX_SEATS};
    let kp = Keypair::from_seed(&[7; 32]);
    let me = kp.address();
    let e = |n: usize, k: u8| (0..n).map(|i| [k, i as u8].repeat(16).try_into().unwrap()).collect::<Vec<[u8; 32]>>();
    let floors = Floors { max_status: 1, min_tcb_eval: 22, min_tcb_date: 1 };
    let lists = Lists { seats: e(4, 1), images: e(6, 2), platforms: e(6, 3), floors, provers: e(2, 4) };
    assert_eq!(lists.seats.len() + lists.images.len() + lists.platforms.len() + lists.provers.len(), MAX_LISTED);
    assert!(lists.seats.len() <= MAX_SEATS);
    let keys = e(S::MAX_KEYS, 5);
    let t = terms(3_600, &keys, &lists).unwrap();
    let sx = SentryIx { program: [9; 32] };
    let name = [b'n'; S::MAX_NAME];
    let format = |ix: Instruction| pqtlsn_sol_client::net::transaction(&[ix], &[&kp], &[1; 32], 1, 200_000, || Ok(false)).map(|(_, f)| f);
    assert_eq!(format(sx.set_terms(me, &t)).as_deref(), Ok("legacy"), "SetTerms");
    assert_eq!(format(sx.init(me, pqtlsn_registry_sentry::SOURCE_CRATES_IO, &name, &t)).as_deref(), Ok("legacy"), "Init");
    // One entry more, written past the rule that refuses it: the Init no longer fits.
    let (s, i, p, pr) = (lists.seats.concat(), [lists.images.concat(), e(1, 6).concat()].concat(), lists.platforms.concat(), lists.provers.concat());
    let over = Accept { seats: &s, images: &i, platforms: &p, floors, provers: &pr };
    let mut wire = vec![0u8; over.encoded_len()];
    over.write(&mut wire).unwrap();
    let mut t19 = 3_600u32.to_le_bytes().to_vec();
    t19.push(keys.len() as u8);
    keys.iter().for_each(|k| t19.extend(k));
    t19.extend(&wire);
    assert!(format(sx.init(me, pqtlsn_registry_sentry::SOURCE_CRATES_IO, &name, &t19)).is_err(), "19 entries: past the legacy limit");
    assert!(Lists { images: e(7, 2), ..lists }.wire().is_err(), "nineteen entries are refused by the client as by the programs");
}
