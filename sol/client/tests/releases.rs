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
const C4_F21E: &str = "4b804665513c118e154d351f96d043bb78837b21c2a0f1eb6350f2a7340979c4";
const C4_8FD7: &str = "4b2fa09feed8ea84e87361155ad7aebff43024d1fb1c169f6716ff5b813ff22e";
const C3_F21E: &str = "c650051e98b170cf1a0620c308d2aa6f82c0e45f6e985c9cbc84efd415be6542";

#[test]
fn the_published_releases_check_from_their_evidence() {
    let r = Releases::load(&image_dir().join("RELEASES.json")).unwrap();
    let images: Vec<(String, String)> = r.images.iter().map(|i| (i.deployment.clone(), hex(&i.image))).collect();
    assert_eq!(images, [("devnet".to_string(), DEVNET_IMAGE.to_string()), ("devnet-public".to_string(), PUBLIC_IMAGE.to_string())]);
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
        for sub in ["gcp-2026-12-10", "gcp-2026-12-11", "gcp-2026-12-12"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            for e in std::fs::read_dir(image_dir().join(sub)).unwrap() {
                let e = e.unwrap();
                std::fs::copy(e.path(), dir.join(sub).join(e.file_name())).unwrap();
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
