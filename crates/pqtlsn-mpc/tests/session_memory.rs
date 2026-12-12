//! What the response check's preprocessing (study T3) adds to a session's heap, against what a
//! seat admits it for (`daemon::session_memory`). Both parties run in this process, under a
//! counting allocator, one session at a time.

use pqtlsn_test_support as common;

use common::server::ServerFault;
use common::{run_against_test_server, test_pki};
use peak_alloc::PeakAlloc;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::daemon::session_memory;
use pqtlsn_mpc::release::Ledger;
use pqtlsn_mpc::session::{Config, Engine, Mode, ResponseCheck, Session};

#[global_allocator]
static HEAP: PeakAlloc = PeakAlloc;

const REQUEST: &[u8] = b"GET /v1/models HTTP/1.1\r\nHost: notary.test\r\nConnection: close\r\n\r\n";

/// The heap one deferred session holds once prepared, and its peak through the whole session,
/// both parties together, above what was in use before it began.
fn heap(cfg: Config) -> (usize, usize) {
    let ledger = Ledger::new(std::time::Duration::from_secs(60));
    ledger.open(cfg.context);
    let (pki, policy) = test_pki();
    let base = HEAP.current_usage();
    HEAP.reset_peak_usage();
    let mut s = Session::unprepared(cfg, policy).unwrap();
    s.parties[0].set_deferred_prover(ledger.prover());
    s.parties[1].set_deferred_seat(ledger.seat());
    s.prepare().unwrap();
    let prepared = HEAP.current_usage() - base;
    let (r, _) = run_against_test_server(&mut s, pki, ServerFault::None, REQUEST, &[]);
    assert_eq!(r.unwrap().response_records.len(), 3, "the expected response: a ticket, the HTTP record, close_notify");
    let peak = HEAP.peak_usage() - base;
    drop(s);
    (prepared, peak)
}

/// A checked session on the expected response holds the check's triples (authenticated) or
/// authenticated bits (asymmetric) from its preprocessing on; what that adds to its peak, per
/// party, is within what `session_memory` adds for the check, so a seat that admits by memory
/// does not overcommit. `--nocapture` prints the measurement.
#[test]
fn the_checks_preprocessing_is_within_what_a_seat_admits_for_it() {
    let mut bad = Vec::new();
    for engine in [Engine::Authenticated, Engine::Asymmetric] {
        let mut cfg = Config::new(NamedGroup::MlKem1024, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.engine = engine;
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        cfg.max_request_len = REQUEST.len();
        // The response: three records, and the one that would cross a limit of three.
        cfg.max_response_records = 3;
        let off = Config { context: [1; 32], response_check: ResponseCheck::Off, ..cfg };
        let on = Config { context: [2; 32], response_check: ResponseCheck::TagsAndClose, ..cfg };
        let (p_off, k_off) = heap(off);
        let (p_on, k_on) = heap(on);
        let mb = |b: usize| b as f64 / f64::from(1 << 20);
        let extra = k_on.saturating_sub(k_off) / 2;
        let admitted = session_memory(&on) - session_memory(&off);
        println!(
            "{engine:?}: prepared {:.1} -> {:.1} MiB, peak {:.1} -> {:.1} MiB (both parties); check's extra peak per party {:.1} MiB; admitted for it {:.1} MiB",
            mb(p_off),
            mb(p_on),
            mb(k_off),
            mb(k_on),
            mb(extra),
            mb(admitted)
        );
        bad.extend((extra > admitted).then(|| format!("{engine:?}: the check adds {extra} bytes per party, a seat admits {admitted} for it")));
    }
    assert!(bad.is_empty(), "{bad:?}");
}
