//! The TEST PKI's collateral (`test_pki::make`) as dcap-qvl JSON, for posting to a program built
//! with `attest-test-root` (`pqtlsn-sol seat attest collateral post --root test`): what the local
//! end-to-end run (`seat/image/e2e`) posts, in each of the states it tests registration against.
//!
//!     cargo run -p pqtlsn-attest --example test_collateral -- --issued UNIX [--status OutOfDate] [--revoke-pck]
//!
//! The collateral is valid from `--issued` for 30 days (its nextUpdate); the TEST platform's quote
//! (the seat's `test-quote-device`) carries certificates of the same keys, so any collateral made
//! here covers it. Nothing made here verifies under Intel's root.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opt = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
    let issued: i64 = opt("--issued").and_then(|v| v.parse().ok()).expect("--issued UNIX");
    let status: &'static str = match opt("--status").as_deref() {
        None | Some("UpToDate") => "UpToDate",
        Some("SWHardeningNeeded") => "SWHardeningNeeded",
        Some("OutOfDate") => "OutOfDate",
        Some("Revoked") => "Revoked",
        Some(s) => panic!("--status {s}: UpToDate, SWHardeningNeeded, OutOfDate or Revoked"),
    };
    let spec = pqtlsn_attest::test_pki::Spec { issued, status, revoke_pck: args.iter().any(|a| a == "--revoke-pck"), ..Default::default() };
    println!("{}", pqtlsn_attest::test_pki::make(&spec).1.to_json());
}
