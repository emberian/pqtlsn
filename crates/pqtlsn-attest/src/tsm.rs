//! A guest's own quote, through Linux's configfs-tsm interface (`/sys/kernel/config/tsm/report`,
//! Linux 6.7+): one interface for an Intel TDX guest (provider `tdx_guest`, a DCAP quote) and an
//! AMD SEV-SNP guest (`sev_guest`, an attestation report). The seat calls it once at boot, with
//! [`crate::binding::report_data`] of the keys it has just made.
//!
//! It fails closed: no configfs-tsm, an unknown provider, or a generation counter that moved
//! while the report was read (another writer raced this one) is an error, never a quote that
//! might not be this report data's.

use std::fs;
use std::io::{Error, ErrorKind, Result};
use std::path::{Path, PathBuf};
use std::string::String;
use std::vec::Vec;

pub const TSM_REPORT: &str = "/sys/kernel/config/tsm/report";

/// Which hardware signed a [`Report`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    /// `tdx_guest`: the report is an Intel DCAP quote.
    Tdx,
    /// `sev_guest`: the report is an AMD SEV-SNP attestation report; its VCEK chain is fetched
    /// from AMD's KDS by the reader.
    SevSnp,
}

pub struct Report {
    pub provider: Provider,
    pub blob: Vec<u8>,
}

struct Entry(PathBuf);

impl Drop for Entry {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

fn read_trim(p: &Path) -> Result<String> {
    Ok(fs::read_to_string(p)?.trim().into())
}

/// The guest's report binding `report_data`, under `root` (normally [`TSM_REPORT`]).
pub fn report_under(root: &Path, report_data: &[u8; 64]) -> Result<Report> {
    let dir = root.join(std::format!("pqtlsn-seat-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let entry = Entry(dir);
    let gen_before = read_trim(&entry.0.join("generation"))?;
    fs::write(entry.0.join("inblob"), report_data)?;
    let blob = fs::read(entry.0.join("outblob"))?;
    let provider = match read_trim(&entry.0.join("provider"))?.as_str() {
        "tdx_guest" => Provider::Tdx,
        "sev_guest" => Provider::SevSnp,
        other => return Err(Error::new(ErrorKind::Unsupported, std::format!("configfs-tsm provider {other}"))),
    };
    let gen_after: u64 = read_trim(&entry.0.join("generation"))?.parse().map_err(|_| Error::new(ErrorKind::InvalidData, "generation"))?;
    let gen_before: u64 = gen_before.parse().map_err(|_| Error::new(ErrorKind::InvalidData, "generation"))?;
    // Writing inblob bumps the generation once; any other change is another writer.
    if gen_after != gen_before + 1 {
        return Err(Error::new(ErrorKind::Interrupted, "configfs-tsm report raced another writer"));
    }
    if blob.is_empty() {
        return Err(Error::new(ErrorKind::InvalidData, "empty report"));
    }
    Ok(Report { provider, blob })
}

/// The guest's report binding `report_data` ([`TSM_REPORT`]).
pub fn report(report_data: &[u8; 64]) -> Result<Report> {
    report_under(Path::new(TSM_REPORT), report_data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_configfs_tsm_is_an_error() {
        let dir = std::env::temp_dir().join(std::format!("pqtlsn-tsm-absent-{}", std::process::id()));
        assert!(report_under(&dir, &[0; 64]).is_err());
    }
}
