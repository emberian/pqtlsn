//! `pqtlsn-sol seat rotate|expire|close`: changes to a seat's account, by its owner (a rotation by
//! the seat's current key).

use crate::ctx::{Ctx, Global};
use crate::out::{b58, Out};
use crate::profile::{self, Res};
use crate::seat_host::{Keys, NEXT_RELEASE_EXPIRY, NEXT_RELEASE_SEED, RELEASE_SEED};
use pqtlsn_crypto::hex;
use pqtlsn_sol_seat::soltx::Address;
use pqtlsn_sol_wire::account::seat as st;

/// A seat by its name in the profile, or by address.
#[derive(clap::Args)]
pub struct Target {
    /// The seat: its name in the profile, or its address.
    pub seat: String,
}

#[derive(clap::Args)]
pub struct RotateArgs {
    /// The seat's name in the profile (its keys directory holds the release key).
    pub name: String,
    /// The new key's lifetime in slots from now.
    #[arg(long, default_value_t = 10_000_000)]
    pub expiry_slots: u64,
}

/// The live seat account at `seat`, owned by the profile's keypair: its bytes.
fn own_live_seat(ctx: &Ctx, seat: &Address) -> Res<Vec<u8>> {
    let d = ctx.chain.owned("seat", seat, &ctx.base())?;
    if st::height_of(&d).is_none() {
        return Err(format!("{} is not a seat account", b58(seat)));
    }
    let me = ctx.keypair()?.address();
    if d[st::OWNER..st::OWNER + 32] != me[..] {
        return Err(format!(
            "seat {} is owned by {}; the keypair here is {}",
            b58(seat),
            b58(d[st::OWNER..st::OWNER + 32].try_into().expect("32")),
            b58(&me)
        ));
    }
    Ok(d)
}

fn u32_at(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(d[at..at + 4].try_into().expect("4 bytes"))
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().expect("8 bytes"))
}

/// `seat rotate NAME`: a new release key, the rotation signed by the current one (its last leaf,
/// journaled first) and posted in the same step; then the keys directory holds the new key as
/// `release.seed` and the old one as `release.<epoch>.seed`. An interrupted rotation is finished
/// by running it again: the new seed and its expiry are kept until the rotation lands, and the
/// current key signs the same rotation again.
pub fn rotate(g: &Global, a: RotateArgs, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let s = ctx.profile.seats.get(&a.name).ok_or_else(|| format!("profile \"{}\" has no seat \"{}\"", ctx.name, a.name))?;
    if s.attested.is_some() {
        return Err(format!("seat \"{}\" is an attested seat: its key is never rotated (boot a new seat)", a.name));
    }
    let dir = profile::expand(s.keys.as_ref().ok_or_else(|| format!("seats.{}: no keys directory: its keys are not on this machine", a.name))?);
    let (seat, _) = ctx.seat(&a.name)?;
    let d = own_live_seat(&ctx, &seat)?;
    if u32_at(&d, st::ATTESTED_UNTIL) != 0 {
        return Err(format!("seat {} is attested: the program never rotates an attested seat", b58(&seat)));
    }
    let on_chain: [u8; 40] = d[st::PK_SEED..st::PK_SEED + 40].try_into().expect("40");
    let epoch = u32_at(&d, st::EPOCH);
    let (next_seed, next_expiry) = (dir.join(NEXT_RELEASE_SEED), dir.join(NEXT_RELEASE_EXPIRY));
    let keys = Keys::read(&dir)?;
    if st::height_of(&d) != Some(pqtlsn_sol_wire::jorts::SEAT_HEIGHT) {
        return Err(format!(
            "seat {} has keys of height {}, not a seat process's {}: these keys cannot be its",
            b58(&seat),
            d[st::HEIGHT],
            pqtlsn_sol_wire::jorts::SEAT_HEIGHT
        ));
    }
    if keys.release_public()? != on_chain {
        // The rotation landed and the files were not swapped: finish that.
        let next = crate::keys::seed(&next_seed).ok().filter(|n| keys.public_of(n).is_ok_and(|pk| pk == on_chain));
        if next.is_none() {
            return Err(format!(
                "seat {} pins release key {}, neither {}'s nor a rotation's in progress: these are not its keys",
                b58(&seat),
                hex(&on_chain),
                RELEASE_SEED
            ));
        }
        swap(&dir, epoch.saturating_sub(1))?;
        out.line(format!("seat {}: its rotation had landed (epoch {epoch}); the keys directory now holds the new key", b58(&seat)));
        out.set("seat", b58(&seat));
        out.set("epoch", epoch);
        return Ok(());
    }
    // The current key first: held by a running `seat run` or `seat signer`, it is refused before
    // anything is written.
    let current = keys.release_key()?;
    // The new key and its expiry, kept across attempts: the current key signs one rotation only.
    let expiry = if next_seed.exists() {
        std::fs::read_to_string(&next_expiry)
            .ok()
            .and_then(|t| t.trim().parse::<u64>().ok())
            .ok_or_else(|| format!("{}: unreadable; it records the expiry the rotation in progress signs", next_expiry.display()))?
    } else {
        let expiry = ctx.chain.slot()?.checked_add(a.expiry_slots).ok_or("--expiry-slots: too far")?;
        crate::keys::new_seed(&next_seed)?;
        crate::keys::write_private(&next_expiry, format!("{expiry}\n").as_bytes())?;
        expiry
    };
    let new_pk = keys.public_of(&crate::keys::seed(&next_seed)?)?;
    let rotation = pqtlsn_sol_wire::ix::Rotation {
        program_id: ctx.base(),
        seat,
        epoch,
        new_pk_seed: new_pk[..20].try_into().expect("20"),
        new_pk_root: new_pk[20..].try_into().expect("20"),
        new_expiry: expiry,
    };
    let sig = current.rotate(&rotation).map_err(|e| format!("the current key's signature on the rotation: {e}"))?;
    drop(current);
    let payer = ctx.keypair()?;
    let ix = ctx.ix()?;
    let landed = ctx.chain.send("rotate_seat_root", &[ix.rotate_seat_root(payer.address(), seat, &new_pk, expiry, &sig)], &[&payer])?;
    out.note(landed.line());
    swap(&dir, epoch)?;
    let left = Keys::read(&dir)?.release_key()?.endorsements_left();
    out.line(format!(
        "seat {} rotated to release key {} (epoch {}, {} endorsed sessions left, expiring at slot {expiry}); restart `pqtlsn-sol seat run {}`",
        b58(&seat),
        hex(&new_pk),
        epoch + 1,
        super::count(u64::from(left)),
        a.name
    ));
    out.set("seat", b58(&seat));
    out.set("release_key", hex(&new_pk));
    out.set("epoch", epoch + 1);
    out.set("endorsements_left", left);
    out.set("expiry_slot", expiry);
    out.set("tx", landed.json());
    Ok(())
}

/// The new key becomes `release.seed`; the old one is kept as `release.<epoch>.seed` (its journal
/// beside it, named by its key).
fn swap(dir: &std::path::Path, epoch: u32) -> Res<()> {
    let mv = |from: &str, to: &str| std::fs::rename(dir.join(from), dir.join(to)).map_err(|e| format!("{}: {from} -> {to}: {e}", dir.display()));
    mv(RELEASE_SEED, &format!("release.{epoch}.seed"))?;
    mv(NEXT_RELEASE_SEED, RELEASE_SEED)?;
    let _ = std::fs::remove_file(dir.join(NEXT_RELEASE_EXPIRY));
    Ok(())
}

/// `seat expire NAME|ADDR`.
pub fn expire(g: &Global, t: Target, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    let (seat, _) = ctx.seat(&t.seat)?;
    let d = own_live_seat(&ctx, &seat)?;
    let expiry = u64_at(&d, st::EXPIRY);
    ctx.confirm(&format!(
        "End seat {}'s key now (it would attest until slot {expiry})? No release of it lands from this slot, a request it holds is not served, and this cannot be undone.",
        b58(&seat)
    ))?;
    let payer = ctx.keypair()?;
    let ix = ctx.ix()?;
    let landed = ctx.chain.send("expire_seat", &[ix.expire_seat(payer.address(), seat)], &[&payer])?;
    out.note(landed.line());
    let now = ctx.chain.owned("seat", &seat, &ctx.base()).map(|d| u64_at(&d, st::EXPIRY)).unwrap_or(expiry);
    out.line(format!("seat {} expired at slot {now}: its key attests nothing after it", b58(&seat)));
    out.set("seat", b58(&seat));
    out.set("expiry_slot", now);
    out.set("tx", landed.json());
    Ok(())
}

/// `seat close NAME|ADDR`: the account closed, and its profile entry removed (its keys stay).
pub fn close(g: &Global, t: Target, out: &mut Out) -> Res<()> {
    let mut ctx = Ctx::load(g)?;
    let (seat, entry) = ctx.seat(&t.seat)?;
    let keys = entry.and_then(|e| e.keys.clone());
    own_live_seat(&ctx, &seat)?;
    ctx.confirm(&format!("Close seat {}? Its address is never a seat again; its rent comes back to you.", b58(&seat)))?;
    let payer = ctx.keypair()?;
    let ix = ctx.ix()?;
    // An attested seat's record closes in the same transaction, once the seat is closed: its rent
    // back to the payer it names.
    let base = ctx.base();
    let record = ctx.chain.account(&crate::attest::attestation_address(&base, &seat))?.filter(|a| a.owner == base);
    let mut ixs = vec![ix.close_seat(payer.address(), seat)];
    if let Some(r) = record.as_ref().filter(|r| pqtlsn_sol_wire::attest::record_appraisal(&r.data).is_some()) {
        let at = pqtlsn_sol_wire::attest::attestation::PAYER;
        let to: Address = r.data[at..at + 32].try_into().expect("32");
        ixs.push(crate::attest::close_attestation(&base, &seat, &to));
    }
    let landed = ctx.chain.send("close_seat", &ixs, &[&payer])?;
    out.note(landed.line());
    let name = ctx.profile.seats.iter().find(|(_, s)| s.account.as_deref() == Some(b58(&seat).as_str())).map(|(n, _)| n.clone());
    if let Some(n) = &name {
        ctx.profile.seats.remove(n);
        ctx.save()?;
    }
    out.line(format!(
        "seat {} closed{}{}",
        b58(&seat),
        name.as_ref().map_or_else(String::new, |n| format!("; removed \"{n}\" from profile \"{}\"", ctx.name)),
        keys.as_ref().map_or_else(String::new, |k| format!("; its keys stay in {}", profile::expand(k).display()))
    ));
    out.set("seat", b58(&seat));
    out.set("removed", name);
    out.set("tx", landed.json());
    Ok(())
}
