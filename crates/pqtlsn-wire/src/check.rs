//! The response check's commit rule (`pqtlsn_mpc::respcheck`): which committed response records
//! a session that ran the check stands behind, and after which of them the server's next traffic
//! secret applies. The prover applies it to the check's verdicts before it commits (and the check
//! itself to know which key reads the next record); an application that opens what was committed
//! applies the same rule to it, so both judge, and both move to the next key, by this code.
//!
//! A server `KeyUpdate` is followed only as a record whose whole inner plaintext is the message
//! ([`key_update`]): the check sees that much of a record (one bit, `resp_key_update`) and nothing
//! of how handshake messages are framed across records. A `KeyUpdate` sharing its record with
//! another message, or split across records, moves neither side, so both read the next record
//! under the same key; a server that sent one gets its next records refused by the check.
//!
//! A session follows at most [`MAX_FOLLOWED_KEY_UPDATES`] of them: each costs the check a key
//! schedule in the computation (`pqtlsn_mpc::respcheck`), which the fee prices that many times
//! (`pqtlsn_sol_wire::fees`). A lone `KeyUpdate` past them passes as a handshake record and moves
//! neither side, as one sharing its record does: the records a TLS server seals after it under its
//! next key fail under the old one, so an honest prover commits none of them, and records sealed
//! under the old key are the server's (`STALE_KEY` on-chain, nobody's fault). The count is in the
//! rule's state, so the check and an opening application stop following at the same record.

/// The check's bit for every record's tag and content type ([`crate::table::Check::Tags`]).
pub const TAGS: u8 = 1;
/// The check's bit for a final authenticated `close_notify` (with [`TAGS`]:
/// [`crate::table::Check::TagsAndClose`]).
pub const CLOSE: u8 = 2;

/// A committed record fails its tag.
pub const BAD_TAG: u32 = 1;
/// A committed record's last plaintext byte is zero (padding hides its type from the check).
pub const PADDED: u32 = 2;
/// A content type other than handshake, application data and a `close_notify`.
pub const CONTENT_TYPE: u32 = 3;
/// An alert record that is not a 3-byte `close_notify` (a fatal alert, or malformed).
pub const ALERT: u32 = 4;
/// A record committed after the `close_notify`.
pub const AFTER_CLOSE: u32 = 5;
/// Under [`CLOSE`], the committed records do not end in a `close_notify`.
pub const NO_CLOSE: u32 = 6;

/// [`step`]'s state bit: a `close_notify` passed.
pub const CLOSED: u32 = 1 << 31;
/// [`step`]'s state bit, set only by the record just judged: it is a server `KeyUpdate`
/// ([`key_update`]) the rule follows, so the next record is read under the next traffic secret,
/// from sequence number 0 (RFC 8446 section 7.2). See [`updates`].
pub const UPDATE: u32 = 1 << 30;
/// The most server `KeyUpdate`s one response's rule follows (module documentation). The owner's
/// number to move: no server measured sent one (36 connections, a 50 MB download among them), and
/// each followed one costs a checked session about 200,507 AND gates of key schedule and a segment
/// more of the check, which the fee prices this many times.
pub const MAX_FOLLOWED_KEY_UPDATES: u32 = 2;
/// Where [`step`]'s state counts the `KeyUpdate`s it followed ([`followed`]): two bits.
const FOLLOWED_SHIFT: u32 = 28;
const FOLLOWED: u32 = 3 << FOLLOWED_SHIFT;
const _: () = assert!(MAX_FOLLOWED_KEY_UPDATES <= FOLLOWED >> FOLLOWED_SHIFT, "the count fits its bits");
/// The largest record index a refusal names (the bits below the count).
const INDEX_MAX: u32 = 0x0f_ffff;

/// Whether a record's whole inner plaintext (content then type, padding included) is one
/// `KeyUpdate` and nothing else: type 24, length 1, `request_update` 0 or 1, content type 22
/// (handshake). The one predicate the check computes in the computation
/// (`PqTlsn.Circuit.RespCheck.keyUpdateInner`, `respKeyUpdate_eval`) and an opening application
/// computes on the decrypted record. It does not depend on the record layer's AEAD.
#[must_use]
pub const fn key_update(inner: &[u8]) -> bool {
    matches!(inner, [24, 0, 0, 1, 0 | 1, 22])
}

/// Whether an alert's content (`level, description`, the inner plaintext less its type byte) is
/// `close_notify`: two bytes, description 0. Its level is not part of it: in TLS 1.3 an alert's
/// description says what it is and the level "can safely be ignored" (RFC 8446 section 6). The
/// one predicate the commit rule, the receipt's decryption and an opening application use.
#[must_use]
pub const fn close_notify(alert: &[u8]) -> bool {
    matches!(alert, [_, 0])
}

/// The rule, one record at a time. `rule` starts at 0; a record is `index` with its tag valid or
/// not, its last inner-plaintext byte `last` (the content type unless it was padded),
/// `close_notify` whether its inner plaintext is the three bytes of an alert with description 0,
/// and `key_update` whether its tag is valid and its inner plaintext is one `KeyUpdate`
/// ([`key_update`]). Handshake and application data pass; a `KeyUpdate` passes and, while fewer
/// than [`MAX_FOLLOWED_KEY_UPDATES`] were followed, sets [`UPDATE`] for the next record alone and
/// counts itself ([`followed`]); a `close_notify` closes ([`CLOSED`]); anything after it, or
/// anything else, is refused: `index << 8 | kind` (kinds [`BAD_TAG`] to [`AFTER_CLOSE`]), which
/// stays.
#[must_use]
pub const fn step(rule: u32, index: u32, tag_ok: bool, last: u8, close_notify: bool, key_update: bool) -> u32 {
    let rule = rule & !UPDATE;
    if refusal(rule) != 0 {
        return rule;
    }
    let kind = if !tag_ok {
        BAD_TAG
    } else if rule & CLOSED != 0 {
        AFTER_CLOSE
    } else {
        match last {
            22 if key_update && followed(rule) < MAX_FOLLOWED_KEY_UPDATES => return (rule + (1 << FOLLOWED_SHIFT)) | UPDATE,
            22 | 23 => 0,
            21 if close_notify => return rule | CLOSED,
            21 => ALERT,
            0 => PADDED,
            _ => CONTENT_TYPE,
        }
    };
    if kind == 0 {
        rule
    } else {
        rule | kind | (if index < INDEX_MAX { index } else { INDEX_MAX }) << 8
    }
}

/// Whether the record [`step`] just judged into `rule` moves the server to its next traffic
/// secret: the next record is read under it, numbered from 0. The check derives the next key
/// on this, and so does an opening application; nothing else moves either.
#[must_use]
pub const fn updates(rule: u32) -> bool {
    rule & UPDATE != 0
}

/// The server `KeyUpdate`s the rule followed in a [`step`] state, at most
/// [`MAX_FOLLOWED_KEY_UPDATES`].
#[must_use]
pub const fn followed(rule: u32) -> u32 {
    (rule & FOLLOWED) >> FOLLOWED_SHIFT
}

/// The refusal's kind in a [`step`] state (0 none).
#[must_use]
pub const fn refusal(rule: u32) -> u32 {
    rule & 0xff
}

/// The rule's verdict on all `records` (at least one) judged into `rule` under the check bits
/// `check` ([`TAGS`], [`CLOSE`]): `Some(index << 8 | kind)` for the first refusal, or under
/// [`CLOSE`] `Some(last << 8 | NO_CLOSE)` for records that do not end in a `close_notify`; `None`
/// when the rule admits them (or there is no check). `over`: the records cross the request's
/// declared limit at their last record ([`crate::records::Over::Crossed`]); the server sent more
/// than the limit, so the stream was cut there by the rule and [`NO_CLOSE`] does not apply.
#[must_use]
pub const fn verdict(rule: u32, records: u32, check: u8, over: bool) -> Option<u32> {
    if check & TAGS == 0 {
        return None;
    }
    if refusal(rule) != 0 {
        return Some(rule & !(CLOSED | UPDATE | FOLLOWED));
    }
    if check & CLOSE != 0 && rule & CLOSED == 0 && !over {
        let last = records.saturating_sub(1);
        return Some(NO_CLOSE | (if last < INDEX_MAX { last } else { INDEX_MAX }) << 8);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two `KeyUpdate` records, and every inner plaintext one byte away from them (another
    /// value at any position, a byte more, a byte fewer, padding): only the two.
    #[test]
    fn a_key_update_is_exactly_the_lone_message() {
        for b in [0u8, 1] {
            let ku = [24, 0, 0, 1, b, 22];
            assert!(key_update(&ku));
            for at in 0..6 {
                for v in 0..=255u8 {
                    let mut x = ku;
                    x[at] = v;
                    assert_eq!(key_update(&x), x == [24, 0, 0, 1, 0, 22] || x == [24, 0, 0, 1, 1, 22], "{x:?}");
                }
            }
            assert!(!key_update(&[24, 0, 0, 1, b, 0, 22]), "a byte between the message and the type");
            assert!(!key_update(&[24, 0, 0, 1, b, 22, 0]), "padded");
            assert!(!key_update(&[24, 0, 0, 1, b]), "no type byte");
            assert!(!key_update(&[4, 0, 0, 1, 0, 24, 0, 0, 1, b, 22]), "after a ticket in one record");
        }
    }

    /// [`UPDATE`] is set by an admitted `KeyUpdate` record for the next record alone; the same
    /// record judged without its `key_update` fact (the control) passes as handshake and moves
    /// nothing; a refused stream, or one past its `close_notify`, moves nothing; the refusal a
    /// `KeyUpdate` leads to names its index and carries no [`UPDATE`] into the verdict.
    #[test]
    fn the_rule_moves_the_key_after_an_admitted_key_update_only() {
        let after = step(step(0, 0, true, 23, false, false), 1, true, 22, false, true);
        assert!(updates(after));
        assert_eq!(refusal(after), 0);
        let next = step(after, 2, true, 23, false, false);
        assert!(!updates(next), "for the next record alone");
        assert_eq!((refusal(next), followed(next), next & CLOSED), (0, 1, 0));
        assert!(!updates(step(0, 1, true, 22, false, false)), "control: a handshake record that is not one");
        assert!(!updates(step(step(0, 0, false, 0, false, false), 1, true, 22, false, true)), "after a refusal");
        let closed = step(0, 0, true, 21, true, false);
        let late = step(closed, 1, true, 22, false, true);
        assert!(!updates(late) && refusal(late) == AFTER_CLOSE, "after close_notify");
        // A refusal right after an update: its index, without the update bit.
        let bad = step(after, 2, false, 0, false, false);
        assert_eq!(verdict(bad, 3, TAGS, false), Some(2 << 8 | BAD_TAG));
        // An update as the last record, under CLOSE: no close_notify.
        assert_eq!(verdict(after, 2, TAGS | CLOSE, false), Some(1 << 8 | NO_CLOSE));
        assert_eq!(verdict(after, 2, TAGS, false), None);
        // The index a refusal names stops below the count.
        assert_eq!(step(0, u32::MAX, false, 0, false, false), BAD_TAG | INDEX_MAX << 8);
        assert!(!updates(step(0, u32::MAX, false, 0, false, false)));
    }

    /// Three lone `KeyUpdate`s, each between application records: the rule follows the first
    /// [`MAX_FOLLOWED_KEY_UPDATES`] (two) and not the third, which passes as a handshake record;
    /// the record after the third is then read under the second update's key, so a TLS server's
    /// record there fails its tag and the verdict names it. A refusal after the count, at the
    /// largest index, keeps the count out of the code; the count is no fact of the stream past it.
    #[test]
    fn the_rule_follows_at_most_two_key_updates() {
        assert_eq!(MAX_FOLLOWED_KEY_UPDATES, 2);
        let mut rule = 0;
        let mut moved = [false; 7];
        for i in 0..7u32 {
            rule = step(rule, i, true, if i % 2 == 1 { 22 } else { 23 }, false, i % 2 == 1);
            assert_eq!(refusal(rule), 0, "record {i}");
            moved[i as usize] = updates(rule);
        }
        assert_eq!(moved, [false, true, false, true, false, false, false], "the third update (record 5) is not followed");
        assert_eq!(followed(rule), 2);
        // Record 7, sealed by a TLS server under the third update's key, read under the second's.
        let bad = step(rule, 7, false, 0, false, false);
        assert_eq!(verdict(bad, 8, TAGS, false), Some(7 << 8 | BAD_TAG));
        assert_eq!(verdict(step(rule, 7, true, 21, true, false), 8, TAGS | CLOSE, false), None, "closed under the old key: the rule's own pass");
        let far = step(rule, u32::MAX, false, 0, false, false);
        assert_eq!(verdict(far, u32::MAX, TAGS, false), Some(INDEX_MAX << 8 | BAD_TAG));
        // The control: with the count below the cap the same record is followed.
        assert!(updates(step(step(0, 0, true, 22, false, true), 1, true, 22, false, true)));
    }
}
