//! The response check's commit rule (`pqtlsn_mpc::respcheck`): which committed response records
//! a session that ran the check stands behind. The prover applies it to the check's verdicts
//! before it commits; an application that opens what was committed applies the same rule to it,
//! so both judge by this code.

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

/// Whether an alert's content (`level, description`, the inner plaintext less its type byte) is
/// `close_notify`: two bytes, description 0. Its level is not part of it: in TLS 1.3 an alert's
/// description says what it is and the level "can safely be ignored" (RFC 8446 section 6). The
/// one predicate the commit rule, the receipt's decryption and an opening application use.
#[must_use]
pub const fn close_notify(alert: &[u8]) -> bool {
    matches!(alert, [_, 0])
}

/// The rule, one record at a time. `rule` starts at 0; a record is `index` with its tag valid or
/// not, its last inner-plaintext byte `last` (the content type unless it was padded), and
/// `close_notify` whether its inner plaintext is the three bytes of an alert with description 0.
/// Handshake and application data pass; a `close_notify` closes ([`CLOSED`]); anything after it,
/// or anything else, is refused: `index << 8 | kind` (kinds [`BAD_TAG`] to [`AFTER_CLOSE`]), which
/// stays.
#[must_use]
pub const fn step(rule: u32, index: u32, tag_ok: bool, last: u8, close_notify: bool) -> u32 {
    if refusal(rule) != 0 {
        return rule;
    }
    let kind = if !tag_ok {
        BAD_TAG
    } else if rule & CLOSED != 0 {
        AFTER_CLOSE
    } else {
        match last {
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
        rule | kind | (if index < 0x7f_ffff { index } else { 0x7f_ffff }) << 8
    }
}

/// The refusal's kind in a [`step`] state (0 none).
#[must_use]
pub const fn refusal(rule: u32) -> u32 {
    rule & 0xff
}

/// The rule's verdict on all `records` (at least one) judged into `rule` under the check bits
/// `check` ([`TAGS`], [`CLOSE`]): `Some(index << 8 | kind)` for the first refusal, or under
/// [`CLOSE`] `Some(last << 8 | NO_CLOSE)` for records that do not end in a `close_notify`; `None`
/// when the rule admits them (or there is no check).
#[must_use]
pub const fn verdict(rule: u32, records: u32, check: u8) -> Option<u32> {
    if check & TAGS == 0 {
        return None;
    }
    if refusal(rule) != 0 {
        return Some(rule & !CLOSED);
    }
    if check & CLOSE != 0 && rule & CLOSED == 0 {
        let last = records.saturating_sub(1);
        return Some(NO_CLOSE | (if last < 0x7f_ffff { last } else { 0x7f_ffff }) << 8);
    }
    None
}
