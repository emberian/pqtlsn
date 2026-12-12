//! The refusal codes. An [`crate::Extractor`] stores the first one it hit as its `u8` code.

/// Why a response (or a query, or a state) was refused. The discriminant is the code stored in
/// [`crate::Extractor::err`]; `0` there means no error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Error {
    /// The [`crate::Query`] is not well formed (see [`crate::Query::validate`]).
    InvalidQuery = 1,
    /// The state holds values no sequence of feeds produces (a nonzero unknown error code or an
    /// unknown phase); only possible if the account bytes were written by something else.
    CorruptState = 2,
    /// The status line is not `HTTP/1.1 SP 3DIGIT SP reason CRLF`.
    BadStatusLine = 3,
    /// The version is not `HTTP/1.1` (`HTTP/1.0` included).
    BadVersion = 4,
    /// The status code is not 200, nor an interim 1xx before it ([`crate::interim`]): `101
    /// Switching Protocols` included, after which the stream is no HTTP.
    BadStatus = 5,
    /// The reason phrase holds a byte other than VCHAR, SP or HTAB.
    BadReason = 6,
    /// A LF not preceded by CR.
    BareLf = 7,
    /// A CR not followed by LF.
    BareCr = 8,
    /// A header line starting with SP or HTAB (obs-fold).
    ObsFold = 9,
    /// A header name that is empty or holds a non-token byte.
    BadHeaderName = 10,
    /// A header value holding a CTL (NUL included), DEL or a byte >= 0x80.
    BadHeaderValue = 11,
    /// A status or header line longer than [`crate::MAX_LINE`].
    LineTooLong = 12,
    /// More than [`crate::MAX_HEADERS`] header lines.
    TooManyHeaders = 13,
    /// `Content-Length` is not `1*DIGIT` (with optional surrounding whitespace) or overflows.
    BadContentLength = 14,
    /// A second `Content-Length`, even with the same value.
    DuplicateContentLength = 15,
    /// `Transfer-Encoding` other than exactly `chunked`.
    BadTransferEncoding = 16,
    /// A second `Transfer-Encoding`.
    DuplicateTransferEncoding = 17,
    /// Both `Content-Length` and `Transfer-Encoding`.
    ContentLengthAndTransferEncoding = 18,
    /// `Content-Encoding` other than a single `identity`.
    ContentEncoding = 19,
    /// No `Content-Type`.
    MissingContentType = 20,
    /// A second `Content-Type`.
    DuplicateContentType = 21,
    /// `Content-Type` does not start with the query's media type followed by end, `;` or OWS.
    ContentTypeMismatch = 22,
    /// `Date` is not an IMF-fixdate (exactly 29 bytes, consistent weekday, year >= 1970).
    BadDate = 23,
    /// A second `Date`.
    DuplicateDate = 24,
    /// The query requires `Date` and there is none.
    MissingDate = 25,
    /// Neither `Content-Length` nor `Transfer-Encoding: chunked`: the body would run to the close.
    CloseDelimited = 26,
    /// The body is longer than the query's `max_body`.
    BodyTooLarge = 27,
    /// A chunk-size line that is not `1*16HEXDIG CRLF`.
    BadChunkSize = 28,
    /// A chunk extension (`;` after the size).
    ChunkExtension = 29,
    /// Chunk data not followed by CRLF, or the last chunk not followed by CRLF.
    BadChunkTerminator = 30,
    /// A trailer section after the last chunk.
    Trailers = 31,
    /// A byte after the end of the message.
    TrailingBytes = 32,
    /// [`crate::Extractor::finish`] before the message was complete.
    Truncated = 33,
    /// The body is not one JSON value (RFC 8259) with surrounding whitespace.
    JsonSyntax = 34,
    /// A string escape other than `\" \\ \/ \b \f \n \r \t \uXXXX`.
    JsonBadEscape = 35,
    /// A raw control character (< 0x20) inside a string.
    JsonControlChar = 36,
    /// String content that is not UTF-8.
    JsonBadUtf8 = 37,
    /// A `\u` escape of a surrogate that is not a high-low pair.
    JsonLoneSurrogate = 38,
    /// A number outside the RFC 8259 grammar.
    JsonBadNumber = 39,
    /// A bare word other than `true`, `false`, `null`.
    JsonBadLiteral = 40,
    /// Nesting deeper than [`crate::MAX_DEPTH`].
    JsonDepth = 41,
    /// The body ended inside the JSON value (an empty body included).
    JsonIncomplete = 42,
    /// A key with a backslash escape in an object on the path.
    EscapedKeyOnPath = 43,
    /// The key the path selects appears twice in one object on the path.
    DuplicateKeyOnPath = 44,
    /// The target is an object or an array.
    TargetNotScalar = 45,
    /// The target's JSON type is not the query's expected type.
    TargetTypeMismatch = 46,
    /// The target's raw token is longer than [`crate::MAX_VALUE`] bytes.
    TargetTooLong = 47,
    /// The path selects nothing.
    TargetNotFound = 48,
    /// The path selected a second value (cannot happen with the rules above; checked anyway).
    DuplicateTarget = 49,
    /// Byte-range extraction past the end of the body.
    BodyTooShort = 50,
    /// A list query's array has fewer elements than its range reaches.
    ListTooShort = 51,
    /// A list query's array has more than 65,535 elements (its output counts them in a u16).
    ListTooLong = 52,
    /// A `Content-Length` or `Transfer-Encoding` in an interim (1xx) response, which RFC 9110
    /// section 8.6 and RFC 9112 section 6.1 forbid a server to send: an interim response ends with
    /// its header section, and a framing header in one is a server that frames otherwise.
    InterimFraming = 53,
}

impl Error {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<Error> {
        use Error::*;
        Some(match code {
            1 => InvalidQuery,
            2 => CorruptState,
            3 => BadStatusLine,
            4 => BadVersion,
            5 => BadStatus,
            6 => BadReason,
            7 => BareLf,
            8 => BareCr,
            9 => ObsFold,
            10 => BadHeaderName,
            11 => BadHeaderValue,
            12 => LineTooLong,
            13 => TooManyHeaders,
            14 => BadContentLength,
            15 => DuplicateContentLength,
            16 => BadTransferEncoding,
            17 => DuplicateTransferEncoding,
            18 => ContentLengthAndTransferEncoding,
            19 => ContentEncoding,
            20 => MissingContentType,
            21 => DuplicateContentType,
            22 => ContentTypeMismatch,
            23 => BadDate,
            24 => DuplicateDate,
            25 => MissingDate,
            26 => CloseDelimited,
            27 => BodyTooLarge,
            28 => BadChunkSize,
            29 => ChunkExtension,
            30 => BadChunkTerminator,
            31 => Trailers,
            32 => TrailingBytes,
            33 => Truncated,
            34 => JsonSyntax,
            35 => JsonBadEscape,
            36 => JsonControlChar,
            37 => JsonBadUtf8,
            38 => JsonLoneSurrogate,
            39 => JsonBadNumber,
            40 => JsonBadLiteral,
            41 => JsonDepth,
            42 => JsonIncomplete,
            43 => EscapedKeyOnPath,
            44 => DuplicateKeyOnPath,
            45 => TargetNotScalar,
            46 => TargetTypeMismatch,
            47 => TargetTooLong,
            48 => TargetNotFound,
            49 => DuplicateTarget,
            50 => BodyTooShort,
            51 => ListTooShort,
            52 => ListTooLong,
            53 => InterimFraming,
            _ => return None,
        })
    }
}
