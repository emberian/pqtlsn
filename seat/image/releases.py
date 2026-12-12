#!/usr/bin/env python3
"""The released seat images and the platforms they are accepted on (RELEASES.json), each verified from its evidence.

    releases.py lint [RELEASES.json]
        every entry is well formed and verified from the evidence it names (below). One line per problem and exit
        status 1, or a one-line summary and exit status 0. Evidence paths are relative to the file's directory.
    releases.py check <deployment> <commit> <build output directory>
        the build in that directory (build.sh's SHA256SUMS, measure.json, gpt.bin, inputs.txt) is the released image
        of that deployment and commit: the same seat.efi, the same RTMR2 (measure.json's rtmr2_model_with_vtpm), the
        same RTMR1 (eventlog.py's predicted_rtmr1 from the build's gpt.bin and measure.json, under the firmware's own
        RTMR1 events from the event log of every platform not withdrawn: each must give the release's RTMR1). Prints
        the image hash. Exit status 0: the same; 1: it differs; 2: no such release.

Measurement version 3 (pqtlsn_attest::binding) measures a seat by two hashes:

    image    = SHA-256("pqtlsn/image/v3" || RTMR1 || RTMR2 || RTMR3 || MRCONFIGID || MROWNERCONFIG)
               what the image's build fixes, the same on every platform
    platform = SHA-256("pqtlsn/platform/v3" || MRTD || RTMR0 || TDATTRIBUTES || XFAM)
               firmware, VM configuration and ACPI tables, the host's TD settings: only a boot shows it

A consumer accepts a seat when its image is one of the consumer's images, its platform one of its platforms, and its
TCB meets Intel's floors. Registers are 96 lowercase hex digits, TDATTRIBUTES and XFAM 16, hashes 64.

The file (format 3):

    {"format": 3, "about": "...",
     "images": [                                 one per (deployment, commit)
      {"deployment": "devnet-public", "commit": "<40 hex>", "date": "YYYY-MM-DD",
       "seat_efi_sha256": "<64 hex>",            what a rebuild must give
       "rtmr1": "<96 hex>", "rtmr2": "<96 hex>", "rtmr3": "<96 zeros>", "mrconfigid": "<96 zeros>",
       "mrownerconfig": "<96 zeros>",
       "image": "<64 hex>",
       "seen": ["<quote file>", ...],            optional: quotes of boots of this image
       "withdrawn": {"date": "YYYY-MM-DD", "reason": "..."}}],      optional: no longer to be accepted
     "platforms": [                              one per platform seen on real hardware, whatever image it ran
      {"name": "<machine type>/<first 8 hex of MRTD>", "cloud": "gcp", "machine_type": "c4-standard-2",
       "first_seen": "YYYY-MM-DD",
       "mrtd": "<96 hex>", "rtmr0": "<96 hex>", "td_attributes": "<16 hex>", "xfam": "<16 hex>",
       "platform": "<64 hex>",
       "evidence": {"quote": "<file>", "event_log": "<file>", "collateral": "<file>", "checked_at": <unix seconds>,
                    "launch_endorsement": "<file>"},
       "withdrawn": {...}}]}

What lint verifies, trusting nothing the file states:

  - an image entry: its image hash, recomputed from its registers; each `seen` quote passes the quote check below and
    reports the entry's RTMR1, RTMR2, RTMR3, MRCONFIGID and MROWNERCONFIG; its deployment exists (deployments/<name>/
    profiles.toml).
  - a platform entry: its quote passes the quote check and reports the entry's MRTD, RTMR0, TDATTRIBUTES and XFAM;
    its platform hash, recomputed; its event log replays (eventlog.py) to the quote's RTMR0, RTMR1, RTMR2 and RTMR3;
    its collateral is dcap-qvl JSON whose tcb_info is signed by a certificate Intel's SGX Root CA signed and names
    the FMSPC of the quote's PCK certificate, and `checked_at` lies within that tcb_info's issueDate..nextUpdate;
    its launch endorsement is Google's for the MRTD: signed by a certificate Google's pinned root signed, valid at
    `checked_at`, its signed TDX measurements including the MRTD (the rule above check_launch_endorsement).
  - the quote check, an implementation apart from the Rust checker: the PCK chain is a leaf, a CA and Intel's SGX
    Root CA (the key pinned below), each certificate signed by the next; the QE report signed by the PCK key, binding
    the attestation key (REPORTDATA = SHA-256(attestation key || QE auth data) || 32 zero bytes), Intel's TD QE
    (MRSIGNER, ISVPRODID 2), not a debug enclave; the TD report signed by the attestation key; not a debug TD.
  - no image listed twice for a (deployment, commit), no platform twice by name or by hash; every `withdrawn` exactly
    a date not before the entry's own and a reason.

What it leaves to the Rust tool: the TCB status, the QE identity and revocation, judged against the collateral at
`checked_at` (`pqtlsn-sol measurements follow`, which runs pqtlsn_attest::host::check_quote then). No dependencies
beyond Python 3.
"""
import base64
import datetime
import hashlib
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import eventlog  # noqa: E402

# sol/attest/src/lib.rs INTEL_SGX_ROOT_CA_KEY: the public key (x || y) of Intel's SGX Root CA.
INTEL_SGX_ROOT_CA_KEY = bytes.fromhex(
    "0ba9c4c0c0c86193a3fe23d6b02cda10a8bbd4e88e48b4458561a36e705525f5"
    "67918e2edc88e40d860bd0cc4ee26aacc988e505a953558c453f6b0904ae7394")
# sol/attest/src/quote.rs INTEL_QE_VENDOR_ID.
INTEL_QE_VENDOR_ID = bytes.fromhex("939a7233f79c4ca9940a0db3957f0607")
# Intel's TD quoting enclave: its signer and product ID.
TD_QE_MRSIGNER = bytes.fromhex("dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5")
TD_QE_ISVPRODID = 2
ZERO48 = "0" * 96

# ---------------------------------------------------------------------------------------------------------------
# ECDSA P-256 with SHA-256, affine coordinates.

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _mul(k, pt):
    acc = None
    for bit in bin(k)[2:]:
        acc = _add(acc, acc)
        if bit == "1":
            acc = _add(acc, pt)
    return acc


def ecdsa_verify(key, msg, r, s):
    """Whether (r, s) is a P-256 ECDSA signature of SHA-256(msg) under the public key `key` (x || y, 64 bytes)."""
    if len(key) != 64 or not (0 < r < N and 0 < s < N):
        return False
    q = (int.from_bytes(key[:32], "big"), int.from_bytes(key[32:], "big"))
    if not (q[0] < P and q[1] < P and (q[1] ** 2 - q[0] ** 3 + 3 * q[0] - B) % P == 0):
        return False
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = pow(s, N - 2, N)
    x = _add(_mul(e * w % N, G), _mul(r * w % N, q))
    return x is not None and x[0] % N == r


def ecdsa_verify_raw(key, msg, sig):
    """`sig` as r || s, 32 bytes each."""
    return len(sig) == 64 and ecdsa_verify(key, msg, int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))


# ---------------------------------------------------------------------------------------------------------------
# DER and X.509, as far as a PCK chain needs.

class Refused(Exception):
    pass


def oid(dotted):
    """The DER contents of an OBJECT IDENTIFIER."""
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for v in parts[2:]:
        chunk = [v & 0x7F]
        v >>= 7
        while v:
            chunk.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(chunk))
    return bytes(out)


OID_EC_PUBLIC_KEY = oid("1.2.840.10045.2.1")
OID_PRIME256V1 = oid("1.2.840.10045.3.1.7")
OID_ECDSA_SHA256 = oid("1.2.840.10045.4.3.2")
OID_SGX_EXTENSION = oid("1.2.840.113741.1.13.1")
OID_SGX_FMSPC = oid("1.2.840.113741.1.13.1.4")


def tlv(b, at, end=None):
    """(tag, start of the element, start of its contents, end) of the DER element at `at`."""
    end = len(b) if end is None else end
    if at + 2 > end or b[at] & 0x1F == 0x1F:
        raise Refused("DER: a truncated element or a multi-byte tag")
    tag, n, c = b[at], b[at + 1], at + 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4 or c + k > end:
            raise Refused("DER: length")
        n, c = int.from_bytes(b[c:c + k], "big"), c + k
    if c + n > end:
        raise Refused("DER: an element runs past its parent")
    return tag, at, c, c + n


def items(b, start, end):
    """The elements in b[start:end]: each (tag, start, contents start, end)."""
    out = []
    while start < end:
        t = tlv(b, start, end)
        out.append(t)
        start = t[3]
    return out


def expect(t, tag, what):
    if t[0] != tag:
        raise Refused(f"DER: {what} is not tag {tag:#x}")
    return t


def der_uint(b, t):
    expect(t, 0x02, "INTEGER")
    v = b[t[2]:t[3]]
    if not v or v[0] & 0x80:
        raise Refused("DER: not a positive INTEGER")
    return int.from_bytes(v, "big")


class Cert:
    """An X.509 certificate with an ECDSA P-256 key, signed with ECDSA/SHA-256."""

    def __init__(self, der):
        top = expect(tlv(der, 0), 0x30, "Certificate")
        if top[3] != len(der):
            raise Refused("certificate: bytes after it")
        parts = items(der, top[2], top[3])
        if len(parts) != 3:
            raise Refused("certificate: not tbsCertificate, signatureAlgorithm, signatureValue")
        tbs, alg, sig = parts
        expect(tbs, 0x30, "tbsCertificate")
        self.tbs = der[tbs[1]:tbs[3]]
        if self._alg(der, alg) != OID_ECDSA_SHA256:
            raise Refused("certificate: not signed with ECDSA/SHA-256")
        expect(sig, 0x03, "signatureValue")
        if der[sig[2]] != 0:
            raise Refused("certificate: signature BIT STRING has unused bits")
        rs = expect(tlv(der, sig[2] + 1, sig[3]), 0x30, "ECDSA-Sig-Value")
        r_s = items(der, rs[2], rs[3])
        if rs[3] != sig[3] or len(r_s) != 2:
            raise Refused("certificate: signature is not two INTEGERs")
        self.r, self.s = der_uint(der, r_s[0]), der_uint(der, r_s[1])
        f = items(der, tbs[2], tbs[3])
        if f and f[0][0] == 0xA0:
            f = f[1:]
        if len(f) < 6:
            raise Refused("certificate: tbsCertificate too short")
        serial, inner_alg, issuer, _validity, subject, spki = f[:6]
        expect(serial, 0x02, "serialNumber")
        if self._alg(der, inner_alg) != OID_ECDSA_SHA256:
            raise Refused("certificate: tbsCertificate names another signature algorithm")
        self.issuer = der[issuer[1]:issuer[3]]
        self.subject = der[subject[1]:subject[3]]
        expect(spki, 0x30, "subjectPublicKeyInfo")
        ka, kb = items(der, spki[2], spki[3])
        ids = [der[t[2]:t[3]] for t in items(der, *expect(ka, 0x30, "AlgorithmIdentifier")[2:])]
        if ids != [OID_EC_PUBLIC_KEY, OID_PRIME256V1]:
            raise Refused("certificate: not a P-256 key")
        expect(kb, 0x03, "subjectPublicKey")
        if der[kb[2]:kb[2] + 2] != b"\x00\x04" or kb[3] - kb[2] != 66:
            raise Refused("certificate: not an uncompressed P-256 point")
        self.key = der[kb[2] + 2:kb[3]]
        self.extensions = []
        for t in f[6:]:
            if t[0] == 0xA3:
                seq = expect(tlv(der, t[2], t[3]), 0x30, "Extensions")
                for e in items(der, seq[2], seq[3]):
                    e_items = items(der, *expect(e, 0x30, "Extension")[2:])
                    value = expect(e_items[-1], 0x04, "extnValue")
                    self.extensions.append((der[e_items[0][2]:e_items[0][3]], der[value[2]:value[3]]))

    @staticmethod
    def _alg(der, t):
        a = items(der, *expect(t, 0x30, "AlgorithmIdentifier")[2:])
        return der[a[0][2]:a[0][3]] if a and a[0][0] == 0x06 else None

    def signed_by(self, key):
        return ecdsa_verify(key, self.tbs, self.r, self.s)

    def fmspc(self):
        """The FMSPC (6 bytes) in an Intel PCK certificate's SGX extension."""
        for ext_oid, value in self.extensions:
            if ext_oid == OID_SGX_EXTENSION:
                seq = expect(tlv(value, 0), 0x30, "SGX extension")
                for entry in items(value, seq[2], seq[3]):
                    pair = items(value, *expect(entry, 0x30, "SGX extension entry")[2:])
                    if len(pair) == 2 and pair[0][0] == 0x06 and value[pair[0][2]:pair[0][3]] == OID_SGX_FMSPC:
                        return value[expect(pair[1], 0x04, "FMSPC")[2]:pair[1][3]]
        raise Refused("the PCK certificate has no FMSPC")


def pem_certs(text):
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.S)
    try:
        return [Cert(base64.b64decode(b"".join(blk.split()), validate=True)) for blk in blocks]
    except ValueError as e:
        raise Refused(f"PEM: {e}") from None


def chain_to_intel(certs, what):
    """`certs` is [..., root]: each signed by the next, the root's key Intel's SGX Root CA key."""
    if certs[-1].key != INTEL_SGX_ROOT_CA_KEY:
        raise Refused(f"{what}: the root is not Intel's SGX Root CA")
    for child, parent in zip(certs, certs[1:]):
        if child.issuer != parent.subject:
            raise Refused(f"{what}: a certificate's issuer is not the next one's subject")
        if not child.signed_by(parent.key):
            raise Refused(f"{what}: a certificate's signature does not verify under the next one's key")


# ---------------------------------------------------------------------------------------------------------------
# Google's launch endorsement of a firmware (gce-tcb-verifier, proto/endorsement.proto), the same rule as
# sol/client/src/endorsement.rs.
#
# An endorsement vouches for MRTD m at time t iff
#   - it is protobuf: VMLaunchEndorsement holds serialized_uefi_golden (1) and signature (2), each exactly once; the
#     golden (VMGoldenMeasurement) holds cert (4) and tdx (8) exactly once; tdx (VMTdx) holds measurements (2), each
#     holding mrtd (3) at most once. Other fields of the wire types 0, 1, 2 and 5 are skipped.
#   - cert is an X.509 v3 certificate whose signature algorithm, inside and outside the signed part, is exactly
#     RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt; its issuer is the pinned root's subject, byte for byte;
#     its signature verifies under the root's key; t lies in its validity and in the root's; its key is rsaEncryption
#     with a modulus of 2048 to 8192 bits and an odd exponent of 3 to 2^33 - 1.
#   - signature is RSASSA-PSS/SHA-256 (salt 32) over the golden's bytes under cert's key, exactly the modulus' length.
#   - one of tdx's measurements has mrtd m.
# The golden's ca_bundle is not read: the root is Google's published one, pinned below, never one the endorsement
# brings.

# Google's root for these endorsements, as served on 2026-12-12 (fetched once, 16:43:35Z) from
# https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt (gce-tcb-verifier's gcetcbendorsement.DefaultRootURL), DER,
# identical to the ca_bundle of both endorsements in gcp-2026-12-12/. CN=GCE-cc-tcb-root, serial 1, RSA-4096,
# 2023-10-16 to 2048-10-15.
GCE_TCB_ROOT_FILE = os.path.join(HERE, "gce-cc-tcb-root_1.crt")
GCE_TCB_ROOT_SHA256 = "e876bc6978bf4f3da445f98a0a82363c8c0bae5a1fc033c6df65846a6cb0f18c"

OID_RSA_ENCRYPTION = oid("1.2.840.113549.1.1.1")
# AlgorithmIdentifier { id-RSASSA-PSS, { sha256, mgf1(sha256), saltLength 32 } }, the one encoding accepted.
RSA_PSS_SHA256_ALG = bytes.fromhex(
    "3041" "06092a864886f70d01010a" "3034"
    "a00f" "300d06096086480165030402010500"
    "a11c" "301a06092a864886f70d010108" "300d06096086480165030402010500"
    "a203" "020120")


def x509_time(der, t):
    """Unix seconds of an X.509 Time (UTCTime YYMMDDHHMMSSZ or GeneralizedTime YYYYMMDDHHMMSSZ)."""
    s = der[t[2]:t[3]].decode("ascii", "replace")
    try:
        if t[0] == 0x17 and len(s) == 13:
            yy = int(s[:2])
            s = ("20" if yy < 50 else "19") + s
        elif t[0] != 0x18 or len(s) != 15:
            raise ValueError
        d = datetime.datetime.strptime(s, "%Y%m%d%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        raise Refused("certificate: a validity time") from None
    return int(d.timestamp())


def mgf1_sha256(seed, n):
    out = b""
    for i in range((n + 31) // 32):
        out += hashlib.sha256(seed + i.to_bytes(4, "big")).digest()
    return out[:n]


def rsa_pss_sha256_verify(n, e, msg, sig):
    """Whether `sig` is RSASSA-PSS (RFC 8017 9.1.2: SHA-256, MGF1-SHA-256, salt 32) of `msg` under (n, e)."""
    k = (n.bit_length() + 7) // 8
    if len(sig) != k or int.from_bytes(sig, "big") >= n:
        return False
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    if em[:k - em_len] != bytes(k - em_len):
        return False
    em = em[k - em_len:]
    h_len = s_len = 32
    if em_len < h_len + s_len + 2 or em[-1] != 0xBC:
        return False
    masked, h = em[:em_len - h_len - 1], em[em_len - h_len - 1:-1]
    top = 8 * em_len - em_bits
    if top and masked[0] >> (8 - top):
        return False
    db = bytearray(a ^ b for a, b in zip(masked, mgf1_sha256(h, len(masked))))
    if top:
        db[0] &= 0xFF >> top
    pad = em_len - h_len - s_len - 2
    if db[:pad] != bytes(pad) or db[pad] != 1:
        return False
    salt = bytes(db[pad + 1:])
    return hashlib.sha256(bytes(8) + hashlib.sha256(msg).digest() + salt).digest() == h


class RsaPssCert:
    """An X.509 v3 certificate signed with RSASSA-PSS/SHA-256 (salt 32) and holding an RSA key."""

    def __init__(self, der):
        top = expect(tlv(der, 0), 0x30, "Certificate")
        if top[3] != len(der):
            raise Refused("certificate: bytes after it")
        parts = items(der, top[2], top[3])
        if len(parts) != 3:
            raise Refused("certificate: not tbsCertificate, signatureAlgorithm, signatureValue")
        tbs, alg, sig = parts
        self.tbs = der[expect(tbs, 0x30, "tbsCertificate")[1]:tbs[3]]
        if der[alg[1]:alg[3]] != RSA_PSS_SHA256_ALG:
            raise Refused("certificate: not signed with RSASSA-PSS/SHA-256, salt 32")
        expect(sig, 0x03, "signatureValue")
        if der[sig[2]] != 0:
            raise Refused("certificate: signature BIT STRING has unused bits")
        self.sig = der[sig[2] + 1:sig[3]]
        f = items(der, tbs[2], tbs[3])
        if len(f) < 7 or f[0][0] != 0xA0 or der[f[0][2]:f[0][3]] != b"\x02\x01\x02":
            raise Refused("certificate: not X.509 v3")
        _version, serial, inner_alg, issuer, validity, subject, spki = f[:7]
        expect(serial, 0x02, "serialNumber")
        if der[inner_alg[1]:inner_alg[3]] != RSA_PSS_SHA256_ALG:
            raise Refused("certificate: tbsCertificate names another signature algorithm")
        self.issuer = der[expect(issuer, 0x30, "issuer")[1]:issuer[3]]
        self.subject = der[expect(subject, 0x30, "subject")[1]:subject[3]]
        times = items(der, *expect(validity, 0x30, "Validity")[2:])
        if len(times) != 2:
            raise Refused("certificate: validity is not two times")
        self.not_before, self.not_after = x509_time(der, times[0]), x509_time(der, times[1])
        ka, kb = items(der, *expect(spki, 0x30, "subjectPublicKeyInfo")[2:])
        ids = items(der, *expect(ka, 0x30, "AlgorithmIdentifier")[2:])
        if [(t[0], der[t[2]:t[3]]) for t in ids] != [(0x06, OID_RSA_ENCRYPTION), (0x05, b"")]:
            raise Refused("certificate: not an RSA key")
        expect(kb, 0x03, "subjectPublicKey")
        if der[kb[2]] != 0:
            raise Refused("certificate: key BIT STRING has unused bits")
        rsa = expect(tlv(der, kb[2] + 1, kb[3]), 0x30, "RSAPublicKey")
        ne = items(der, rsa[2], rsa[3])
        if rsa[3] != kb[3] or len(ne) != 2:
            raise Refused("certificate: RSAPublicKey is not two INTEGERs")
        self.n, self.e = der_uint(der, ne[0]), der_uint(der, ne[1])
        if not 2048 <= self.n.bit_length() <= 8192 or not (self.e % 2 == 1 and 3 <= self.e < 2**33):
            raise Refused("certificate: an RSA key outside 2048-8192 bits or an exponent outside 3..2^33")

    def signed_by(self, key):
        return rsa_pss_sha256_verify(key.n, key.e, self.tbs, self.sig)

    def valid_at(self, t):
        return self.not_before <= t <= self.not_after


def protobuf_fields(b, what):
    """The fields of the protobuf message `b`, in order: (number, wire type, value) with a varint as an int and a
    length-delimited field as bytes; fixed32/fixed64 as bytes. Groups and truncation are refused."""
    out, i = [], 0

    def varint():
        nonlocal i
        v = shift = 0
        while True:
            if i >= len(b) or shift > 63:
                raise Refused(f"{what}: a truncated varint")
            c = b[i]
            i += 1
            v |= (c & 0x7F) << shift
            shift += 7
            if not c & 0x80:
                if v >> 64:
                    raise Refused(f"{what}: a varint past 64 bits")
                return v

    while i < len(b):
        key = varint()
        number, wire = key >> 3, key & 7
        if number == 0:
            raise Refused(f"{what}: field number 0")
        if wire == 0:
            out.append((number, wire, varint()))
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            if i + size > len(b):
                raise Refused(f"{what}: truncated")
            out.append((number, wire, b[i:i + size]))
            i += size
        elif wire == 2:
            size = varint()
            if i + size > len(b):
                raise Refused(f"{what}: a field runs past the message")
            out.append((number, wire, b[i:i + size]))
            i += size
        else:
            raise Refused(f"{what}: wire type {wire}")
    return out


def protobuf_bytes(fields, number, what, required=True):
    """The one length-delimited field `number` of `fields` (None if absent and not `required`)."""
    found = [v for n, w, v in fields if n == number]
    if len(found) > 1:
        raise Refused(f"{what}: field {number} more than once")
    if not found:
        if required:
            raise Refused(f"{what}: no field {number}")
        return None
    if not isinstance(found[0], bytes) or [w for n, w, _ in fields if n == number] != [2]:
        raise Refused(f"{what}: field {number} is not length-delimited")
    return found[0]


def gce_tcb_root():
    """Google's pinned root (the file beside this one, its SHA-256 checked)."""
    der = read(GCE_TCB_ROOT_FILE)
    if hashlib.sha256(der).hexdigest() != GCE_TCB_ROOT_SHA256:
        raise Refused(f"{GCE_TCB_ROOT_FILE} is not the pinned GCE-cc-tcb-root_1")
    return der


def check_launch_endorsement(data, mrtd, t, root_der=None):
    """That the launch endorsement `data` vouches for `mrtd` (48 bytes) at Unix time `t` under Google's root (the rule
    above); Refused otherwise. `root_der` is for tests: another root to check the same rule against."""
    root = RsaPssCert(gce_tcb_root() if root_der is None else root_der)
    top = protobuf_fields(data, "endorsement")
    golden_bytes = protobuf_bytes(top, 1, "endorsement")
    signature = protobuf_bytes(top, 2, "endorsement")
    golden = protobuf_fields(golden_bytes, "endorsement golden")
    cert_der = protobuf_bytes(golden, 4, "endorsement golden", required=False)
    if not cert_der:
        raise Refused("endorsement: no signer certificate")
    cert = RsaPssCert(cert_der)
    if cert.issuer != root.subject:
        raise Refused("endorsement: the signer certificate's issuer is not Google's root")
    if not cert.signed_by(root):
        raise Refused("endorsement: the signer certificate is not signed by Google's root")
    if not (cert.valid_at(t) and root.valid_at(t)):
        raise Refused(f"endorsement: the signer certificate or the root is not valid at {t}")
    if not rsa_pss_sha256_verify(cert.n, cert.e, golden_bytes, signature):
        raise Refused("endorsement: its signature does not verify under the signer certificate")
    tdx = protobuf_fields(protobuf_bytes(golden, 8, "endorsement golden"), "endorsement tdx")
    mrtds = []
    for n, w, v in tdx:
        if n == 2:
            if w != 2:
                raise Refused("endorsement tdx: a measurement is not a message")
            m = protobuf_bytes(protobuf_fields(v, "endorsement measurement"), 3, "endorsement measurement", required=False)
            if m is not None:
                mrtds.append(m)
    if mrtd not in mrtds:
        raise Refused("endorsement: Google's signed measurements do not include the MRTD")


# ---------------------------------------------------------------------------------------------------------------
# The quote (sol/attest/src/quote.rs Quote::parse) and its check.

TD = {"TDATTRIBUTES": (120, 8), "XFAM": (128, 8), "MRTD": (136, 48), "MRCONFIGID": (184, 48),
      "MROWNERCONFIG": (280, 48), "RTMR0": (328, 48), "RTMR1": (376, 48), "RTMR2": (424, 48), "RTMR3": (472, 48)}


def take(b, at, n):
    if at < 0 or at + n > len(b):
        raise Refused("quote: truncated")
    return b[at:at + n]


def u16(b, at):
    return struct.unpack("<H", take(b, at, 2))[0]


def u32(b, at):
    return struct.unpack("<I", take(b, at, 4))[0]


class Quote:
    def __init__(self, q):
        self.version = u16(q, 0)
        if u16(q, 2) != 2 or u32(q, 4) != 0x81 or take(q, 12, 16) != INTEL_QE_VENDOR_ID:
            raise Refused("quote: not an Intel TDX quote with a P-256 attestation key")
        if self.version == 4:
            td_at, td_len = 48, 584
        elif self.version == 5:
            body = (u16(q, 48), u32(q, 50))
            if body not in ((2, 584), (3, 648)):
                raise Refused("quote: v5 body type")
            td_at, td_len = 54, body[1]
        else:
            raise Refused("quote: version")
        self.signed = take(q, 0, td_at + td_len)
        self.td = self.signed[td_at:]
        rest = q[len(self.signed):]
        s = take(rest, 4, u32(rest, 0))
        if any(rest[4 + len(s):]):
            raise Refused("quote: bytes after the quote")
        self.sig, self.ak = take(s, 0, 64), take(s, 64, 64)
        if u16(s, 128) != 6:
            raise Refused("quote: certification data is not a QE report")
        c = take(s, 134, u32(s, 130))
        if len(s) != 134 + len(c):
            raise Refused("quote: signature data length")
        self.qe_report, self.qe_sig = take(c, 0, 384), take(c, 384, 64)
        self.qe_auth = take(c, 450, u16(c, 448))
        inner = c[450 + len(self.qe_auth):]
        if u16(inner, 0) != 5:
            raise Refused("quote: QE certification data is not a PCK chain")
        self.chain = take(inner, 6, u32(inner, 2))
        if len(inner) != 6 + len(self.chain) or len(self.qe_auth) != 32:
            raise Refused("quote: certification data length")

    def reg(self, name):
        at, n = TD[name]
        return self.td[at:at + n]


def check_quote(data):
    """The quote parsed, its chain and signatures checked (the module docstring's quote check); Refused otherwise.
    Returns (quote, PCK leaf)."""
    q = Quote(data)
    certs = pem_certs(q.chain)
    if len(certs) != 3:
        raise Refused(f"quote: a PCK chain of {len(certs)} certificates, not leaf, CA, root")
    chain_to_intel(certs, "quote: PCK chain")
    leaf = certs[0]
    if not ecdsa_verify_raw(leaf.key, q.qe_report, q.qe_sig):
        raise Refused("quote: the QE report's signature does not verify under the PCK key")
    if q.qe_report[320:384] != hashlib.sha256(q.ak + q.qe_auth).digest() + bytes(32):
        raise Refused("quote: the QE report does not bind the attestation key")
    if q.qe_report[128:160] != TD_QE_MRSIGNER or u16(q.qe_report, 256) != TD_QE_ISVPRODID:
        raise Refused("quote: the QE is not Intel's TD QE")
    if q.qe_report[48] & 0x02:
        raise Refused("quote: a debug QE")
    if not ecdsa_verify_raw(q.ak, q.signed, q.sig):
        raise Refused("quote: the TD report's signature does not verify under the attestation key")
    if q.reg("TDATTRIBUTES")[0] & 0x01:
        raise Refused("quote: a debug TD")
    return q, leaf


# ---------------------------------------------------------------------------------------------------------------
# lint

IMAGE_KEYS = {"deployment", "commit", "date", "seat_efi_sha256", "rtmr1", "rtmr2", "rtmr3", "mrconfigid", "mrownerconfig", "image"}
PLATFORM_KEYS = {"name", "cloud", "machine_type", "first_seen", "mrtd", "rtmr0", "td_attributes", "xfam", "platform", "evidence"}
EVIDENCE_KEYS = {"quote", "event_log", "collateral", "checked_at", "launch_endorsement"}
IMAGE_HEX = [("commit", 40), ("seat_efi_sha256", 64), ("rtmr1", 96), ("rtmr2", 96), ("rtmr3", 96), ("mrconfigid", 96),
             ("mrownerconfig", 96), ("image", 64)]
PLATFORM_HEX = [("mrtd", 96), ("rtmr0", 96), ("td_attributes", 16), ("xfam", 16), ("platform", 64)]
IMAGE_REGS = [("rtmr1", "RTMR1"), ("rtmr2", "RTMR2"), ("rtmr3", "RTMR3"), ("mrconfigid", "MRCONFIGID"), ("mrownerconfig", "MROWNERCONFIG")]
PLATFORM_REGS = [("mrtd", "MRTD"), ("rtmr0", "RTMR0"), ("td_attributes", "TDATTRIBUTES"), ("xfam", "XFAM")]


def is_hex(x, n):
    return isinstance(x, str) and re.fullmatch(r"[0-9a-f]{%d}" % n, x) is not None


def is_date(x):
    if not isinstance(x, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", x):
        return False
    try:
        datetime.date.fromisoformat(x)
    except ValueError:
        return False
    return True


def image_of(e):
    return eventlog.image_hash(*(bytes.fromhex(e[k]) for k, _ in IMAGE_REGS)).hex()


def platform_of(e):
    return eventlog.platform_hash(*(bytes.fromhex(e[k]) for k, _ in PLATFORM_REGS)).hex()


def evidence_file(base, f):
    """The path of an evidence file named relative to `base`, or None if it is not a file under it."""
    if not isinstance(f, str) or not f or os.path.isabs(f) or ".." in f.split("/"):
        return None
    path = os.path.join(base, f)
    return path if os.path.isfile(path) else None


def read(path):
    with open(path, "rb") as f:
        return f.read()


def keys_problems(e, required, optional):
    out = []
    if not isinstance(e, dict):
        return ["not an object"]
    if required - e.keys():
        out.append("missing " + ", ".join(sorted(required - e.keys())))
    if e.keys() - required - optional:
        out.append("unknown " + ", ".join(sorted(e.keys() - required - optional)))
    return out


def withdrawn_problems(e, since):
    w = e.get("withdrawn")
    if w is None:
        return []
    if not isinstance(w, dict) or set(w) != {"date", "reason"}:
        return ["withdrawn is exactly {date, reason}"]
    out = []
    if not is_date(w["date"]):
        out.append("withdrawn.date is YYYY-MM-DD")
    elif is_date(since) and w["date"] < since:
        out.append(f"withdrawn.date {w['date']} is before {since}")
    if not isinstance(w["reason"], str) or not w["reason"].strip():
        out.append("withdrawn.reason is a non-empty string")
    return out


def lint_image(e, base, deployments):
    bad = keys_problems(e, IMAGE_KEYS, {"seen", "withdrawn"})
    if bad:
        return bad
    bad += [f"{k} is {n} lowercase hex digits" for k, n in IMAGE_HEX if not is_hex(e[k], n)]
    if not is_date(e["date"]):
        bad.append("date is YYYY-MM-DD")
    if not isinstance(e["deployment"], str) or not os.path.isfile(os.path.join(deployments, e["deployment"], "profiles.toml")):
        bad.append("no such deployment")
    bad += withdrawn_problems(e, e["date"])
    if bad:
        return bad
    if image_of(e) != e["image"]:
        bad.append(f"the registers give image {image_of(e)}, listed {e['image']}")
    seen = e.get("seen", [])
    if not isinstance(seen, list) or len(set(map(str, seen))) != len(seen):
        return bad + ["seen is a list of distinct quote files"]
    for f in seen:
        path = evidence_file(base, f)
        if path is None:
            bad.append(f"seen {f!r}: not a file under {base}")
            continue
        try:
            q, _ = check_quote(read(path))
        except Refused as x:
            bad.append(f"seen {f}: {x}")
            continue
        for k, reg in IMAGE_REGS:
            if q.reg(reg).hex() != e[k]:
                bad.append(f"seen {f}: its {reg} is {q.reg(reg).hex()}, the entry's {e[k]}")
    return bad


def tcb_info_window(col_path, fmspc):
    """(issueDate, nextUpdate) in unix seconds of the collateral's tcb_info, after checking that Intel signed it for
    `fmspc`; Refused otherwise."""
    try:
        col = json.loads(read(col_path))
        raw = col["tcb_info"]
        info = json.loads(raw)
        sig = bytes.fromhex(col["tcb_info_signature"])
        signer = pem_certs(col["tcb_info_issuer_chain"].encode())
    except (ValueError, KeyError, TypeError, AttributeError) as x:
        raise Refused(f"collateral: not dcap-qvl JSON ({x!r})") from None
    if len(signer) != 2:
        raise Refused("collateral: tcb_info_issuer_chain is not a signer and a root")
    chain_to_intel(signer, "collateral: tcb_info_issuer_chain")
    if not ecdsa_verify_raw(signer[0].key, raw.encode(), sig):
        raise Refused("collateral: the tcb_info signature does not verify")
    if info.get("id") != "TDX" or str(info.get("fmspc", "")).lower() != fmspc.hex():
        raise Refused(f"collateral: a tcb_info for {info.get('id')} {info.get('fmspc')}, not TDX {fmspc.hex()}")
    try:
        t = [int(datetime.datetime.strptime(info[k], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp())
             for k in ("issueDate", "nextUpdate")]
    except (KeyError, ValueError, TypeError):
        raise Refused("collateral: tcb_info issueDate/nextUpdate") from None
    return t[0], t[1]


def lint_platform(e, base):
    bad = keys_problems(e, PLATFORM_KEYS, {"withdrawn"})
    if bad:
        return bad
    bad += [f"{k} is {n} lowercase hex digits" for k, n in PLATFORM_HEX if not is_hex(e[k], n)]
    if not is_date(e["first_seen"]):
        bad.append("first_seen is YYYY-MM-DD")
    for k in ("cloud", "machine_type"):
        if not isinstance(e[k], str) or not re.fullmatch(r"[a-z0-9-]+", e[k]):
            bad.append(f"{k} is lowercase letters, digits and -")
    bad += withdrawn_problems(e, e["first_seen"])
    ev = e["evidence"]
    bad += [f"evidence: {x}" for x in keys_problems(ev, EVIDENCE_KEYS, set())]
    if bad:
        return bad
    if e["name"] != f"{e['machine_type']}/{e['mrtd'][:8]}":
        bad.append("a platform is named <machine type>/<first 8 hex of MRTD>")
    if platform_of(e) != e["platform"]:
        bad.append(f"the registers give platform {platform_of(e)}, listed {e['platform']}")
    paths = {k: evidence_file(base, ev[k]) for k in EVIDENCE_KEYS - {"checked_at"}}
    missing = [f"evidence.{k} {ev[k]!r}: not a file under {base}" for k, p in sorted(paths.items()) if p is None]
    if not isinstance(ev["checked_at"], int) or isinstance(ev["checked_at"], bool):
        missing.append("evidence.checked_at is an integer (unix seconds)")
    if missing:
        return bad + missing
    try:
        q, leaf = check_quote(read(paths["quote"]))
    except Refused as x:
        return bad + [f"evidence.quote: {x}"]
    for k, reg in PLATFORM_REGS:
        if q.reg(reg).hex() != e[k]:
            bad.append(f"evidence.quote: its {reg} is {q.reg(reg).hex()}, the entry's {e[k]}")
    try:
        replayed = eventlog.replay(eventlog.events(eventlog.read_log(paths["event_log"])))
    except ValueError as x:
        replayed = None
        bad.append(f"evidence.event_log: {x}")
    if replayed is not None:
        for i, r in enumerate(replayed):
            if r != q.reg(f"RTMR{i}"):
                bad.append(f"evidence.event_log replays to RTMR{i} {r.hex()}, the quote reports {q.reg(f'RTMR{i}').hex()}")
    try:
        issued, next_update = tcb_info_window(paths["collateral"], leaf.fmspc())
        if not issued <= ev["checked_at"] <= next_update:
            bad.append(f"evidence.checked_at {ev['checked_at']} is outside the tcb_info's {issued}..{next_update}")
    except Refused as x:
        bad.append(f"evidence.collateral: {x}")
    try:
        check_launch_endorsement(read(paths["launch_endorsement"]), bytes.fromhex(e["mrtd"]), ev["checked_at"])
    except Refused as x:
        bad.append(f"evidence.launch_endorsement: {x}")
    return bad


def lint(doc, base=HERE, deployments=os.path.join(HERE, "deployments")):
    """Every problem of the document `doc`, whose evidence paths are relative to `base`, one string each."""
    bad = [f"top level: {x}" for x in keys_problems(doc, {"format", "about", "images", "platforms"}, set())]
    if bad:
        return bad
    if doc["format"] != 3:
        return [f"top level: format {doc['format']!r}, not 3"]
    if not isinstance(doc["images"], list) or not isinstance(doc["platforms"], list):
        return ["top level: images and platforms are lists"]
    seen = set()
    for e in doc["images"]:
        tag = f"image {e.get('deployment')}@{str(e.get('commit'))[:12]}" if isinstance(e, dict) else "image ?"
        key = (e.get("deployment"), e.get("commit")) if isinstance(e, dict) else None
        if key in seen:
            bad.append(f"{tag}: listed twice")
        seen.add(key)
        bad += [f"{tag}: {x}" for x in lint_image(e, base, deployments)]
    names, hashes = set(), set()
    for e in doc["platforms"]:
        tag = f"platform {e.get('name')}" if isinstance(e, dict) else "platform ?"
        if isinstance(e, dict):
            if e.get("name") in names:
                bad.append(f"{tag}: listed twice by name")
            if e.get("platform") in hashes:
                bad.append(f"{tag}: platform {e.get('platform')} listed twice")
            names.add(e.get("name"))
            hashes.add(e.get("platform"))
        bad += [f"{tag}: {x}" for x in lint_platform(e, base)]
    return bad


# ---------------------------------------------------------------------------------------------------------------
# check

def check(doc, deployment, commit, out, base=HERE):
    r = next((r for r in doc["images"] if r["deployment"] == deployment and r["commit"] == commit), None)
    inputs = read(os.path.join(out, "inputs.txt")).decode()
    if f"source commit {commit}\n" not in inputs:
        print(f"{out}/inputs.txt does not name commit {commit}: not a release build of it")
        return 1
    sums = dict(reversed(line.split()) for line in read(os.path.join(out, "SHA256SUMS")).decode().splitlines())
    m = json.loads(read(os.path.join(out, "measure.json")))
    gpt_path = os.path.join(out, "gpt.bin")
    if not os.path.isfile(gpt_path):
        print(f"{gpt_path}: no GPT, so no RTMR1 (build.sh writes it; verify.sh writes it for a commit whose build.sh did not)")
        return 1
    gpt = read(gpt_path)
    built = {"seat_efi_sha256": sums["seat.efi"], "rtmr2": m["rtmr2_model_with_vtpm"]}
    print(f"built from {commit}: seat.efi {built['seat_efi_sha256']}  RTMR2 {built['rtmr2']}")
    # RTMR1 holds the firmware's own boot-manager events around the image's: one value per firmware.
    rtmr1 = {}
    for p in doc["platforms"]:
        if not p.get("withdrawn"):
            evs = eventlog.events(eventlog.read_log(os.path.join(base, p["evidence"]["event_log"])))
            rtmr1[p["name"]] = eventlog.predicted_rtmr1(evs, gpt, m).hex()
    for name, v in rtmr1.items():
        print(f"  RTMR1 under {name}'s firmware: {v}")
    if r is None:
        print(f"RELEASES.json lists no image of {deployment} at {commit}: nothing to compare with")
        if len(set(rtmr1.values())) == 1:
            built["rtmr1"] = next(iter(rtmr1.values()))
            print(f"image {image_of({**built, 'rtmr3': ZERO48, 'mrconfigid': ZERO48, 'mrownerconfig': ZERO48})}")
        elif rtmr1:
            print("the platforms' firmware gives more than one RTMR1: no one image hash")
        return 2
    diff = [k for k in built if built[k] != r[k]]
    for k in diff:
        print(f"DIFFERENT {k}: built {built[k]}, released {r[k]}")
    for name, v in rtmr1.items():
        if v != r["rtmr1"]:
            diff.append(name)
            print(f"DIFFERENT rtmr1 under {name}'s firmware: built {v}, released {r['rtmr1']}")
    if not rtmr1:
        diff.append("rtmr1")
        print("DIFFERENT rtmr1: no platform listed, so no firmware events to predict it under")
    if diff:
        return 1
    print("the same as the released image." + (" THIS IMAGE IS WITHDRAWN: " + json.dumps(r["withdrawn"]) if r.get("withdrawn") else ""))
    print(f"image {image_of(r)}")
    for p in doc["platforms"]:
        print(f"  platform {p['name']}: {p['platform']}" + ("  WITHDRAWN" if p.get("withdrawn") else ""))
    return 0


def main():
    if sys.argv[1:2] == ["lint"] and len(sys.argv) <= 3:
        path = sys.argv[2] if len(sys.argv) == 3 else os.path.join(HERE, "RELEASES.json")
        doc = json.loads(read(path))
        bad = lint(doc, os.path.dirname(os.path.abspath(path)))
        print("\n".join(bad) if bad else
              f"{len(doc['images'])} images, {len(doc['platforms'])} platforms: each verified from its evidence")
        return 1 if bad else 0
    if len(sys.argv) == 5 and sys.argv[1] == "check":
        return check(json.loads(read(os.path.join(HERE, "RELEASES.json"))), *sys.argv[2:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
