#!/usr/bin/env python3
"""Tests of releases.py: the shipped RELEASES.json verifies, each kind of tampering is refused, the quotes give the
known image and platform hashes, and `check` predicts the image hash a real boot reported.

    python3 seat/image/releases_test.py        (or python3 -m unittest seat/image/releases_test.py, from the root)

Tampering happens on copies in a temporary directory. No dependencies beyond Python 3.
"""
import base64
import contextlib
import copy
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import eventlog  # noqa: E402
import mkdisk  # noqa: E402
import releases  # noqa: E402

EVIDENCE_DIRS = ["gcp-2026-12-10", "gcp-2026-12-11", "gcp-2026-12-12"]
Q10 = "gcp-2026-12-10/{}.quote"
Q11 = "gcp-2026-12-11/devnet-public.c4-standard-2.f21e6b48.quote"
TEST_IMAGE = "34d86d709e1742ebfae4a4d36f6fc7cf536497cfdf4e86d1b62882af57831145"
KATS = {
    Q10.format("c3-standard-4.f21e6b48"): (TEST_IMAGE, "c650051e98b170cf1a0620c308d2aa6f82c0e45f6e985c9cbc84efd415be6542"),
    Q10.format("c4-standard-2.8fd75eca"): (TEST_IMAGE, "4b2fa09feed8ea84e87361155ad7aebff43024d1fb1c169f6716ff5b813ff22e"),
    Q10.format("c4-standard-2.f21e6b48"): (TEST_IMAGE, "4b804665513c118e154d351f96d043bb78837b21c2a0f1eb6350f2a7340979c4"),
    Q11: ("6f96088cefebe1ce26bd2131928a70eca3afa21f829c353732a7872d7db674c8",
          "4b804665513c118e154d351f96d043bb78837b21c2a0f1eb6350f2a7340979c4"),
}


def read(path):
    with open(path, "rb") as f:
        return f.read()


def shipped():
    return json.loads(read(os.path.join(HERE, "RELEASES.json")))


def rebuild_quote(data, chain):
    """The quote `data` with its PCK chain replaced by `chain`, every length around it recomputed."""
    q = releases.Quote(data)
    inner = struct.pack("<HI", 5, len(chain)) + chain
    c = q.qe_report + q.qe_sig + struct.pack("<H", len(q.qe_auth)) + q.qe_auth + inner
    s = q.sig + q.ak + struct.pack("<HI", 6, len(c)) + c
    return q.signed + struct.pack("<I", len(s)) + s


def pem(der):
    b = base64.b64encode(der).decode()
    return ("-----BEGIN CERTIFICATE-----\n" + "".join(b[i:i + 64] + "\n" for i in range(0, len(b), 64))
            + "-----END CERTIFICATE-----\n").encode()


def chain_ders(data):
    import re
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", releases.Quote(data).chain, re.S)
    return [base64.b64decode(b"".join(b.split())) for b in blocks]


class Tree(unittest.TestCase):
    """A temporary copy of the evidence, and lint run on a document whose paths point into it."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="releases-test-")
        for d in EVIDENCE_DIRS:
            shutil.copytree(os.path.join(HERE, d), os.path.join(self.tmp, d))

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def path(self, f):
        return os.path.join(self.tmp, f)

    def tamper(self, f, at, mask=0x01):
        b = bytearray(read(self.path(f)))
        b[at] ^= mask
        with open(self.path(f), "wb") as out:
            out.write(b)

    def lint(self, doc):
        return releases.lint(doc, self.tmp)

    def platform(self, name):
        return next(p for p in shipped()["platforms"] if p["name"] == name)

    def image(self, deployment):
        return next(i for i in shipped()["images"] if i["deployment"] == deployment)

    def only(self, images=(), platforms=()):
        doc = shipped()
        doc["images"], doc["platforms"] = list(images), list(platforms)
        return doc

    def assertRefused(self, doc, fragment):
        bad = self.lint(doc)
        self.assertTrue(any(fragment in b for b in bad), f"expected a problem containing {fragment!r}, got {bad}")


class Shipped(Tree):
    def test_shipped_file_lints_clean(self):
        self.assertEqual(releases.lint(shipped()), [])

    def test_shipped_file_lints_clean_from_a_copy(self):
        self.assertEqual(self.lint(shipped()), [])

    def test_known_answers_from_the_quotes(self):
        for f, (image, platform) in KATS.items():
            q, _ = releases.check_quote(read(os.path.join(HERE, f)))
            got_image = eventlog.image_hash(*(q.reg(r) for _, r in releases.IMAGE_REGS)).hex()
            got_platform = eventlog.platform_hash(*(q.reg(r) for _, r in releases.PLATFORM_REGS)).hex()
            self.assertEqual((got_image, got_platform), (image, platform), f)

    def test_entries_carry_the_known_answers(self):
        doc = shipped()
        self.assertEqual(self.image("devnet-public")["image"], KATS[Q11][0])
        self.assertEqual({p["platform"] for p in doc["platforms"]}, {p for _, p in KATS.values()})


class Ecdsa(unittest.TestCase):
    def test_verifier_accepts_the_quotes_and_refuses_a_flipped_bit(self):
        q = releases.Quote(read(os.path.join(HERE, Q11)))
        leaf = releases.pem_certs(q.chain)[0]
        self.assertTrue(releases.ecdsa_verify_raw(leaf.key, q.qe_report, q.qe_sig))
        self.assertTrue(releases.ecdsa_verify_raw(q.ak, q.signed, q.sig))
        flipped = bytearray(q.signed)
        flipped[100] ^= 0x04
        self.assertFalse(releases.ecdsa_verify_raw(q.ak, bytes(flipped), q.sig))
        sig = bytearray(q.sig)
        sig[63] ^= 0x01
        self.assertFalse(releases.ecdsa_verify_raw(q.ak, q.signed, bytes(sig)))
        self.assertFalse(releases.ecdsa_verify_raw(leaf.key, q.signed, q.sig))

    def test_verifier_refuses_a_key_off_the_curve(self):
        q = releases.Quote(read(os.path.join(HERE, Q11)))
        ak = bytearray(q.ak)
        ak[63] ^= 0x01
        self.assertFalse(releases.ecdsa_verify_raw(bytes(ak), q.signed, q.sig))


class Platforms(Tree):
    NAME = "c4-standard-2/f21e6b48"

    def test_rtmr0_other_than_its_quote(self):
        p = self.platform(self.NAME)
        p["rtmr0"] = self.platform("c3-standard-4/f21e6b48")["rtmr0"]
        p["platform"] = releases.platform_of(p)
        self.assertRefused(self.only(platforms=[p]), "evidence.quote: its RTMR0 is")

    def test_platform_hash_not_its_registers(self):
        p = self.platform(self.NAME)
        p["platform"] = self.platform("c3-standard-4/f21e6b48")["platform"]
        self.assertRefused(self.only(platforms=[p]), "the registers give platform")

    def test_event_log_with_a_flipped_byte(self):
        p = self.platform(self.NAME)
        log = p["evidence"]["event_log"]
        evs = eventlog.events(read(self.path(log)))
        # The SHA-384 of the first RTMR0 event that is not NO_ACTION, found by its bytes in the log.
        digest = next(d["sha384"] for reg, typ, d, _ in evs if reg == 1 and typ != 0x3)
        at = read(self.path(log)).index(digest)
        self.tamper(log, at + 5)
        self.assertRefused(self.only(platforms=[p]), "evidence.event_log replays to RTMR0")

    def test_quote_with_a_flipped_td_report_byte(self):
        p = self.platform(self.NAME)
        self.tamper(p["evidence"]["quote"], 48 + 520 + 7)  # REPORTDATA: no register the entry compares
        self.assertRefused(self.only(platforms=[p]), "the TD report's signature does not verify")

    def test_pck_chain_root_with_another_key(self):
        p = self.platform(self.NAME)
        f = self.path(p["evidence"]["quote"])
        data = read(f)
        leaf, ca, root = chain_ders(data)
        at = root.index(releases.INTEL_SGX_ROOT_CA_KEY)
        root = root[:at + 10] + bytes([root[at + 10] ^ 0x01]) + root[at + 11:]
        with open(f, "wb") as out:
            out.write(rebuild_quote(data, pem(leaf) + pem(ca) + pem(root) + b"\0"))
        self.assertRefused(self.only(platforms=[p]), "the root is not Intel's SGX Root CA")

    def test_pck_chain_rebuilt_unchanged_still_passes(self):
        # The control for the test above: rebuilding the quote around the same chain changes nothing.
        p = self.platform(self.NAME)
        f = self.path(p["evidence"]["quote"])
        data = read(f)
        with open(f, "wb") as out:
            out.write(rebuild_quote(data, b"".join(pem(d) for d in chain_ders(data)) + b"\0"))
        self.assertEqual(self.lint(self.only(platforms=[p])), [])

    def test_pck_ca_with_a_broken_signature(self):
        p = self.platform(self.NAME)
        f = self.path(p["evidence"]["quote"])
        data = read(f)
        leaf, ca, root = chain_ders(data)
        ca = ca[:-3] + bytes([ca[-3] ^ 0x01]) + ca[-2:]  # inside s, the signature's last INTEGER
        with open(f, "wb") as out:
            out.write(rebuild_quote(data, pem(leaf) + pem(ca) + pem(root)))
        self.assertRefused(self.only(platforms=[p]), "signature does not verify under the next one's key")

    def test_pck_chain_without_its_root(self):
        p = self.platform(self.NAME)
        f = self.path(p["evidence"]["quote"])
        data = read(f)
        leaf, ca, _ = chain_ders(data)
        with open(f, "wb") as out:
            out.write(rebuild_quote(data, pem(leaf) + pem(ca)))
        self.assertRefused(self.only(platforms=[p]), "a PCK chain of 2 certificates")

    def test_collateral_for_another_fmspc(self):
        p = self.platform(self.NAME)
        p["evidence"]["collateral"] = "gcp-2026-12-12/collateral-00806F050000.json"
        self.assertRefused(self.only(platforms=[p]), "not TDX 20a06d080000")

    def test_collateral_with_a_tampered_tcb_info(self):
        p = self.platform(self.NAME)
        f = self.path(p["evidence"]["collateral"])
        col = json.loads(read(f))
        col["tcb_info"] = col["tcb_info"].replace('"UpToDate"', '"UpToDatf"', 1)
        with open(f, "w") as out:
            json.dump(col, out)
        self.assertRefused(self.only(platforms=[p]), "the tcb_info signature does not verify")

    def test_checked_at_outside_the_collateral(self):
        p = self.platform(self.NAME)
        p["evidence"]["checked_at"] = 1797045410 - 1  # a second before the tcb_info's issueDate
        self.assertRefused(self.only(platforms=[p]), "is outside the tcb_info's")
        p["evidence"]["checked_at"] = 1797045410
        self.assertEqual(self.lint(self.only(platforms=[p])), [])

    def test_launch_endorsement_of_another_firmware(self):
        p = self.platform(self.NAME)
        p["evidence"]["launch_endorsement"] = "gcp-2026-12-12/tdvf-8fd75eca.binarypb"
        self.assertRefused(self.only(platforms=[p]), "does not name the MRTD")

    def test_listed_twice(self):
        p = self.platform(self.NAME)
        self.assertRefused(self.only(platforms=[p, copy.deepcopy(p)]), "listed twice by name")
        twin = copy.deepcopy(p)
        twin["name"] = "c4-standard-2/twin"
        self.assertRefused(self.only(platforms=[p, twin]), f"platform {p['platform']} listed twice")


class Images(Tree):
    def test_seen_quote_with_another_rtmr2(self):
        i = self.image("devnet-public")
        i["rtmr2"] = self.image("devnet")["rtmr2"]
        i["image"] = releases.image_of(i)
        self.assertRefused(self.only(images=[i]), "its RTMR2 is")

    def test_seen_quote_of_another_image(self):
        i = self.image("devnet-public")
        i["seen"] = [Q10.format("c4-standard-2.f21e6b48")]
        self.assertRefused(self.only(images=[i]), "its RTMR1 is")

    def test_seen_quote_with_a_flipped_byte(self):
        i = self.image("devnet-public")
        self.tamper(Q11, 48 + 520)
        self.assertRefused(self.only(images=[i]), "the TD report's signature does not verify")

    def test_image_hash_not_its_registers(self):
        i = self.image("devnet")
        i["image"] = self.image("devnet-public")["image"]
        self.assertRefused(self.only(images=[i]), "the registers give image")

    def test_no_such_deployment(self):
        i = self.image("devnet")
        i["deployment"] = "nowhere"
        self.assertRefused(self.only(images=[i]), "no such deployment")

    def test_listed_twice(self):
        i = self.image("devnet")
        self.assertRefused(self.only(images=[i, copy.deepcopy(i)]), "listed twice")

    def test_malformed_withdrawn(self):
        cases = [
            ({"date": "2026-12-12"}, "withdrawn is exactly {date, reason}"),
            ({"date": "2026-12-12", "reason": "x", "by": "y"}, "withdrawn is exactly {date, reason}"),
            ("2026-12-12", "withdrawn is exactly {date, reason}"),
            ({"date": "2026-12-10", "reason": "x"}, "is before 2026-12-11"),
            ({"date": "2026-13-01", "reason": "x"}, "withdrawn.date is YYYY-MM-DD"),
            ({"date": "2026-12-12", "reason": " "}, "withdrawn.reason is a non-empty string"),
            ({"date": "2026-12-12", "reason": 7}, "withdrawn.reason is a non-empty string"),
        ]
        for w, fragment in cases:
            i = self.image("devnet")
            i["withdrawn"] = w
            self.assertRefused(self.only(images=[i]), fragment)
        p = self.platform("c3-standard-4/f21e6b48")
        p["withdrawn"] = {"date": "2026-12-09", "reason": "x"}
        self.assertRefused(self.only(platforms=[p]), "is before 2026-12-10")

    def test_wellformed_withdrawn_passes(self):
        i = self.image("devnet")
        i["withdrawn"] = {"date": "2026-12-12", "reason": "superseded"}
        self.assertEqual(self.lint(self.only(images=[i])), [])


class Check(Tree):
    """`check` against a build directory made from the throwaway seat-devnet-test image the 2026-12-10 boots ran."""

    COMMIT = "1" * 40

    def build(self):
        out = self.path("out")
        os.mkdir(out)
        m = json.loads(read(self.path("gcp-2026-12-10/seat-devnet-test.measure.json")))
        with open(os.path.join(out, "inputs.txt"), "w") as f:
            f.write(f"source commit {self.COMMIT}\n")
        with open(os.path.join(out, "SHA256SUMS"), "w") as f:
            f.write(f"{m['file_sha256']}  seat.efi\n")
        shutil.copy(self.path("gcp-2026-12-10/seat-devnet-test.measure.json"), os.path.join(out, "measure.json"))
        with open(os.path.join(out, "gpt.bin"), "wb") as f:
            f.write(mkdisk.gpt()[0])
        return out, m

    def run_check(self, doc, out):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = releases.check(doc, "devnet", self.COMMIT, out, self.tmp)
        return code, buf.getvalue()

    def released(self, m):
        q, _ = releases.check_quote(read(self.path(Q10.format("c4-standard-2.f21e6b48"))))
        z = "0" * 96
        e = {"deployment": "devnet", "commit": self.COMMIT, "date": "2026-12-10", "seat_efi_sha256": m["file_sha256"],
             "rtmr1": q.reg("RTMR1").hex(), "rtmr2": m["rtmr2_model_with_vtpm"], "rtmr3": z, "mrconfigid": z, "mrownerconfig": z}
        e["image"] = releases.image_of(e)
        return e

    def test_unlisted_build_prints_the_image_its_boots_reported(self):
        out, _ = self.build()
        code, text = self.run_check(shipped(), out)
        self.assertEqual(code, 2, text)
        self.assertIn(f"image {TEST_IMAGE}", text)

    def test_listed_build_is_the_same(self):
        out, m = self.build()
        doc = shipped()
        doc["images"].append(self.released(m))
        code, text = self.run_check(doc, out)
        self.assertEqual(code, 0, text)
        self.assertIn(f"image {TEST_IMAGE}", text)

    def test_other_gpt_differs_in_rtmr1(self):
        out, m = self.build()
        gpt = bytearray(mkdisk.gpt()[0])
        gpt[1024 + 32] ^= 0x01  # the partition's first LBA
        with open(os.path.join(out, "gpt.bin"), "wb") as f:
            f.write(gpt)
        doc = shipped()
        doc["images"].append(self.released(m))
        code, text = self.run_check(doc, out)
        self.assertEqual(code, 1, text)
        self.assertIn("DIFFERENT rtmr1 under", text)

    def test_platform_whose_firmware_gives_another_rtmr1(self):
        out, m = self.build()
        doc = shipped()
        doc["images"].append(self.released(m))
        p = next(p for p in doc["platforms"] if p["name"] == "c3-standard-4/f21e6b48")
        log = p["evidence"]["event_log"]
        evs = eventlog.events(read(self.path(log)))
        digest = next(d["sha384"] for reg, typ, d, data in evs if reg == 2 and data == b"Exit Boot Services Invocation")
        self.tamper(log, read(self.path(log)).index(digest))
        code, text = self.run_check(doc, out)
        self.assertEqual(code, 1, text)
        self.assertIn("DIFFERENT rtmr1 under c3-standard-4/f21e6b48's firmware", text)
        self.assertNotIn("under c4-standard-2/f21e6b48's firmware: built", text)

    def test_build_without_a_gpt(self):
        out, m = self.build()
        os.remove(os.path.join(out, "gpt.bin"))
        doc = shipped()
        doc["images"].append(self.released(m))
        self.assertEqual(self.run_check(doc, out)[0], 1)


if __name__ == "__main__":
    unittest.main()
