"""Offline tests: python3 -m unittest test_measure (no node needed)."""

import pathlib
import tempfile
import unittest

import measure as m


class Encoding(unittest.TestCase):
    def test_sha512_256(self):
        # FIPS 180-4 examples: one block, two blocks.
        self.assertEqual(m.sha512_256(b"abc").hex(), "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
        two = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        self.assertEqual(m.sha512_256(two).hex(), "3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a")

    def test_pack(self):
        self.assertEqual(m.pack({"b": 1, "a": 300, "zero": 0, "none": b""}), b"\x82\xa1a\xcd\x01\x2c\xa1b\x01")
        self.assertEqual(m.pack([b"", b"x" * 300])[:7], b"\x92\xc4\x00\xc5\x01\x2cx")  # lists keep empty items


class Refusals(unittest.TestCase):
    VERSIONS = {"build": dict(m.PIN, branch="rel/stable")}

    def test_failed_run_is_not_reported(self):
        out = {"txn-groups": [{"failed-at": [0], "failure-message": "transaction X: rejected by logic",
                               "txn-results": [{"logic-sig-budget-consumed": 1702}]}]}
        r = m.verdict(200, out)
        self.assertEqual((r["ok"], r["why"]), (False, "logic"))
        with self.assertRaises(m.Refused):
            m.accepted(r)

    def test_override_is_not_reported(self):
        out = {"eval-overrides": {"extra-opcode-budget": 1}, "txn-groups": [{"txn-results": [{"logic-sig-budget-consumed": 1}]}]}
        self.assertFalse(m.verdict(200, out)["ok"])

    def test_version_mismatch(self):
        m.check_version(self.VERSIONS, {"last-version": m.CONSENSUS})
        for build, consensus in (({**m.PIN, "build_number": 3}, m.CONSENSUS), (m.PIN, "future")):
            with self.assertRaises(m.Refused):
                m.check_version({"build": build}, {"last-version": consensus})

    def test_partial_run_replaces_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d)
            (out / "falcon.csv").write_text("old")
            with self.assertRaises(KeyError):
                m.write_all(out, {"falcon.csv": [[1]], "unknown.csv": []})
            self.assertEqual((out / "falcon.csv").read_text(), "old")


class Bounds(unittest.TestCase):
    def test_max_hashes(self):
        # W4/N32: 64 digits of 15, then a checksum of 960 << 4 = 0x3c00: 12 + 3 + 15.
        self.assertEqual(m.max_hashes(4, 67, 4, 32), 990)

    def test_every_negative_is_refused_by_the_reference(self):
        key = m.test_key(10, 7)
        sig = key.sign(3, b"m", key.randomiser(3))
        self.assertTrue(m.lms.verify_hss(key.public_key(), sig, b"m"))
        for name, *case in m.contract_negatives("x", key.public_key(), sig, b"m"):
            self.assertFalse(m.lms.verify_hss(*case), name)


if __name__ == "__main__":
    unittest.main()
