"""hbkit.passkey: a good answer from a key in software passes, and each check refuses what it is there for."""
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import tools  # noqa: E402,F401  (puts lib/ on sys.path)
from hbkit import passkey as pk  # noqa: E402

HOST = "shell.test"
CHALLENGE = b"c" * 56


def ours(raw):
    if raw != CHALLENGE:
        raise pk.Refused("not our challenge")


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class CheckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from passkeys import SoftKey
        cls.Soft = SoftKey
        cls.usb, cls.phone = SoftKey(HOST), SoftKey(HOST, eligible=True)

    def refused(self, why, answer, key=None, last=0):
        with self.assertRaises(pk.Refused) as e:
            pk.check(key or self.usb.parsed(), last, HOST, answer, ours)
        self.assertIn(why, str(e.exception))

    def test_good(self):
        a = self.usb.answer(CHALLENGE, count=7)
        self.assertEqual(pk.check(self.usb.parsed(), 6, HOST, a, ours), (7, False))
        self.assertEqual(pk.check({**self.usb.parsed(), "eligible": None}, 0, HOST, a, ours), (7, False))
        self.assertEqual(pk.check(self.phone.parsed(), 0, HOST, self.phone.answer(CHALLENGE), ours), (0, True))
        for extra in ({"other_keys_can_be_added_here": "x"}, {}):               # browsers add fields, or leave one out
            drop = () if extra else ("crossOrigin",)
            pk.check(self.usb.parsed(), 0, HOST, self.usb.answer(CHALLENGE, client=extra, drop=drop), ours)

    def test_client_data(self):
        for why, client in (("not an answer to a login", {"type": "webauthn.create"}),
                            ("made for 'https://evil.test'", {"origin": "https://evil.test"}),
                            ("made for", {"origin": "http://shell.test"}),
                            ("made for", {"origin": "https://shell.test:8443"}),
                            ("made for", {"origin": "https://sub.shell.test"}), ("made for", {"origin": None}),
                            ("not our challenge", {"challenge": pk.enc(b"d" * 56)}),
                            ("the challenge", {"challenge": 5}),
                            ("another site's page", {"crossOrigin": True}), ("another site's page", {"crossOrigin": 1}),
                            ("another site's page", {"topOrigin": "https://shell.test"})):
            self.refused(why, self.usb.answer(CHALLENGE, client=client))
        for raw in (b"[1, 2]", b"\xff\xfe{}", b"{", b"[" * 2000):
            self.refused("", {**self.usb.answer(CHALLENGE), "clientDataJSON": pk.enc(raw)})

    def test_authenticator_data(self):
        self.refused("another site", self.usb.answer(CHALLENGE, site="evil.test"))
        self.refused("PIN", self.usb.answer(CHALLENGE, flags=pk.PRESENT))                     # a touch alone
        self.refused("PIN", self.usb.answer(CHALLENGE, flags=pk.VERIFIED))
        self.refused("backup flags", self.usb.answer(CHALLENGE, flags=0x05 | pk.BACKED_UP))
        self.refused("backup flags", self.usb.answer(CHALLENGE, flags=0x05 | pk.ELIGIBLE))   # it wasn't when added
        self.refused("backup flags", self.phone.answer(CHALLENGE, flags=0x05), key=self.phone.parsed())
        self.refused("another user handle", self.usb.answer(CHALLENGE, handle=b"x" * 32))

    def test_counter(self):
        for count, last in ((5, 5), (4, 5), (0, 5)):
            self.refused("its counter", self.usb.answer(CHALLENGE, count=count), last=last)

    def test_signature(self):
        good = self.usb.answer(CHALLENGE)
        other = self.Soft(HOST)
        self.refused("another key's id", good, key=other.parsed())
        self.refused("the signature is wrong", good, key={**self.usb.parsed(), "key": other.der})
        auth = bytearray(pk.dec(good["authenticatorData"], 37, 37))
        auth[36] ^= 1                                                                        # the counter, after signing
        self.refused("the signature is wrong", {**good, "authenticatorData": pk.enc(bytes(auth))})
        client = pk.dec(good["clientDataJSON"], 2, 2048).replace(b"}", b" }")
        self.refused("the signature is wrong", {**good, "clientDataJSON": pk.enc(client)})
        sig = bytearray(pk.dec(good["signature"], 8, 72))
        sig[-1] ^= 1
        self.refused("the signature is wrong", {**good, "signature": pk.enc(bytes(sig))})
        self.refused("the signature is wrong", {**good, "signature": pk.enc(b"\x30\x06\x02\x01\x00\x02\x01\x00")})

    def test_fields(self):
        good = self.usb.answer(CHALLENGE)
        for field, high in (("id", 1023), ("authenticatorData", 1024), ("clientDataJSON", 2048), ("signature", 72),
                            ("userHandle", 64)):
            for bad in (None, 5, "", "a", "!!!!", "ab c", good[field] + "=", good[field] + "\n", "é" * 8,
                        pk.enc(b"x" * (high + 1)), "A" * 100000):
                self.refused("", {**good, field: bad})
        self.assertEqual(pk.dec("QUJDRA", 1, 9), b"ABCD")
        for loose in ("QUJDRB", "QUJD!!RA", "QUJDRA==", "QUJD\nRA"):          # Python's decoder takes all four
            with self.assertRaises(pk.Refused):
                pk.dec(loose, 1, 9)

    def test_public_key(self):
        self.assertEqual(pk.public_key(self.usb.der), self.usb.der)
        for bad in (self.Soft(HOST, curve="secp384r1").der, self.Soft(HOST, curve="secp256k1").der,
                    self.usb.der[:-1], self.usb.der + b"x", b""):
            with self.assertRaises(pk.Refused):
                pk.public_key(bad)
        off = self.usb.der[:-1] + bytes([self.usb.der[-1] ^ 1])                 # not a point of the curve
        self.refused("the signature is wrong", self.usb.answer(CHALLENGE), key={**self.usb.parsed(), "key": off})

    def test_openssl_missing_or_hanging(self):
        self.addCleanup(os.environ.__setitem__, "PATH", os.environ["PATH"])
        self.addCleanup(setattr, pk, "OPENSSL_WAIT", pk.OPENSSL_WAIT)
        good, before = self.usb.answer(CHALLENGE), len(os.listdir("/proc/self/fd"))
        d = tempfile.mkdtemp()
        os.environ["PATH"] = d
        self.refused("the signature is wrong", good)
        with open(os.path.join(d, "openssl"), "w") as f:
            f.write("#!/bin/sh\nexec /bin/sleep 30\n")
        os.chmod(f.name, 0o755)
        pk.OPENSSL_WAIT, t = 0.3, time.monotonic()
        self.refused("the signature is wrong", good)
        self.assertLess(time.monotonic() - t, 5)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)              # nothing left open

    def test_records(self):
        a, b = self.usb.record("usb"), self.phone.record("phone")
        got = pk.records({"keys": [a, b]})
        self.assertEqual([(k["name"], k["id"], k["key"], k["eligible"]) for k in got],
                         [("usb", self.usb.id, self.usb.der, False), ("phone", self.phone.id, self.phone.der, True)])
        self.assertEqual(pk.records({}), [])
        for bad in ("x", {}, [5], [{}], [{**a, "name": "Not This"}], [{**a, "name": "a" * 21}], [{**a, "id": ""}],
                    [{**a, "key": pk.enc(b"x" * 91)}], [{**a, "eligible": 1}], [a, a], [a, {**b, "name": "usb"}],
                    [a, {**b, "id": a["id"]}], [a] * 11):
            with self.assertRaises(ValueError):
                pk.records({"keys": bad})

    def test_handle_and_fingerprint(self):
        self.assertEqual(len(pk.handle(HOST)), 32)
        self.assertNotEqual(pk.handle(HOST), pk.handle("shell2.test"))
        self.assertRegex(pk.fingerprint(b"id", self.usb.der), r"^[0-9a-f]{4}( [0-9a-f]{4}){3}$")
        self.assertNotEqual(pk.fingerprint(b"id", self.usb.der), pk.fingerprint(b"ie", self.usb.der))


class SmallFileTest(unittest.TestCase):
    """util.read_small: root reads what another user can write."""

    def test_read_small(self):
        from hbkit import util
        d = tempfile.mkdtemp()
        path = os.path.join(d, "f")
        self.assertIsNone(util.read_small(path))
        with open(path, "wb") as f:
            f.write(b"x" * 20)
        self.assertEqual(util.read_small(path, 20), b"x" * 20)
        self.assertIsNone(util.read_small(path, 19))
        os.symlink(path, path + "link")
        self.assertIsNone(util.read_small(path + "link"))
        self.assertIsNone(util.read_small(d))
        os.mkfifo(path + "pipe")
        self.assertTrue(stat.S_ISFIFO(os.stat(path + "pipe").st_mode))
        t = time.monotonic()
        self.assertIsNone(util.read_small(path + "pipe"))
        self.assertLess(time.monotonic() - t, 1)                                # not waited for
        for text, want in ((b'{"a": 1}', {"a": 1}), (b"[1]", {}), (b"{", {}), (b"", {}), (b"\xff", {}), (b"[" * 8000, {})):
            with open(path, "wb") as f:
                f.write(text)
            self.assertEqual(util.read_small_json(path), want, text[:20])

    def test_lock_without_waiting(self):
        from hbkit import util
        path = os.path.join(tempfile.mkdtemp(), "lock")
        with util.Lock(path, wait=False):
            with self.assertRaises(BlockingIOError):
                with util.Lock(path, wait=False):
                    pass
        with util.Lock(path, wait=False):
            pass


if __name__ == "__main__":
    unittest.main()
