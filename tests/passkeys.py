"""A key in software for the tests: P-256 by openssl, answers as a browser would give them."""
import hashlib
import json
import os
import struct
import subprocess
import tempfile

import tools  # noqa: F401  (puts lib/ on sys.path)
from hbkit import passkey


class SoftKey:
    def __init__(self, host, curve="prime256v1", eligible=False):
        self.host, self.eligible, self.count = host, eligible, 0
        self.id = os.urandom(32)
        self.pem = os.path.join(tempfile.mkdtemp(), "key.pem")
        subprocess.run(["openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", self.pem], check=True)
        self.der = subprocess.run(["openssl", "pkey", "-in", self.pem, "-pubout", "-outform", "DER"], check=True,
                                  capture_output=True).stdout

    def record(self, name="usb"):
        """As webshell.json has it."""
        return {"name": name, "id": passkey.enc(self.id), "key": passkey.enc(self.der), "eligible": self.eligible,
                "made": "2026-12-23"}

    def parsed(self):
        """As the daemon uses it."""
        return {"id": self.id, "key": self.der, "eligible": self.eligible}

    def answer(self, challenge, *, flags=None, count=None, site=None, client=None, drop=(), handle=None,
               before=b""):
        """What the browser posts for a login: challenge as bytes. client: changes to the client data; before: put
        in front of it."""
        if count is None:
            self.count += 0 if self.eligible else 1
            count = self.count
        if flags is None:
            flags = passkey.PRESENT | passkey.VERIFIED | (passkey.ELIGIBLE | passkey.BACKED_UP if self.eligible else 0)
        auth = struct.pack("!32sBI", hashlib.sha256((site or self.host).encode()).digest(), flags, count)
        cd = {"type": "webauthn.get", "challenge": passkey.enc(challenge), "origin": f"https://{self.host}",
              "crossOrigin": False, **(client or {})}
        cd = before + json.dumps({k: v for k, v in cd.items() if k not in drop}).encode()
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.pem], check=True, capture_output=True,
                             input=auth + hashlib.sha256(cd).digest()).stdout
        return {"id": passkey.enc(self.id), "authenticatorData": passkey.enc(auth), "clientDataJSON": passkey.enc(cd),
                "signature": passkey.enc(sig), "userHandle": passkey.enc(handle or passkey.handle(self.host))}
