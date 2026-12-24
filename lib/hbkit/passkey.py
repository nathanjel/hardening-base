"""Passkeys (W3C WebAuthn): what the browser says a USB key or a phone signed, checked. For the web shell.

Standard library, and the openssl program for the signature itself. One kind of key only: ES256, ECDSA on
P-256 with SHA-256, which FIDO2 USB keys, iPhones and Android phones all have.

A key is made for one site, by its name (the RP ID: webshell.host). The site keeps the key's id and public
key; none of it is secret. At a login the site hands out a challenge, and the key signs it together with the
site's name as the browser sees it, so an answer given to another site is worth nothing here.
"""
import base64
import hashlib
import json
import os
import re
import struct
import subprocess

MAX_KEYS = 10
MAX_ID = 1023                          # WebAuthn's own limit
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,19}")
# How a P-256 public key begins as DER (SubjectPublicKeyInfo): its kind, its curve, an uncompressed point.
# 64 bytes follow, the point.
P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
PRESENT, VERIFIED, ELIGIBLE, BACKED_UP = 0x01, 0x04, 0x08, 0x10      # the flags in the authenticator data
OPENSSL_WAIT = 2


class Refused(Exception):
    """The answer isn't good; str() says why, for the log."""


class Expired(Refused):
    """The challenge is ours but too old: nobody's failure."""


def enc(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def dec(text, low, high, what="a field"):
    """The bytes of base64url text, low to high of them. Only the one way of writing them: Python's decoder
    also takes junk between the letters, and loose bits at the end."""
    if not isinstance(text, str) or len(text) > high * 4 // 3 + 4:
        raise Refused(f"{what} is missing or too long")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        raise Refused(f"{what} isn't base64url") from None
    if enc(data) != text:
        raise Refused(f"{what} isn't base64url as it should be")
    if not low <= len(data) <= high:
        raise Refused(f"{what} has {len(data)} bytes")
    return data


def handle(host):
    """The user handle, the same for every key: the web shell has one user. It names nobody, and because it
    never changes, making a key again replaces the old entry on the USB key or phone."""
    return hashlib.sha256(b"hb webshell " + host.encode()).digest()


def public_key(der):
    """der when it is a P-256 public key as browsers give it. (That the point is on the curve, openssl checks.)"""
    if len(der) != len(P256) + 64 or not der.startswith(P256):
        raise Refused("not a P-256 public key")
    return der


def fingerprint(key_id, der):
    """What the page and the terminal both show of a new key: 16 hex digits in fours. The public key has a
    fixed length, so the two run together can be split one way only."""
    h = hashlib.sha256(key_id + der).hexdigest()[:16]
    return " ".join(h[i:i + 4] for i in range(0, 16, 4))


def records(auth):
    """The keys in webshell.json, each {name, id, key, eligible, made} with id and key as bytes; [] without any.
    ValueError says what is wrong with them."""
    out = []
    keys = auth.get("keys", [])
    if not isinstance(keys, list) or len(keys) > MAX_KEYS:
        raise ValueError(f"\"keys\" must be a list of at most {MAX_KEYS}")
    for k in keys:
        name = k.get("name") if isinstance(k, dict) else None
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError("a key without a proper name")
        try:
            key = {"name": name, "id": dec(k.get("id"), 1, MAX_ID, "its id"),
                   "key": public_key(dec(k.get("key"), 1, 200, "its public key"))}
        except Refused as e:
            raise ValueError(f"key {name}: {e}") from None
        if not isinstance(k.get("eligible"), bool):
            raise ValueError(f"key {name}: \"eligible\" must be true or false")
        if any(key["name"] == o["name"] or key["id"] == o["id"] for o in out):
            raise ValueError(f"key {name} is there twice")
        out.append({**key, "eligible": k["eligible"], "made": str(k.get("made", ""))})
    return out


def _client_data(raw, host, challenge):
    try:
        c = json.loads(raw.decode("utf-8-sig"))          # a byte order mark is allowed, and no part of the JSON
    except ValueError:                                   # UnicodeDecodeError is one
        raise Refused("the client data isn't JSON") from None
    except RecursionError:
        raise Refused("the client data is nested too deep") from None
    if not isinstance(c, dict) or c.get("type") != "webauthn.get":
        raise Refused("not an answer to a login")
    if c.get("origin") != f"https://{host}":
        raise Refused(f"made for {str(c.get('origin'))[:80]!r}")
    if c.get("crossOrigin", False) is not False or "topOrigin" in c:
        raise Refused("made inside another site's page")
    challenge(dec(c.get("challenge"), 1, 200, "the challenge"))


def check(key, last, host, data, challenge):
    """(the new counter, can the key be copied) when data, the browser's answer, is a good login with key; else
    Refused. key: {id, key, eligible}, eligible None while the key is being added. last: its counter so far.
    challenge(bytes) refuses one that isn't ours. In the order of WebAuthn level 3, section 7.2."""
    if dec(data.get("id"), 1, MAX_ID, "the id") != key["id"]:
        raise Refused("another key's id")
    auth = dec(data.get("authenticatorData"), 37, 1024, "the authenticator data")
    client = dec(data.get("clientDataJSON"), 2, 2048, "the client data")
    signature = dec(data.get("signature"), 8, 72, "the signature")
    if dec(data.get("userHandle"), 1, 64, "the user handle") != handle(host):
        raise Refused("another user handle")
    _client_data(client, host, challenge)
    site, flags, count = struct.unpack("!32sBI", auth[:37])
    if site != hashlib.sha256(host.encode()).digest():
        raise Refused("signed for another site")
    if not flags & PRESENT or not flags & VERIFIED:
        raise Refused("the key didn't ask for its PIN, fingerprint or screen lock")
    eligible = bool(flags & ELIGIBLE)
    if flags & BACKED_UP and not eligible or key["eligible"] not in (None, eligible):
        raise Refused("its backup flags don't fit")
    if (count or last) and count <= last:
        raise Refused(f"its counter went from {last} to {count}: is there a copy of the key?")
    if not signed_by(key["key"], auth + hashlib.sha256(client).digest(), signature):
        raise Refused("the signature is wrong")
    return count, eligible


def signed_by(der, message, signature):
    """Did the key der sign message? openssl says; everything goes to it in memory files. No openssl, or
    none in time: no."""
    pem = b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(der) + b"-----END PUBLIC KEY-----\n"
    fds = []
    try:
        for content in (pem, signature, message):
            fds.append(os.memfd_create("hb-passkey"))
            os.write(fds[-1], content)
            os.lseek(fds[-1], 0, os.SEEK_SET)
        pub, sig, msg = (f"/proc/self/fd/{fd}" for fd in fds)
        p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pub, "-signature", sig, msg],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           pass_fds=fds, timeout=OPENSSL_WAIT)
        return p.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False
    finally:
        for fd in fds:
            os.close(fd)
