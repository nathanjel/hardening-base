"""The web shell daemon over real sockets: who is served, logins and their limits, sessions, the
WebSocket terminal (cat on a pty instead of tmux), the public window, size limits, the pins."""
import asyncio
import base64
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import pwd
import warnings

sys.path.insert(0, os.path.dirname(__file__))
from tools import REPO  # noqa: E402,F401  (puts lib/ on sys.path)
from hbkit import otp, passkey, util, webshell as ws  # noqa: E402

PASSWORD = "correct horse battery staple"
HOST = "shell.test"
TUNNEL, INGRESS = "127.0.0.0/29", "127.0.0.9"
ME = pwd.getpwuid(os.getuid()).pw_name


class Server:
    """The daemon on 127.0.0.1:<free port>: 127.0.0.0/29 plays the tunnel, 127.0.0.9 the ingress pod."""

    def __init__(self):
        self.dir = tempfile.mkdtemp()
        self.secret = otp.new_secret()
        ws.STATE_DIR, ws.AUTH, ws.WINDOW = self.dir, os.path.join(self.dir, "auth.json"), os.path.join(self.dir, "public")
        ws.ENROL = os.path.join(self.dir, "enrol")
        with open(ws.AUTH, "w") as f:
            json.dump({"password": otp.scrypt_hash(PASSWORD), "secret": self.secret}, f)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        files, pages, bad = ws.load_assets()
        assert not bad, bad
        self.shell = ws.Shell(ws.Settings(f"127.0.0.1:{self.port}", TUNNEL, HOST, [f"{INGRESS}/32"]), files, pages)
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()
        assert self.ready.wait(5)
        self.step = int(time.time() // otp.STEP) - 1        # codes for the previous, current and next step work

    def run(self):
        self.loop = asyncio.new_event_loop()
        self.loop.run_until_complete(self.main())

    async def main(self):
        self.stop = asyncio.Event()
        await self.shell.serve(self.stop, self.ready)

    def close(self):
        self.loop.call_soon_threadsafe(self.stop.set)
        self.thread.join(5)

    def code(self):
        """A code the daemon hasn't seen yet (each works once)."""
        c = otp.hotp(otp.b32key(self.secret), self.step)
        self.step += 1
        return c

    # a plain HTTP/1.1 client

    def request(self, method, path, headers=None, body=b"", src="127.0.0.1", host=None, raw=None):
        """(status, headers, body), or None when the daemon closed without answering."""
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5, source_address=(src, 0))
        h = {"Host": host or f"127.0.0.1:{self.port}", **(headers or {})}
        if body:
            h["Content-Length"] = str(len(body))
        s.sendall(raw if raw is not None else
                  (f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items())
                   + "\r\n").encode() + body)
        data = b""
        try:
            while chunk := s.recv(65536):
                data += chunk
        except ConnectionResetError:
            pass
        s.close()
        if not data:
            return None
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode().split("\r\n")
        hdrs = {}
        for line in lines[1:]:
            k, _, v = line.partition(":")
            hdrs.setdefault(k.lower(), []).append(v.strip())
        return int(lines[0].split()[1]), hdrs, rest

    def origin(self, ingress=False):
        return {"Origin": f"https://{HOST}" if ingress else f"http://127.0.0.1:{self.port}"}

    # the public side

    H = {"X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.5"}

    def window(self, secs=60):
        with open(ws.WINDOW, "w") as f:
            json.dump({"until": time.time() + secs}, f)

    def public(self, method="GET", path="/", data=None, extra=None):
        """A request as the ingress passes it on; data: posted as JSON, as the page's script does."""
        h = {**self.H, **(self.origin(True) if method == "POST" else {}), **(extra or {})}
        body = b"" if data is None else data if isinstance(data, bytes) else json.dumps(data).encode()
        if method == "POST":
            h = {"Content-Type": "application/json", "Content-Length": str(len(body)), **h}
        return self.request(method, path, h, body, src=INGRESS, host=HOST)

    def set_keys(self, *keys, **more):
        auth = {"password": otp.scrypt_hash(PASSWORD), "secret": self.secret, "host": HOST,
                "keys": [k.record(f"key{i}") for i, k in enumerate(keys)], **more}
        with open(ws.AUTH, "w") as f:
            json.dump(auth, f)

    def challenge(self):
        got = self.public("POST", "/login/key/begin", {})
        return passkey.dec(json.loads(got[2])["challenge"], 56, 56)

    def key_login(self, key, **how):
        return self.public("POST", "/login/key", key.answer(self.challenge(), **how))

    def login(self, password=PASSWORD, code=None, src="127.0.0.1", ingress=False, extra=None):
        body = urllib.parse.urlencode({"password": password, "code": code or self.code()}).encode()
        h = {**self.origin(ingress), "Content-Type": "application/x-www-form-urlencoded", **(extra or {})}
        return self.request("POST", "/login", h, body, src=src, host=HOST if ingress else None)

    # a WebSocket client

    def ws_open(self, cookie, origin=True, src="127.0.0.1", ingress=False, extra=None):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5, source_address=(src, 0))
        key = base64.b64encode(os.urandom(16)).decode()
        h = {"Host": HOST if ingress else f"127.0.0.1:{self.port}", "Upgrade": "websocket", "Connection": "Upgrade",
             "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": key, "Cookie": cookie,
             **(self.origin(ingress) if origin else {}), **(extra or {})}
        s.sendall(("GET /ws HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = s.recv(1)
            if not chunk:
                break
            head += chunk
        return s, int(head.split()[1]) if head else None

    @staticmethod
    def ws_send(s, op, payload, mask=True):
        n = len(payload)
        b2 = (0x80 if mask else 0)
        head = struct.pack("!BB", 0x80 | op, b2 | n) if n < 126 else (
            struct.pack("!BBH", 0x80 | op, b2 | 126, n) if n < 65536 else struct.pack("!BBQ", 0x80 | op, b2 | 127, n))
        if mask:
            key = os.urandom(4)
            payload = bytes(b ^ key[i % 4] for i, b in enumerate(payload))
            head += key
        s.sendall(head + payload)

    @staticmethod
    def ws_recv(s):
        def exact(n):
            buf = b""
            while len(buf) < n:
                chunk = s.recv(n - len(buf))
                if not chunk:
                    raise EOFError
                buf += chunk
            return buf
        b1, b2 = exact(2)
        n = b2 & 0x7F
        if n == 126:
            n = struct.unpack("!H", exact(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", exact(8))[0]
        return b1 & 0x0F, exact(n)


def cookie_of(resp):
    return resp[1]["set-cookie"][0].split(";")[0]


class Daemon(unittest.TestCase):
    def setUp(self):
        warnings.simplefilter("ignore", DeprecationWarning)    # fork() from the test's server thread
        warnings.simplefilter("ignore", ResourceWarning)
        self.saved = {n: getattr(ws, n) for n in ("STATE_DIR", "AUTH", "TERMINAL", "FAIL_DELAY", "SESSION_IDLE", "TICK",
                                                     "log")}
        self.logs = []
        ws.TERMINAL, ws.FAIL_DELAY, ws.TICK, ws.log = ("/bin/cat",), 0, 0.2, self.logs.append
        self.srv = Server()

    def tearDown(self):
        self.srv.close()
        for n, v in self.saved.items():
            setattr(ws, n, v)


class WebShellTest(Daemon):
    def test_login_page_and_its_headers(self):
        status, h, body = self.srv.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b'action="/login"', body)
        self.assertIn("script-src 'self'", h["content-security-policy"][0])
        self.assertIn("frame-ancestors 'none'", h["content-security-policy"][0])
        self.assertEqual(h["x-frame-options"], ["DENY"])
        # Browsers send "Origin: null" on form POSTs from a no-referrer page, and the login would be refused.
        self.assertIn(h["referrer-policy"][0], ("same-origin", "strict-origin", "strict-origin-when-cross-origin"))
        self.assertNotIn("strict-transport-security", h)        # plain HTTP inside the tunnel

    def test_who_is_dropped(self):
        self.assertIsNone(self.srv.request("GET", "/", host="evil.example"))      # DNS rebinding
        self.assertIsNone(self.srv.request("GET", "/", src=INGRESS, host=HOST,     # no public window
                                           headers={"X-Forwarded-Proto": "https"}))
        self.assertIsNone(self.srv.request("GET", "/", src="127.0.0.20"))        # neither tunnel nor ingress

    def test_login_terminal_logout(self):
        s = self.srv
        self.assertEqual(s.request("POST", "/login", {"Content-Type": "application/x-www-form-urlencoded"},
                                   b"password=x&code=123456")[0], 403)          # no Origin
        bad = s.login(password="wrong password here", code="000000")
        self.assertEqual((bad[0], bad[1]["location"]), (303, ["/?m=bad"]))
        code = s.code()
        ok = s.login(code=code)
        self.assertEqual((ok[0], ok[1]["location"]), (303, ["/"]))
        attrs = ok[1]["set-cookie"][0]
        self.assertTrue(attrs.startswith("hbws="))
        for a in ("HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(a, attrs)
        self.assertNotIn("Secure", attrs)
        self.assertEqual(s.login(code=code)[1]["location"], ["/?m=bad"])          # a code works once
        cookie = cookie_of(ok)
        self.assertIn(b'id="term"', s.request("GET", "/", {"Cookie": cookie})[2])
        self.assertEqual(s.ws_open(cookie, origin=False)[1], 403)
        self.assertEqual(s.ws_open("hbws=forged")[1], 403)
        sock, status = s.ws_open(cookie)
        self.assertEqual(status, 101)
        s.ws_send(sock, 1, b'r{"c":100,"r":30}')
        s.ws_send(sock, 1, b"ihello from the test\n")
        got = b""
        while b"hello from the test" not in got:
            op, data = s.ws_recv(sock)
            self.assertEqual(op, 2)
            got += data
        out = s.request("POST", "/logout", {**s.origin(), "Cookie": cookie, "Content-Length": "0"})
        self.assertEqual(out[1]["location"], ["/?m=out"])
        while True:                                     # logging out closes the terminal with 4001
            op, data = s.ws_recv(sock)
            if op == 8:
                self.assertEqual(struct.unpack("!H", data[:2])[0], 4001)
                break
        self.assertIn(b'action="/login"', s.request("GET", "/", {"Cookie": cookie})[2])
        sock.close()
        logged = "\n".join(self.logs)                       # who and from where, never what
        self.assertIn("login: 127.0.0.1 via wg", logged)
        for secret in (PASSWORD, "wrong password here", code, "hello from the test"):
            self.assertNotIn(secret, logged)

    def test_failures_slow_down_then_lock(self):
        s = self.srv
        for _ in range(ws.IP_FAILS):
            self.assertEqual(s.login(password="nope nope nope", code="000000")[1]["location"], ["/?m=bad"])
        self.assertEqual(s.login()[1]["location"], ["/?m=slow"])                  # even the right one
        for src in ("127.0.0.2", "127.0.0.3", "127.0.0.4"):
            for _ in range(ws.IP_FAILS):
                s.login(password="nope nope nope", code="000000", src=src)
        self.assertTrue(os.path.exists(os.path.join(s.dir, "lock")))
        self.assertEqual(s.login(src="127.0.0.5")[1]["location"], ["/?m=locked"])
        os.remove(os.path.join(s.dir, "lock"))                                    # hb webshell unlock
        self.assertEqual(s.login(src="127.0.0.5")[1]["location"], ["/"])

    def test_public_window(self):
        s = self.srv
        h = {"X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.5"}
        with open(os.path.join(s.dir, "public"), "w") as f:
            json.dump({"until": time.time() + 60}, f)
        status, hdrs, _ = s.request("GET", "/", h, src=INGRESS, host=HOST)
        self.assertEqual(status, 200)
        self.assertIn("strict-transport-security", hdrs)
        self.assertIsNone(s.request("GET", "/", {"X-Forwarded-Proto": "http"}, src=INGRESS, host=HOST))
        self.assertEqual(s.request("GET", "/", h, src=INGRESS, host=HOST + ":443")[0], 200)   # the port spelled out
        self.assertIsNone(s.request("GET", "/", h, src=INGRESS, host=HOST + ":8443"))
        self.assertIsNone(s.request("GET", "/", h, src=INGRESS))                  # tunnel Host via the ingress
        ok = s.login(src=INGRESS, ingress=True, extra=h)
        attrs = ok[1]["set-cookie"][0]
        self.assertTrue(attrs.startswith("__Host-hbws="))
        self.assertIn("Secure", attrs)
        self.assertEqual(s.shell.last_login["client"], "203.0.113.5")            # X-Forwarded-For, from the ingress
        # traefik marks WebSocket upgrades X-Forwarded-Proto: wss (the first phone login met a 502 here)
        sock, status = s.ws_open(cookie_of(ok), src=INGRESS, ingress=True,
                                 extra={"X-Forwarded-Proto": "wss", "X-Forwarded-For": "203.0.113.5"})
        self.assertEqual(status, 101)
        sock.close()
        self.assertIsNone(s.ws_open(cookie_of(ok), src=INGRESS, ingress=True, extra={"X-Forwarded-Proto": "ws"})[1])
        tunnel_cookie = cookie_of(ok).replace("__Host-hbws", "hbws")
        self.assertIn(b'action="/login"', s.request("GET", "/", {"Cookie": tunnel_cookie})[2])
        with open(os.path.join(s.dir, "public"), "w") as f:
            json.dump({"until": time.time() - 1}, f)
        self.assertIsNone(s.request("GET", "/", h, src=INGRESS, host=HOST))      # the window has passed

    def test_limits(self):
        s = self.srv
        self.assertIsNone(s.request("GET", "/", raw=b"GET / HTTP/1.1\r\nX-Big: " + b"a" * 9000 + b"\r\n\r\n"))
        self.assertEqual(s.request("POST", "/login", {**s.origin(), "Content-Length": "5000"})[0], 413)
        self.assertEqual(s.request("GET", "/", raw=b"GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n")[0], 400)
        cookie = cookie_of(s.login())
        sock, _ = s.ws_open(cookie)
        s.ws_send(sock, 1, b"ihi", mask=False)                                    # browsers must mask
        op, data = s.ws_recv(sock)
        while op != 8:
            op, data = s.ws_recv(sock)
        self.assertEqual(struct.unpack("!H", data[:2])[0], 1002)
        sock, _ = s.ws_open(cookie)
        s.ws_send(sock, 1, b"i" + b"x" * (ws.MAX_FRAME + 1))
        op, data = s.ws_recv(sock)
        while op != 8:
            op, data = s.ws_recv(sock)
        self.assertEqual(struct.unpack("!H", data[:2])[0], 1009)
        for _ in range(50):                                 # the two closed above finish their cleanup
            if not s.shell.terminals:
                break
            time.sleep(0.1)
        socks = [s.ws_open(cookie) for _ in range(ws.MAX_TERMINALS)]
        self.assertEqual([st for _, st in socks], [101] * ws.MAX_TERMINALS)
        extra, status = s.ws_open(cookie)
        self.assertEqual(status, 503)
        for sock, _ in socks + [(extra, None)]:
            sock.close()

    def test_idle_session_ends(self):
        ws.SESSION_IDLE = 1
        cookie = cookie_of(self.srv.login())
        time.sleep(1.5)
        self.assertIn(b'action="/login"', self.srv.request("GET", "/", {"Cookie": cookie})[2])


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class KeyTest(Daemon):
    """Passkeys at the public address."""

    def setUp(self):
        from passkeys import SoftKey
        super().setUp()
        self.Soft, self.usb, self.phone = SoftKey, SoftKey(HOST), SoftKey(HOST, eligible=True)
        self.srv.set_keys(self.usb, self.phone)
        self.srv.window()

    def error(self, resp):
        self.assertEqual(resp[0], 403)
        return json.loads(resp[2])["error"]

    def test_key_login(self):
        s = self.srv
        for key, name in ((self.usb, "key0"), (self.phone, "key1"), (self.usb, "key0")):
            ok = s.key_login(key)
            self.assertEqual((ok[0], json.loads(ok[2])), (200, {"ok": True}))
            self.assertTrue(ok[1]["set-cookie"][0].startswith("__Host-hbws="))
            for a in ("HttpOnly", "SameSite=Strict", "Secure", "Path=/"):
                self.assertIn(a, ok[1]["set-cookie"][0])
            self.assertIn(b'id="term"', s.public(extra={"Cookie": cookie_of(ok)})[2])
            self.assertIn(f"login: 203.0.113.5 via ingress with key {name}", self.logs)
        sock, status = s.ws_open(cookie_of(ok), src=INGRESS, ingress=True, extra=s.H)
        self.assertEqual(status, 101)
        sock.close()
        c = s.challenge()                                                # with the byte order mark the spec allows
        for code in (200, 403):
            self.assertEqual(s.public("POST", "/login/key", self.phone.answer(c, before=b"\xef\xbb\xbf"))[0], code)

    def test_only_at_the_public_address(self):
        s = self.srv
        h = {**s.origin(), "Content-Type": "application/json"}
        with open(ws.ENROL, "w") as f:
            json.dump({"host": HOST, "until": time.time() + 60, "token": "x"}, f)
        for path in ("/login/key", "/login/key/begin", "/key/begin", "/key/done"):
            self.assertEqual(s.request("POST", path, h, b"{}")[0], 404, path)
        self.assertEqual(s.request("GET", "/key")[0], 404)
        self.assertNotIn(b"key-login", s.request("GET", "/")[2])
        c = s.challenge()
        s.window(-1)                                                    # the window has passed
        self.assertIsNone(s.public("POST", "/login/key", self.usb.answer(c)))

    def test_the_windows_end_closes_what_is_open(self):
        s = self.srv
        over_wg = cookie_of(s.login())
        jar = cookie_of(s.key_login(self.usb))
        sock, status = s.ws_open(jar, src=INGRESS, ingress=True, extra=s.H)
        self.assertEqual(status, 101)
        self.addCleanup(sock.close)
        time.sleep(0.6)
        self.assertIn(b'id="term"', s.public(extra={"Cookie": jar})[2])   # still open: nothing ends
        s.window(-1)
        while True:
            op, data = s.ws_recv(sock)
            if op == 8:
                break
        self.assertEqual(struct.unpack("!H", data[:2])[0], 4001)
        self.assertEqual([x["via"] for x in s.shell.sessions.values()], ["wg"])
        s.window()                                                      # opened again: that session is gone
        self.assertIn(b'id="key-login"', s.public(extra={"Cookie": jar})[2])
        self.assertIn(b'id="term"', s.request("GET", "/", {"Cookie": over_wg})[2])

    def test_only_from_the_page(self):
        s = self.srv
        good = self.usb.answer(s.challenge())
        for h in ({"Origin": "https://evil.test"}, {"Origin": "null"}, {"Content-Type": "text/plain"},
                  {"Content-Type": "application/x-www-form-urlencoded"}):
            self.assertEqual(s.public("POST", "/login/key", good, h)[0], 403)
        for junk in (b"", b"[]", b"{", b"\xff", b"5"):
            self.assertEqual(s.public("POST", "/login/key", junk)[0], 403)
        self.assertEqual(s.public("GET", "/login/key")[0], 404)
        self.assertEqual(s.public("POST", "/login/key", good)[0], 200)

    def test_a_challenge_works_once_and_not_for_long(self):
        s = self.srv
        c = s.challenge()
        self.assertEqual(s.public("POST", "/login/key", self.phone.answer(c))[0], 200)
        self.assertIn("isn't accepted", self.error(s.public("POST", "/login/key", self.phone.answer(c))))
        self.assertIn("used before", self.logs[-1])
        forged = c[:-1] + bytes([c[-1] ^ 1])
        self.error(s.public("POST", "/login/key", self.phone.answer(forged)))
        later = c[:16] + struct.pack("!Q", int(time.time()) + 9999) + c[24:]
        self.error(s.public("POST", "/login/key", self.phone.answer(later)))
        self.assertEqual(len(s.shell.fails["203.0.113.5"]), 3)
        self.addCleanup(setattr, ws, "CHALLENGE_LIFE", ws.CHALLENGE_LIFE)
        ws.CHALLENGE_LIFE = -1
        for _ in range(ws.IP_FAILS + 1):                                # too old: nobody's failure
            self.assertIn("took too long", self.error(s.key_login(self.phone)))
        self.assertEqual(len(s.shell.fails["203.0.113.5"]), 3)

    def test_refused_and_counted_for_the_address_only(self):
        s = self.srv
        self.error(s.key_login(self.Soft(HOST)))                       # not registered
        self.assertIn("isn't registered", self.logs[-1])
        self.error(s.key_login(self.usb, flags=passkey.PRESENT))        # no PIN
        self.error(s.key_login(self.usb, client={"origin": "https://evil.test"}))
        for bad in ({}, {"id": 5}):
            self.error(s.public("POST", "/login/key", bad))
        for path in ("/login/key/begin", "/login/key"):                 # 5 failures: this address waits
            self.assertIn("Too many", self.error(s.public("POST", path, {})))
        s.H = {**s.H, "X-Forwarded-For": "203.0.113.6"}
        self.assertEqual(s.key_login(self.usb)[0], 200)
        for i in range(ws.ALL_FAILS + 1):                               # never everyone's lock
            s.H = {**s.H, "X-Forwarded-For": f"203.0.113.{10 + i}"}
            self.error(s.public("POST", "/login/key", {"id": "AAAA"}))
        self.assertFalse(ws.locked())

    def test_the_password_lock_leaves_keys_alone(self):
        s = self.srv
        for i in range(ws.ALL_FAILS):
            s.login(password="nope nope nope", code="000000", src=INGRESS, ingress=True,
                    extra={**s.H, "X-Forwarded-For": f"203.0.113.{10 + i}"})
        self.assertTrue(ws.locked())
        self.assertEqual(s.login()[1]["location"], ["/?m=locked"])
        self.assertIn(b"Password logins are locked", s.public(path="/?m=locked")[2])
        self.assertEqual(s.key_login(self.usb)[0], 200)

    def test_counters_stay(self):
        s = self.srv
        state = os.path.join(s.dir, "state.json")
        self.assertEqual(s.key_login(self.usb, count=41)[0], 200)
        self.assertEqual(s.login()[1]["location"], ["/"])                # a password login writes the same file
        kept = util.read_json(state, {})
        self.assertEqual(kept["counts"], {passkey.enc(self.usb.id): 41})
        self.assertGreater(kept["last_step"], 0)
        self.error(s.key_login(self.usb, count=41))
        self.assertIn("its counter went from 41 to 41", self.logs[-1])
        again = ws.Shell(s.shell.s, s.shell.files, s.shell.pages)      # a restart
        self.assertEqual((again.counts, again.last_step), (kept["counts"], kept["last_step"]))
        s.set_keys(self.phone)                                           # a removed key's counter goes with it
        self.assertEqual(s.key_login(self.phone)[0], 200)
        self.assertEqual(util.read_json(state, {})["counts"], {passkey.enc(self.phone.id): 0})
        mine = {passkey.enc(self.phone.id): 7}
        for change, kept in (({"host": "old.test"}, mine), ({"keys": 5}, mine), ({"keys": []}, {})):
            again.counts = dict(mine)                                    # keys of another host, or unreadable: kept
            s.set_keys(self.phone, **change)
            again.save_state()
            self.assertEqual(util.read_json(state, {})["counts"], kept)
        os.remove(ws.AUTH)
        again.counts = dict(mine)
        again.save_state()
        self.assertEqual(util.read_json(state, {})["counts"], mine)
        for junk in ({"counts": 5}, {"counts": {"a": "b"}}):
            util.write_json(state, junk)
            self.assertEqual(ws.Shell(s.shell.s, s.shell.files, s.shell.pages).counts, {})

    def test_what_each_address_takes(self):
        s = self.srv
        KEY, PW = b'id="key-login"', b'action="/login"'

        def seen(resp):
            self.assertNotIn(b"<!--", resp[2])
            return KEY in resp[2], PW in resp[2]
        self.assertEqual((seen(s.public()), seen(s.request("GET", "/"))), ((True, True), (False, True)))
        self.assertEqual(s.login(src=INGRESS, ingress=True, extra=s.H)[1]["location"], ["/"])
        s.shell.s.keys_only = True
        self.assertEqual((seen(s.public()), seen(s.request("GET", "/"))), ((True, False), (False, True)))
        for _ in range(ws.IP_FAILS + 1):
            self.assertEqual(s.login(code="000000", src=INGRESS, ingress=True, extra=s.H)[0], 403)
        self.assertNotIn("203.0.113.5", s.shell.fails)                  # refused, not counted
        self.assertEqual(s.key_login(self.usb)[0], 200)
        self.assertEqual(s.login()[1]["location"], ["/"])                # the tunnel takes the password as ever
        s.shell.s.keys_only = False
        for auth in ({"keys": []}, {"host": "old.test"}, {"keys": [{**self.usb.record(), "key": "AAAA"}]}, {"keys": 5}):
            s.set_keys(self.usb, **auth)                                 # no key that works: as if there were none
            self.assertEqual(seen(s.public()), (False, True))
            self.assertEqual(s.public("POST", "/login/key/begin", {})[0], 404)
        self.assertEqual(s.login()[1]["location"], ["/"])

    def test_body_limits(self):
        s = self.srv
        for path, most in (("/login", 2048), ("/login/key/begin", 2048), ("/key/begin", 2048),
                           ("/login/key", 8192), ("/key/done", 8192)):
            self.assertNotEqual(s.public("POST", path, b"x" * most)[0], 413, path)
            self.assertEqual(s.public("POST", path, b"x" * (most + 1))[0], 413, path)
        self.assertEqual(s.public("POST", "/login/key", extra={"Content-Length": "9" * 5000})[0], 413)

    # adding a key

    def enrol(self, link="the link", until=60, **more):
        import hashlib
        util.write_json(ws.ENROL, {"host": HOST, "name": "new", "until": time.time() + until, "known": [],
                                   "token": hashlib.sha256(link.encode()).hexdigest(), **more})
        return link

    def bring(self, key, link, **how):
        b = json.loads(self.srv.public("POST", "/key/begin", {"link": link})[2])
        answer = key.answer(passkey.dec(b["challenge"], 56, 56), **how)
        return self.srv.public("POST", "/key/done", {"link": link, "publicKey": passkey.enc(key.der), **answer})

    def test_add_a_key(self):
        s, new = self.srv, self.Soft(HOST, eligible=True)
        self.assertEqual([s.public("GET", "/key")[0], s.public("POST", "/key/begin", {"link": "the link"})[0]], [404, 404])
        link = self.enrol(known=[passkey.enc(self.usb.id)])
        page = s.public("GET", "/key")
        self.assertEqual(page[0], 200)
        self.assertIn(b"/static/key.js", page[2])
        b = json.loads(s.public("POST", "/key/begin", {"link": link})[2])
        self.assertEqual((b["host"], b["user"].split("@")[0], b["known"]), (HOST, ME, [passkey.enc(self.usb.id)]))
        self.assertEqual(passkey.dec(b["handle"], 32, 32), passkey.handle(HOST))
        done = self.bring(new, link)
        self.assertEqual((done[0], json.loads(done[2])), (200, {"code": passkey.fingerprint(new.id, new.der)}))
        got = util.read_json(os.path.join(s.dir, "enrol.json"), {})
        self.assertEqual(got, {"token": util.read_json(ws.ENROL, {})["token"], "id": passkey.enc(new.id),
                               "key": passkey.enc(new.der), "eligible": True, "client": "203.0.113.5"})
        self.assertIn("brought its key already", self.error(self.bring_again(link, new)))
        s.shell.__init__(s.shell.s, s.shell.files, s.shell.pages)        # nor after a restart
        self.assertIn("brought its key already", self.error(self.bring_again(link, self.Soft(HOST))))
        self.assertEqual(util.read_json(os.path.join(s.dir, "enrol.json"), {}), got)
        self.error(s.key_login(new))                                     # not before root has saved it
        self.assertEqual(s.shell.sessions, {})

    def test_its_counter_starts_with_the_try(self):
        s, new = self.srv, self.Soft(HOST)
        self.assertEqual(self.bring(new, self.enrol(), count=41)[0], 200)
        self.assertEqual(s.login()[1]["location"], ["/"])                # writes the same file, the key not saved yet
        for _ in range(2):                                               # restarted meanwhile, for another reason
            s.shell.__init__(s.shell.s, s.shell.files, s.shell.pages)
            s.shell.save_state()
        s.set_keys(self.usb, new)                                        # root saves it and restarts the daemon
        s.shell.__init__(s.shell.s, s.shell.files, s.shell.pages)
        self.error(s.key_login(new, count=41))
        self.assertIn("its counter went from 41 to 41", self.logs[-1])
        self.assertEqual(s.key_login(new, count=42)[0], 200)

    def bring_again(self, link, key):
        c = passkey.dec(self.srv.shell.challenge(), 56, 56)
        return self.srv.public("POST", "/key/done", {"link": link, "publicKey": passkey.enc(key.der), **key.answer(c)})

    def test_add_needs_the_link(self):
        s, new = self.srv, self.Soft(HOST)
        self.enrol()
        for data in ({}, {"link": ""}, {"link": "another"}, {"link": 5}, {"link": "\ud800"}):
            self.assertIn("isn't the link", self.error(s.public("POST", "/key/begin", data)))
        self.assertIn("Too many", self.error(s.public("POST", "/key/begin", {"link": "the link"})))
        self.assertEqual(len(s.shell.all_fails), 0)
        s.H = {**s.H, "X-Forwarded-For": "203.0.113.6"}
        self.assertIn("isn't the link", self.error(self.bring_again("another", new)))
        self.assertIn("isn't the link", self.error(self.bring_again(None, new)))
        self.enrol(until=-1)
        self.assertEqual(self.bring_again("the link", new)[0], 404)
        self.enrol(host="old.test")
        self.assertEqual(self.bring_again("the link", new)[0], 404)
        self.assertFalse(os.path.exists(os.path.join(s.dir, "enrol.json")))
        for e in ([], {}, {"host": HOST}, {"host": HOST, "until": "x", "token": "y"}):
            util.write_json(ws.ENROL, e)
            self.assertEqual(s.public("GET", "/key")[0], 404)

    def test_add_refuses_a_bad_key(self):
        s, new = self.srv, self.Soft(HOST)
        link = self.enrol(known=[passkey.enc(self.usb.id)])
        self.assertIn("registered already", self.error(self.bring(self.usb, link)))
        self.assertIn("PIN", self.error(self.bring(new, link, flags=passkey.PRESENT)))
        self.assertIn("P-256", self.error(self.bring(self.Soft(HOST, curve="secp384r1"), link)))
        swapped = self.Soft(HOST)
        swapped.pem = new.pem                                            # signed by another key than the one it brings
        self.assertIn("signature is wrong", self.error(self.bring(swapped, link)))
        self.assertFalse(os.path.exists(os.path.join(s.dir, "enrol.json")))
        self.assertEqual(self.bring(new, link)[0], 200)                  # and a good one still can


class AdminTest(unittest.TestCase):
    """hb-webshell (root's side): the unit it writes, the objects open applies, durations."""

    def setUp(self):
        from tools import load_tool
        self.tool = load_tool("webshell")
        self.s = {"user": ME, "port": 7681, "host": "shell.example.org", "iface": "wg0", "addr": "10.77.0.1",
                  "net": "10.77.0.0/24", "ingress_from": ["10.1.0.0/16"], "class": "public", "ns": "default",
                  "issuer": "letsencrypt", "middlewares": "default-redirect-https@kubernetescrd", "max_hours": 12,
                  "public_login": "both"}

    def exec_args(self, unit):
        line = [l for l in unit.splitlines() if l.startswith("ExecStart=")][0]
        return line.split()[2:]                       # after the program and "serve"

    def test_the_window_file_is_outside_the_daemons_folder(self):
        with open(os.path.join(REPO, "lib", "hbkit", "webshell.py")) as f:
            self.assertIn(f'WINDOW = "{self.tool.WINDOW}"', f.read())       # both sides mean the same file
        self.assertFalse(self.tool.WINDOW.startswith(self.tool.STATE_DIR + "/"))
        self.assertEqual(os.path.dirname(self.tool.WINDOW), "/run")          # root's, and a reboot clears it

    def test_unit(self):
        unit = self.tool.unit_wanted(self.s)
        for want in (f"User={ME}\n", "LoadCredential=auth:/etc/hb/webshell.json\n", "StateDirectory=hb-webshell\n",
                     "KillMode=process\n", "After=network-online.target wg-quick@wg0.service\n"):
            self.assertIn(want, unit)
        settings, why = ws.parse_args(self.exec_args(unit))  # the daemon reads back what root wrote
        self.assertIsNone(why)
        self.assertEqual((settings.wg_host, str(settings.wg_net), settings.host, [str(n) for n in settings.ingress_nets]),
                         ("10.77.0.1:7681", "10.77.0.0/24", "shell.example.org", ["10.1.0.0/16"]))
        tunnel_only = ws.parse_args(self.exec_args(self.tool.unit_wanted({**self.s, "host": ""})))[0]
        self.assertEqual((tunnel_only.host, tunnel_only.ingress_nets), ("", []))
        self.assertIsNotNone(ws.parse_args(["--listen", "10.77.0.1:7681", "--bogus", "x"])[1])
        self.assertNotIn("--keys-only", unit)                             # "both": the same arguments as ever
        self.assertFalse(settings.keys_only)
        only = self.tool.unit_wanted({**self.s, "public_login": "keys"})
        self.assertTrue(ws.parse_args(self.exec_args(only))[0].keys_only)
        self.assertEqual(ws.parse_args(self.exec_args(only))[0].host, "shell.example.org")
        pre = [l for l in only.splitlines() if l.startswith("ExecStartPre=")]
        self.assertEqual(pre, [f"ExecStartPre=-+{os.path.join(util.HB_ROOT, 'tools', 'hb-webshell')} started "
                               + " ".join(self.tool.daemon_args({**self.s, "public_login": "keys"}))])

    def test_manifests(self):
        keep, ing = self.tool.manifests(self.s)
        svc, eps, cert = keep
        self.assertNotIn("selector", svc["spec"])                                  # the EndpointSlice says where
        self.assertEqual(eps["metadata"]["labels"]["kubernetes.io/service-name"], svc["metadata"]["name"])
        self.assertEqual(eps["endpoints"][0]["addresses"], ["10.77.0.1"])
        self.assertEqual(eps["ports"][0]["name"], svc["spec"]["ports"][0]["name"])
        self.assertEqual(cert["spec"]["dnsNames"], ["shell.example.org"])
        self.assertEqual(ing["spec"]["tls"][0]["secretName"], cert["spec"]["secretName"])
        self.assertEqual(ing["spec"]["rules"][0]["host"], "shell.example.org")
        self.assertEqual(ing["spec"]["ingressClassName"], "public")
        self.assertEqual(ing["metadata"]["annotations"],
                         {"traefik.ingress.kubernetes.io/router.middlewares": "default-redirect-https@kubernetescrd"})

    def test_durations(self):
        p = self.tool.parse_duration
        self.assertEqual((p("2h", 12), p("30m", 12), p("12h", 12)), (7200, 1800, 43200))
        for bad in ("13h", "0m", "2d", "", "h", "-1h"):
            self.assertIsNone(p(bad, 12), bad)


class PinTest(unittest.TestCase):
    def test_vendored_files_match_their_pins(self):
        self.assertEqual(ws.load_assets()[2], [])
        d = tempfile.mkdtemp()
        shutil.copytree(ws.WEB, d, dirs_exist_ok=True)
        with open(os.path.join(d, "vendor", "xterm", "xterm.js"), "a") as f:
            f.write("\n// changed\n")
        self.assertEqual(ws.load_assets(d)[2], ["vendor/xterm/xterm.js"])


if __name__ == "__main__":
    unittest.main()
