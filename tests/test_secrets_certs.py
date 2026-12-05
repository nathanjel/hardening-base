"""hb-secrets (a tree of files with their modes, owners' groups and ACLs faked where a test user
can't make them) and hb-certs (certificates and CRLs openssl makes on the spot)."""
import copy
import os
import pwd
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(__file__))
from tools import load_tool, temp_state  # noqa: E402
from hbkit import config  # noqa: E402

secrets = load_tool("secrets")
certs = load_tool("certs")
BODY = b"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"     # a key's base64 line
KEY = b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + BODY + b"\n-----END OPENSSH PRIVATE KEY-----\n"
CERT = b"-----BEGIN CERTIFICATE-----\nMIIBsDCCAVagAwIBAgIU\n-----END CERTIFICATE-----\n"
HAVE_OPENSSL = shutil.which("openssl") is not None


def uid_taken(uid):
    try:
        pwd.getpwuid(uid)
        return True
    except KeyError:
        return False


def acl_bytes(*entries):
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)


class SecretsTest(unittest.TestCase):
    def setUp(self):
        temp_state(self)
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        os.chmod(self.root, 0o755)
        self.others = {}                                     # gid: members besides the owner
        self.acls = {}                                       # path: ACL entries
        for name, value in (("ancestors_open", lambda p: (True, False)),
                            ("group_others", lambda gid, owner: self.others.get(gid, [])),
                            ("acl", lambda p: self.acls.get(p, []))):
            self.addCleanup(setattr, secrets, name, getattr(secrets, name))
            setattr(secrets, name, value)
        self.cfg = copy.deepcopy(config.DEFAULTS)
        self.cfg["secrets"].update(enabled=True, paths=[self.root], skip=[])

    def put(self, rel, data, mode=0o644):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, mode)
        return path

    def found(self):
        r = secrets.scan(self.cfg)
        return {os.path.relpath(f["path"], self.root): f for f in r["findings"]}, r

    def test_what_counts_as_a_secret(self):
        self.put("etc/host.key", KEY)
        self.put("etc/ca.crt", CERT)                                       # a certificate: no
        self.put("etc/ssh/id_ed25519.pub", b"ssh-ed25519 AAAA me\n")      # a public key: no
        self.put("www/wp-config.php", b"<?php\ndefine( 'DB_PASSWORD', 'hunter2' );\n")
        self.put("www/wp-config-sample.php", b"<?php\ndefine( 'DB_PASSWORD', '' );\n")   # empty: no
        self.put("app/.env", b"APP_NAME=x\nDATABASE_PASSWORD=s3cret\n")
        self.put("app/.env.example", b"APP_NAME=x\n")                     # no password in it: no
        self.put("app/client.p12", b"\x30\x82binary")
        self.put("app/.htpasswd", b"admin:$apr1$x$y\n")
        self.put("app/my.cnf", b"[client]\nuser=wp\npassword=pw\n")
        self.put("app/kube.config", b"apiVersion: v1\nusers:\n- user:\n    client-key-data: " + BODY + b"\n")
        self.put("app/aws", b"[default]\naws_secret_access_key = " + BODY[:40] + b"\n")
        self.put("app/readme.txt", b"the password is in the vault\n")    # words, not a secret: no
        found, r = self.found()
        self.assertEqual(sorted(found), ["app/.env", "app/.htpasswd", "app/aws", "app/client.p12", "app/kube.config",
                                         "app/my.cnf", "etc/host.key", "www/wp-config.php"])
        self.assertEqual(found["www/wp-config.php"]["what"], "a database password (wp-config.php)")
        self.assertTrue(all(f["level"] == "fail" and f["who"] == "everyone" for f in found.values()))

    def test_code_that_only_mentions_a_secret_is_none(self):
        # 2 Dec, the first scans: hb's own code (its patterns, a test's sample key in one line of
        # source) was taken for secrets. A real key has its line break and body; a value starts a line
        repo = os.path.join(os.path.dirname(__file__), os.pardir)
        for rel in ("tools/hb-secrets", "tests/test_secrets_certs.py"):
            with open(os.path.join(repo, rel), "rb") as f:
                self.put(os.path.basename(rel), f.read())
        self.put("howto.md", b"Look for -----BEGIN RSA PRIVATE KEY----- and PuTTY-User-Key-File- in old backups.\n")
        self.put("notes.py", b"key = '-----BEGIN PRIVATE KEY-----\\n...'  # aws_secret_access_key = os.environ[...]\n")
        self.put("fixture.py", b'KEY = """-----BEGIN PRIVATE KEY-----\n' + BODY + b'\n-----END PRIVATE KEY-----\n"""\n')
        self.cfg["secrets"]["max_kb"] = 1024
        found, _ = self.found()
        self.assertEqual(sorted(found), ["fixture.py"])                  # a real key in source is still a key

    def test_archives_by_what_they_hold(self):
        src = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, src, True)
        os.makedirs(f"{src}/private")
        with open(f"{src}/private/ca.key", "wb") as f:
            f.write(KEY)
        with open(f"{src}/notes.txt", "wb") as f:
            f.write(b"nothing\n")
        with tarfile.open(os.path.join(self.root, "backup.tgz"), "w:gz") as t:
            t.add(src, arcname=".")
        with tarfile.open(os.path.join(self.root, "notes.tar"), "w") as t:
            t.add(f"{src}/notes.txt", arcname="notes.txt")
        with zipfile.ZipFile(os.path.join(self.root, "site.zip"), "w") as z:
            z.writestr("html/wp-config.php", "<?php define('DB_PASSWORD', 'x');")
        for name in ("backup.tgz", "notes.tar", "site.zip"):
            os.chmod(os.path.join(self.root, name), 0o644)
        found, _ = self.found()
        self.assertEqual(sorted(found), ["backup.tgz", "site.zip"])
        self.assertEqual(found["backup.tgz"]["what"], "an archive holding ./private/ca.key (a private key)")
        self.assertIn("html/wp-config.php", found["site.zip"]["what"])
        self.cfg["secrets"]["archive_mb"] = 0                    # archives not opened: their members unseen
        self.assertEqual(self.found()[0], {})

    def test_who_can_read(self):
        self.put("only-me.key", KEY, 0o600)
        self.put("group-alone.key", KEY, 0o640)              # its group has no one else: no
        gid = os.getgid()
        self.put("shared.key", KEY, 0o640)
        found, _ = self.found()
        self.assertEqual(found, {})
        self.others[gid] = ["deployer"]
        found, _ = self.found()
        self.assertEqual(sorted(found), ["group-alone.key", "shared.key"])
        self.assertTrue(found["shared.key"]["who"].startswith("group "))
        self.assertIn("(deployer)", found["shared.key"]["who"])
        self.assertEqual(found["shared.key"]["level"], "note")
        self.cfg["secrets"]["groups"] = "warn"
        self.assertEqual(self.found()[0]["shared.key"]["level"], "warn")

    def test_an_acl_entry_is_a_reader(self):
        path = self.put("ca/client.pem", KEY, 0o640)          # g+r is the mask here
        other = next(u for u in range(os.getuid() + 1, 1 << 31) if not uid_taken(u))   # a uid without a name
        self.acls[path] = [(0x01, 6, 0xFFFFFFFF), (0x02, 4, other), (0x04, 0, 0xFFFFFFFF), (0x10, 4, 0xFFFFFFFF),
                           (0x20, 0, 0xFFFFFFFF)]
        found, _ = self.found()
        self.assertIn(f"user {other} (ACL)", found["ca/client.pem"]["who"])
        self.acls[path][3] = (0x10, 0, 0xFFFFFFFF)            # a mask without read: nobody
        os.chmod(path, 0o600)
        self.assertEqual(self.found()[0], {})

    def test_a_closed_folder_isnt_walked(self):
        self.put("closed/inside.key", KEY, 0o644)
        os.chmod(os.path.join(self.root, "closed"), 0o700)
        self.put("open-by-group/inside.key", KEY, 0o644)
        os.chmod(os.path.join(self.root, "open-by-group"), 0o710)     # its group can go through, others can't
        found, _ = self.found()
        self.assertEqual(sorted(found), ["open-by-group/inside.key"])
        f = found["open-by-group/inside.key"]
        self.assertEqual(f["level"], "note")
        self.assertIn("anyone who can enter the folders above it (o+r)", f["who"])

    def test_skips_allow_and_extra_names(self):
        self.put("node_modules/x.key", KEY)
        self.put(".git/config.key", KEY)
        self.put("skipme/x.key", KEY)
        self.put("ok/known.key", KEY)
        self.put("app/vault.token", b"t0k3n")
        self.put("app/custom.txt", b"SUPERSECRET-123\n")
        self.cfg["secrets"].update(skip=[os.path.join(self.root, "skipme")], allow=[os.path.join(self.root, "ok/*")],
                                   names=["*.token"], markers=[r"SUPERSECRET-\d+"])
        found, r = self.found()
        self.assertEqual(sorted(found), ["app/custom.txt", "app/vault.token", "ok/known.key"])
        self.assertTrue(found["ok/known.key"]["allowed"])
        util_path = secrets.state_path()
        secrets.util.write_json(util_path, r)
        rc, line = secrets.verdict(self.cfg)
        self.assertEqual(rc, 2)
        self.assertNotIn("known.key", line)
        self.assertIn("app/custom.txt", line)

    def test_symlinks_are_not_followed(self):
        target = self.put("real/a.key", KEY, 0o600)
        os.symlink(target, os.path.join(self.root, "link.key"))
        self.assertEqual(self.found()[0], {})

    def test_the_check(self):
        cfg = self.cfg
        self.assertEqual(secrets.verdict(copy.deepcopy(config.DEFAULTS)), (0, "ok: not configured"))
        rc, line = secrets.verdict(cfg)
        self.assertEqual((rc, line[:20]), (1, "warn: no scan yet (s"))
        self.put("ok.txt", b"hello\n")
        r = secrets.scan(cfg)
        secrets.util.write_json(secrets.state_path(), r)
        rc, line = secrets.verdict(cfg)
        self.assertEqual(rc, 0, line)
        self.assertRegex(line, r"^ok: no secret readable by others \(scanned \d\d \w{3}, 1 files\)$")
        r["ts"] -= 3 * 86400
        secrets.util.write_json(secrets.state_path(), r)
        self.assertIn("is hb-secrets.timer running?", secrets.verdict(cfg)[1])

    def test_settings(self):
        for keys, word in (({"paths": ["etc"]}, "full paths"), ({"markers": ["("]}, "regular expression"),
                           ({"groups": "loud"}, "groups"), ({"max_kb": -1}, "max_kb"), ({"enabled": "yes"}, "enabled")):
            cfg = copy.deepcopy(self.cfg)
            cfg["secrets"].update(keys)
            self.assertIn(word, secrets.settings_problem(cfg) or "", keys)
        self.assertIsNone(secrets.settings_problem(self.cfg))

    def test_acl_parsing(self):
        raw = acl_bytes((0x01, 6, 0xFFFFFFFF), (0x02, 4, 1007), (0x08, 5, 42), (0x04, 4, 0xFFFFFFFF),
                        (0x10, 5, 0xFFFFFFFF), (0x20, 0, 0xFFFFFFFF))
        entries = secrets.parse_acl(raw)
        self.assertEqual(len(entries), 6)
        self.assertEqual(secrets.acl_named(entries, 4), [("user", 1007), ("group", 42)])
        self.assertEqual(secrets.acl_named(entries, 1), [("group", 42)])
        self.assertEqual(secrets.parse_acl(b"\x01\x00\x00\x00"), [])


@unittest.skipUnless(HAVE_OPENSSL, "no openssl")
class CertsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()

        def make(name, days):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                            "-keyout", f"{cls.d}/{name}.key", "-out", f"{cls.d}/{name}.crt", "-days", str(days),
                            "-subj", f"/CN={name}"], check=True, capture_output=True)
        make("long", 400)
        make("soon", 10)
        make("nearly", 3)
        with open(f"{cls.d}/chain.pem", "wb") as f:
            for name in ("long", "soon"):
                with open(f"{cls.d}/{name}.crt", "rb") as c:
                    f.write(c.read())
        subprocess.run(["openssl", "x509", "-in", f"{cls.d}/long.crt", "-outform", "DER", "-out", f"{cls.d}/long.der"],
                       check=True, capture_output=True)
        os.makedirs(f"{cls.d}/ca")
        open(f"{cls.d}/ca/index.txt", "w").close()
        with open(f"{cls.d}/ca/crlnumber", "w") as f:
            f.write("1000\n")
        with open(f"{cls.d}/ca/ca.cnf", "w") as f:
            f.write(f"[ca]\ndefault_ca = local\n[local]\ndatabase = {cls.d}/ca/index.txt\n"
                    f"crlnumber = {cls.d}/ca/crlnumber\ndefault_md = sha256\n")
        for name, days in (("crl", 30), ("crl-short", 2)):
            subprocess.run(["openssl", "ca", "-gencrl", "-config", f"{cls.d}/ca/ca.cnf", "-keyfile", f"{cls.d}/long.key",
                            "-cert", f"{cls.d}/long.crt", "-crldays", str(days), "-out", f"{cls.d}/{name}.pem"],
                           check=True, capture_output=True)
        subprocess.run(["openssl", "crl", "-in", f"{cls.d}/crl.pem", "-outform", "DER", "-out", f"{cls.d}/crl.der"],
                       check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, True)

    def cfg(self, **keys):
        cfg = copy.deepcopy(config.DEFAULTS)
        cfg["certs"].update(keys)
        return cfg

    def rows(self, **keys):
        return {(os.path.basename(name), text.split(":")[0]): level for level, kind, name, text in certs.look(self.cfg(**keys))}

    def test_certificates_by_their_days_left(self):
        d = self.d
        rows = certs.look(self.cfg(files=[f"{d}/long.crt", f"{d}/chain.pem", f"{d}/nearly.crt", f"{d}/long.der"]))
        levels = [(os.path.basename(n), t.split(":")[0], lvl) for lvl, k, n, t in rows]
        self.assertEqual(levels, [("long.crt", "CN=long", 0), ("chain.pem", "CN=long", 0), ("chain.pem", "CN=soon", 1),
                                  ("nearly.crt", "CN=nearly", 2), ("long.der", "CN=long", 0)])
        rc, line = certs.verdict(self.cfg(files=[f"{d}/long.crt", f"{d}/chain.pem"]))
        self.assertEqual(rc, 1)
        self.assertIn("chain.pem: CN=soon: until", line)
        self.assertIn("(3 certificates; sudo hb certs)", line)
        self.assertEqual(certs.verdict(self.cfg(files=[f"{d}/long.crt"])), (0, "ok: 1 certificate in date"))

    def test_nothing_to_read_is_said(self):
        d = self.d
        rows = certs.look(self.cfg(files=[f"{d}/missing-*.crt", f"{d}/long.key"]))
        self.assertEqual([(lvl, t) for lvl, k, n, t in rows], [(1, "no file matches"), (1, "no certificate in it")])

    def test_crls(self):
        d = self.d
        rows = certs.look(self.cfg(crls=[f"{d}/crl.pem", f"{d}/crl.der", f"{d}/crl-short.pem", f"{d}/long.crt"]))
        self.assertEqual([lvl for lvl, *_ in rows], [0, 0, 1, 1])
        self.assertIn("next update", rows[0][3])
        self.assertIn("not a CRL openssl can read", rows[3][3])
        later = time.time() + 2 * 3600
        rows = certs.look(self.cfg(crls=[f"{d}/crl.pem"], crl_max_age_hours=1), now=later)
        self.assertEqual(rows[0][0], 1)
        self.assertIn("is whatever signs it still running?", rows[0][3])
        rows = certs.look(self.cfg(crls=[f"{d}/crl.pem"]), now=time.time() + 31 * 86400)
        self.assertEqual(rows[0][0], 2)
        self.assertIn("expired", rows[0][3])

    def test_settings_and_nothing_configured(self):
        self.assertEqual(certs.verdict(self.cfg()), (0, "ok: not configured"))
        for keys, word in (({"files": ["x.crt"]}, "full paths"), ({"crls": ["ftp://x"]}, "URLs"),
                           ({"fail_days": 30}, "fail_days"), ({"cert_manager": "yes"}, "cert_manager")):
            self.assertIn(word, certs.settings_problem(self.cfg(**keys)) or "", keys)


class CertManagerTest(unittest.TestCase):
    def test_certificates_from_the_cluster(self):
        now = time.time()
        iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
        items = {"items": [
            {"metadata": {"namespace": "web", "name": "site"}, "status": {
                "conditions": [{"type": "Ready", "status": "True"}], "notAfter": iso(now + 60 * 86400)}},
            {"metadata": {"namespace": "web", "name": "old"}, "status": {
                "conditions": [{"type": "Ready", "status": "True"}], "notAfter": iso(now + 2 * 86400)}},
            {"metadata": {"namespace": "slot-a", "name": "api"}, "status": {
                "conditions": [{"type": "Ready", "status": "False", "reason": "DoesNotExist"}]}}]}
        import json
        for name, value in (("run_read", lambda *cmd, **kw: (0, json.dumps(items), "")),):
            self.addCleanup(setattr, certs.util, name, getattr(certs.util, name))
            setattr(certs.util, name, value)
        self.addCleanup(setattr, certs.os.path, "exists", certs.os.path.exists)
        real = certs.os.path.exists
        certs.os.path.exists = lambda p: True if p == certs.KUBECTL[0] else real(p)
        cfg = copy.deepcopy(config.DEFAULTS)
        cfg["certs"]["cert_manager"] = True
        rows = certs.look(cfg, now=now)
        self.assertEqual([(n, lvl) for lvl, k, n, t in rows], [("web/site", 0), ("web/old", 2), ("slot-a/api", 1)])
        self.assertEqual(rows[2][3], "not Ready: DoesNotExist")
        rc, line = certs.verdict(cfg, now=now)
        self.assertEqual(rc, 2)
        self.assertIn("web/old", line)


if __name__ == "__main__":
    unittest.main()
