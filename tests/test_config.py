"""Config loading: defaults manage nothing, the host file overlays them."""
import contextlib
import io
import os
import sys
import tempfile
import shutil
import subprocess
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), os.pardir, "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hbkit import config  # noqa: E402
from tools import load_tool  # noqa: E402


class ConfigTest(unittest.TestCase):
    def load_text(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write(text)
        self.addCleanup(os.unlink, f.name)
        os.environ["HB_CONFIG"] = f.name
        self.addCleanup(os.environ.pop, "HB_CONFIG")
        return config.load()

    def test_defaults_manage_nothing(self):
        cfg = self.load_text("")
        self.assertEqual(config.get(cfg, "harden.remove_accounts"), [])
        self.assertEqual(config.get(cfg, "harden.remove_files"), [])
        self.assertEqual(config.get(cfg, "harden.permit_root_login"), "")
        self.assertEqual(config.get(cfg, "k8s.nodeport_addresses"), [])
        self.assertEqual(config.get(cfg, "k8s.token_off_namespaces"), [])

    def test_host_file_overlays_one_key(self):
        cfg = self.load_text('[k8s]\nnodeport_addresses = ["127.0.0.0/8"]\n')
        self.assertEqual(config.get(cfg, "k8s.nodeport_addresses"), ["127.0.0.0/8"])
        self.assertEqual(config.get(cfg, "k8s.flavour"), "microk8s")

    def test_where_the_host_file_is_looked_for(self):
        # the hooks (PAM, fail2ban, systemd) run without HB_CONFIG: hb's tree check judges SYSTEM_FILE
        saved = os.environ.pop("HB_CONFIG", None)
        self.addCleanup(lambda: saved is None or os.environ.__setitem__("HB_CONFIG", saved))
        self.assertEqual(config.SYSTEM_FILE, "/etc/hb/hb.toml")
        self.assertEqual(config.candidates(), [config.SYSTEM_FILE, os.path.join(config.REPO, "hb.toml")])
        os.environ["HB_CONFIG"] = "/srv/x.toml"
        self.addCleanup(os.environ.pop, "HB_CONFIG", None)
        self.assertEqual(config.candidates(), ["/srv/x.toml"])

    def test_unknown_key_raises(self):
        with self.assertRaises(KeyError):
            config.get(self.load_text(""), "k8s.nope")

    def test_a_setting_of_the_wrong_type_is_found(self):
        # Codex review 10 Dec: an allowlist written as a string matched every path, letter by letter
        data = {"integrity": {"web_writable_allowed": "/srv/site/uploads"}, "upgrade": {"enabled": "yes", "snaps": []},
                "busy": {"max_load": 2, "idle_minutes": 1.5}, "fw": {"zones": []}, "health": {"disk_warn_pct": True}}
        self.assertEqual(sorted(config.wrong_types(data)), sorted([
            "integrity.web_writable_allowed: a list, not '/srv/site/uploads'",
            "upgrade.enabled: true or false, not 'yes'",
            "busy.idle_minutes: a whole number, not 1.5",                 # max_load 2 is fine: a decimal takes it
            "fw.zones: a table, not []",
            "health.disk_warn_pct: a whole number, not True"]))
        self.assertEqual(config.wrong_types({"fw": {"zones": {"public": {"services": ["ssh"]}}}, "nope": 1}), [])
        # Codex round 2: hb certs and hb disk take decimals where their defaults are whole
        self.assertEqual(config.wrong_types({"certs": {"warn_days": 7.5}, "disk": {"show_gb": 0.5, "stale_gb": 1.5}}), [])
        self.assertEqual(config.wrong_types({"certs": {"warn_days": "7"}}), ["certs.warn_days: a number, not '7'"])
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(f"{d}/hb.toml", "w") as f:                               # hb config check says so, as a failure
            f.write('[integrity]\nweb_writable_allowed = "/srv/site/uploads"\n')
        r = subprocess.run([os.path.join(config.REPO, "tools", "hb-config"), "check"], capture_output=True, text=True,
                           env={**os.environ, "HB_CONFIG": f"{d}/hb.toml"}, timeout=60)
        self.assertEqual((r.returncode, r.stdout.strip()), (2, f"fail: {d}/hb.toml: integrity.web_writable_allowed: "
                                                               "a list, not '/srv/site/uploads'"))

    def test_a_checkout_that_is_its_editors(self):
        """sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply: as the manual has it."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p, tool = f"{d}/hb.toml", load_tool("config")
        with open(p, "w") as f:
            f.write("[ssh]\nkeys = []\n")
        no = f"warn: {p} isn't owned by root, yet root acts on it"
        root, theirs, out = mock.patch("os.geteuid", lambda: 0), types.SimpleNamespace(st_uid=1000, st_mode=0o100644, st_dev=1, st_ino=1), io.StringIO()
        with root, mock.patch.object(tool.os, "stat", lambda p: theirs), contextlib.redirect_stdout(out):
            with mock.patch.dict(os.environ, {"HB_CONFIG": p}):
                self.assertEqual(tool.check(), 1)                             # the installed one, by another name
                with mock.patch("os.path.samefile", lambda a, b: a == b):
                    self.assertEqual(tool.check(), 0)
                with mock.patch("os.path.exists", lambda p: False):           # none installed yet
                    self.assertEqual(tool.check(), 0)
            with mock.patch.dict(os.environ), mock.patch.object(tool.config, "path", lambda: p), \
                    mock.patch.object(tool.config, "read_host_file", lambda: {}):
                os.environ.pop("HB_CONFIG", None)
                self.assertEqual(tool.check(), 1)                             # the file root's own runs read
        self.assertEqual(out.getvalue().splitlines(), [no, f"ok: {p}", f"ok: {p}", no])

    def test_unknown_keys_flags_typos(self):
        data = {"harden": {"remove_acounts": []}, "extra": {}}
        self.assertEqual(sorted(config.unknown_keys(data)), ["extra", "harden.remove_acounts"])

    def test_free_form_tables_hold_any_names(self):
        data = {"fw": {"zones": {"public": {"services": []}, "my-zone": {}}, "revert_minutes": 5}}
        self.assertEqual(config.unknown_keys(data), [])
        self.assertEqual(config.unknown_keys({"fw": {"zone": {}}}), ["fw.zone"])

    def test_defaults_not_mutated_by_load(self):
        self.load_text('[harden]\nremove_accounts = ["x"]\n')
        self.assertEqual(config.DEFAULTS["harden"]["remove_accounts"], [])

    def test_example_file_has_no_unknown_keys(self):
        example = os.path.join(config.REPO, "hb.toml.example")
        with open(example, "rb") as f:
            self.assertEqual(config.unknown_keys(config.tomllib.load(f)), [])


if __name__ == "__main__":
    unittest.main()
