"""The documentation: links that lead somewhere, and docs/hb-toml.html, the hb.toml builder.

The page carries hb's settings (docs/make-hb-toml.py writes them from lib/hbkit/config.py and
hb.toml.example), so a setting added to hb without the page fails here. Its core, the TOML reader
and writer and hb config check's type rules in JavaScript, is compared with Python's tomllib and
hbkit.config where node is installed.
"""
import base64
import datetime
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "lib"))
from hbkit import config, wg  # noqa: E402

PAGE = os.path.join(REPO, "docs", "hb-toml.html")
NODE = shutil.which("node")


def slug(heading):
    """GitHub's anchor for a Markdown heading."""
    text = re.sub(r"[`*_]", "", heading.strip().lower())
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(path):
    with open(path, encoding="utf-8") as f:
        text = re.sub(r"```.*?```", "", f.read(), flags=re.S)
    return {slug(m.group(1)) for m in re.finditer(r"^#{1,6} (.+)$", text, re.M)}


class LinksTest(unittest.TestCase):
    def test_every_link_in_the_docs_leads_somewhere(self):
        pages = [os.path.join(REPO, "README.md")] + [
            os.path.join(REPO, "docs", n) for n in sorted(os.listdir(os.path.join(REPO, "docs"))) if n.endswith(".md")]
        broken = []
        for page in pages:
            with open(page, encoding="utf-8") as f:
                text = re.sub(r"```.*?```", "", f.read(), flags=re.S)
            for target in re.findall(r"\]\(([^)\s]+)\)", text):
                if re.match(r"[a-z]+:", target):
                    continue
                path, _, anchor = target.partition("#")
                full = os.path.normpath(os.path.join(os.path.dirname(page), path)) if path else page
                where = f"{os.path.relpath(page, REPO)}: {target}"
                if not os.path.exists(full):
                    broken.append(where + " (no such file)")
                elif anchor and full.endswith(".md") and anchor not in anchors(full):
                    broken.append(where + " (no such heading)")
        self.assertEqual(broken, [])


    def test_every_toml_example_in_the_docs_is_toml(self):
        broken = []
        for name in ["README.md"] + ["docs/" + n for n in sorted(os.listdir(os.path.join(REPO, "docs"))) if n.endswith(".md")]:
            with open(os.path.join(REPO, name), encoding="utf-8") as f:
                for m in re.finditer(r"```toml\n(.*?)```", f.read(), re.S):
                    try:
                        data = tomllib.loads(m.group(1))
                        for problem in config.wrong_types(data) + config.unknown_keys(data):
                            broken.append(f"{name}: {problem} in {m.group(1)[:50]!r}")
                    except tomllib.TOMLDecodeError as e:
                        broken.append(f"{name}: {e}: {m.group(1)[:50]!r}")
        self.assertEqual(broken, [])


class BuilderPageTest(unittest.TestCase):
    def test_the_page_has_every_setting_hb_has(self):
        rc = subprocess.run([sys.executable, "-B", os.path.join(REPO, "docs", "make-hb-toml.py"), "--check"],
                            capture_output=True, text=True)
        self.assertEqual(rc.returncode, 0, rc.stdout + rc.stderr)

    def test_its_settings_are_config_s_defaults(self):
        with open(PAGE, encoding="utf-8") as f:
            text = f.read()
        block = re.search(r'<script type="application/json" id="hb-schema">(.*?)</script>', text, re.S).group(1)
        schema = json.loads(block.replace("<\\/", "</"))
        got = {s["name"]: {k["key"]: k["default"] for k in s["keys"]} for s in schema["sections"]}
        self.assertEqual(got, config.DEFAULTS)
        self.assertEqual(set(schema["anyNumber"]), config.ANY_NUMBER)

    def test_its_wireguard_hints_agree_with_hb_wg(self):
        with open(PAGE, encoding="utf-8") as f:
            text = f.read()
        block = re.search(r'<script type="application/json" id="hb-schema">(.*?)</script>', text, re.S).group(1)
        keys = {f"{s['name']}.{k['key']}": k for s in json.loads(block.replace("<\\/", "</"))["sections"] for k in s["keys"]}
        key = base64.b64encode(bytes(range(32))).decode()
        base = {"interface": "wg0", "port": 51820}

        def hb_takes(address, peers=()):
            try:
                wg.parse({**base, "address": address, "peers": list(peers)})
                return True
            except ValueError:
                return False
        for address in ("10.77.0.1/24", "fd00:77::1/64", "10.77.0.1", "wg"):
            with self.subTest(address=address):
                self.assertEqual(bool(re.match(keys["wg.address"]["pattern"], address)), hb_takes(address))
        for address, peer in (("10.77.0.1/24", f"desk 10.77.0.2 {key}"), ("fd00:77::1/64", f"laptop fd00:77::2 {key}"),
                              ("10.77.0.1/24", f"desk 10.77.0.2/32 {key}"), ("10.77.0.1/24", f"Desk 10.77.0.2 {key}"),
                              ("10.77.0.1/24", "desk 10.77.0.2 short="), ("10.77.0.1/24", f"desk 10.77.0.2 {key} more")):
            with self.subTest(peer=peer):
                self.assertEqual(bool(re.match(keys["wg.peers"]["itemPattern"], peer)), hb_takes(address, [peer]))


def plain(v):
    """tomllib's data in the form the page's HB.plain gives it (dates as a mark: the page keeps their text)."""
    if isinstance(v, bool) or isinstance(v, str):
        return v
    if isinstance(v, int):
        return v if abs(v) < 2 ** 53 else {"bigint": str(v)}
    if isinstance(v, (datetime.date, datetime.time)):
        return {"date": "DATE"}
    if isinstance(v, float):
        if v == 0 and math.copysign(1, v) < 0:
            return {"float": "-0.0"}
        return {"float": v if math.isfinite(v) else ("NaN" if math.isnan(v) else ("Infinity" if v > 0 else "-Infinity"))}
    if isinstance(v, list):
        return [plain(x) for x in v]
    if isinstance(v, dict):
        return {k: plain(x) for k, x in v.items()}
    return v


VALID = [
    'top = 1\n"quoted key" = "x"\n\'lit\' = \'y\'\na.b.c = 1\na.b.d = "two"\n',
    's = "tab\\there \\u00e9 \\U0001F600 q\\" b\\\\"\nl = \'C:\\path "q"\'\n',
    'ml = """\nline one\nline two \\\n    joined"""\nml2 = \'\'\'\nraw \\n stays\'\'\'\nml3 = """ends with quotes"""""\n',
    'ints = [0, -5, +7, 1_000, 0xff, 0o17, 0b101]\nfloats = [1.0, -0.5, 3e2, 1_0.2_5, inf, -inf, 6.02E+23]\n',
    'nested = [[1, 2], ["a", "b"], []]\nmulti = [\n  "x",   # c\n  "y",\n]\ninl = { x = 1, y.z = "w", "q k" = [1, 2] }\ne = {}\n',
    '[t1]\nk = "v"\n[t1.sub]\nk2 = 2\n[[aot]]\nn = 1\n[[aot]]\nn = 2\n[aot.inner]\ndeep = true\n[[aot.list]]\nm = 1\n[t2."d.n"]\nx = "y"\n',
    '[backup]\nrepo = "s3:x"\n[[backup.dumps]]\nimages = ["postgres"]\ncommand = ["sh", "-c", \'exec pg_dump -d "$1"\', "sh"]\n',
    # Codex review 10 Dec: names JavaScript objects have, dates, big numbers, dotted keys in an inline table, -0.0
    '[fw.zones.constructor]\nservices = ["ssh"]\n[fw.zones.__proto__]\nforward = true\n"__proto__" = 1\n',
    "[mystery]\nd = 2026-12-10\nt = 07:32:00\ndt = 1979-05-27T07:32:00Z\nsp = 1979-05-27 07:32:00.999-07:00\n",
    "[certs]\nwarn_days = 9007199254740993\nneg = -9223372036854775809\nhex = 0x7fffffffffffffff\n",
    "x = { a.b = 1, a.c = 2 }\n[busy]\nmax_load = -0.0\n[fw]\nzones = {}\n",
    "leap = 2024-02-29\nlate = 23:59:59\n",
]
INVALID = [
    "a = 1\na = 2\n", "[t]\nx=1\n[t]\ny=2\n", 'x = "open\n', "x = { a = 1,\n b = 2 }\n", "x = { a = 1, }\n",
    "x = 01\n", 'x = "\\q"\n', "a.b = 1\n[a]\nc = 2\n", "x = [1, 2\n", "x = 1 y = 2\n",
    "x = { a = 1 }\n[x.b]\nc=1\n", "[a]\nb = 1\n[a.b]\nc = 1\n", "x = 1.\n", "x = .5\n", "x = 1__0\n",
    'k = "a"\n"k" = "b"\n', "x = { a = {}, a.b = 1 }\n", "x = 2026-13-01\n",
    "x = 2026-02-31\n", "x = 2023-02-29\n", "x = 24:00:00\n", "x = 1979-05-27T07:32:00+24:00\n", "x = 0000-01-01\n",
]
TYPES = [
    '[harden]\nadmins = "alice"\n', '[ssh]\ncodes = "yes"\n', "[health]\ndisk_warn_pct = 80.5\n",
    "[busy]\nmax_load = 3\n", "[busy]\nmax_load = 2.5\n", "[certs]\nwarn_days = 2.5\n", "[health]\ndisk_warn_pct = true\n",
    '[harden]\nadmin = ["x"]\n', "[hardne]\nx = 1\n", '[fw.zones.any]\nservices = ["ssh"]\nweird = 1\n',
    "[harden.admins]\nx = 1\n", "harden = 1\n", "[harden.foo]\nbar = 1\n", '[backup]\ndumps = "x"\n',
    '[fail2ban]\nmaxretry = "5"\n', "[mystery]\nd = 2026-12-10\n", "[backup]\nrepo = 2026-12-10\n",
    "[certs]\nwarn_days = 9007199254740993\n", "[health]\ndisk_warn_pct = 9007199254740993\n",
    '[fw.zones.constructor]\nservices = ["ssh"]\n', "[harden]\nconstructor = 1\n", "[__proto__]\nx = 1\n",
    '[harden]\nadmins = [{ name = "alice" }]\nremove_accounts = [1]\n[breakglass]\nuser = ["x"]\n',   # no crash in the hints
]

RUN_CORE = """
const fs = require("fs"), vm = require("vm");
const html = fs.readFileSync(process.argv[1], "utf8");
const core = /<script id="hb-core">([\\s\\S]*?)<\\/script>/.exec(html)[1];
const schema = JSON.parse(/<script type="application\\/json" id="hb-schema">([\\s\\S]*?)<\\/script>/.exec(html)[1]);
const ctx = { module: {} }; vm.createContext(ctx); vm.runInContext(core, ctx);
const HB = ctx.module.exports;
const cases = JSON.parse(fs.readFileSync(0, "utf8"));
console.log(JSON.stringify(cases.map(text => {
  try {
    const d = HB.parse(text), r = HB.check(d, schema);
    const data = JSON.parse(JSON.stringify(HB.plain(d)).replace(/\\{"date":"[^"]*"\\}/g, '{"date":"DATE"}'));
    return { ok: true, data: data, dumped: HB.dump(d, schema), wrong: r.wrong, unknown: r.unknown };
  } catch (e) {
    if (!(e instanceof HB.TomlError)) return { crash: String(e && e.stack) };
    return { ok: false, error: e.message, line: e.line };
  }
})));
"""


@unittest.skipUnless(NODE, "node isn't installed")
class BuilderCoreTest(unittest.TestCase):
    """The page's JavaScript against tomllib and hbkit.config, case by case."""

    def run_core(self, texts):
        out = subprocess.run([NODE, "-e", RUN_CORE, PAGE], input=json.dumps(texts), capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        results = json.loads(out.stdout)
        for r in results:
            self.assertNotIn("crash", r)
        return results

    def test_it_reads_what_tomllib_reads_and_writes_what_tomllib_reads_back(self):
        with open(os.path.join(REPO, "hb.toml.example"), encoding="utf-8") as f:
            texts = VALID + [f.read()]
        for text, r in zip(texts, self.run_core(texts)):
            with self.subTest(text=text[:40]):
                self.assertTrue(r["ok"], r)
                want = plain(tomllib.loads(text))
                self.assertEqual(r["data"], want)
                self.assertEqual(plain(tomllib.loads(r["dumped"])), want)

    def test_it_refuses_what_tomllib_refuses(self):
        for text, r in zip(INVALID, self.run_core(INVALID)):
            with self.subTest(text=text):
                self.assertFalse(r["ok"], r)
                self.assertGreaterEqual(r["line"], 1)
                with self.assertRaises(tomllib.TOMLDecodeError):
                    tomllib.loads(text)

    def test_a_field_s_list_is_the_list_alone(self):
        # Codex round 2: a list typed into a field, with a setting pasted after it, lost the setting
        script = """
const fs = require("fs"), vm = require("vm");
const core = /<script id="hb-core">([\\s\\S]*?)<\\/script>/.exec(fs.readFileSync(process.argv[1], "utf8"))[1];
const ctx = { module: {} }; vm.createContext(ctx); vm.runInContext(core, ctx);
const HB = ctx.module.exports;
console.log(JSON.stringify(JSON.parse(fs.readFileSync(0, "utf8")).map(t => {
  try { return { ok: HB.plain(HB.parseValue(t)) }; } catch (e) { return { error: e instanceof HB.TomlError ? e.message : String(e) }; }
})));
"""
        texts = ['["sh", "-c", "a\\nb", ""]', '[\n  "x",\n  "y",\n]', '["a"]\nsms_fallback = ["b"]', '["a"] # note', '1']
        out = subprocess.run([NODE, "-e", script, PAGE], input=json.dumps(texts), capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        got = json.loads(out.stdout)
        self.assertEqual(got[0], {"ok": ["sh", "-c", "a\nb", ""]})
        self.assertEqual(got[1], {"ok": ["x", "y"]})
        self.assertIn("error", got[2])
        self.assertEqual(got[3], {"ok": ["a"]})
        self.assertEqual(got[4], {"ok": 1})

    def test_its_check_flags_what_hb_config_check_flags(self):
        for text, r in zip(TYPES, self.run_core(TYPES)):
            with self.subTest(text=text):
                data = tomllib.loads(text)
                self.assertEqual(sorted(r["wrong"]), sorted(w.split(":")[0] for w in config.wrong_types(data)))
                self.assertEqual(sorted(r["unknown"]), sorted(config.unknown_keys(data)))


if __name__ == "__main__":
    unittest.main()
