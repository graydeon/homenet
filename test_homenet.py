"""Offline checks for homenet. Run: python3 -m unittest test_homenet

The add/rm tests run the real shell scripts against a Caddyfile and a hosts list in a temp folder,
with fake caddy, pihole-FTL, dig and curl first on PATH. Nothing leaves this machine.
"""
import contextlib, importlib.machinery, importlib.util, io, os, pathlib, re, sys, tempfile, unittest
from unittest import mock

_p = pathlib.Path(__file__).with_name("homenet")
_spec = importlib.util.spec_from_loader("homenet", importlib.machinery.SourceFileLoader("homenet", str(_p)))
hn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hn)

CADDY = """{
\tadmin 127.0.0.1:2019
}
:80 {
\trespond "ok"
}
# a comment { with a brace
alpha.home.arpa {
\ttls internal
\thandle_path /api/* {
\t\treverse_proxy 198.51.100.1:81 {
\t\t\theader_up Host {host}
\t\t}
\t}
\treverse_proxy 198.51.100.1:80
}
b.home.arpa, c.home.arpa {
\treverse_proxy @m https://198.51.100.2:8443
}
"""

DNS = """[ 192.0.2.3 alpha.home.arpa, 192.0.2.20 vault.home.arpa vault ]
#homenet-dnsmasq
address=/media.home.arpa/192.0.2.3
host-record=sec.home.arpa,192.0.2.3
# cname=old.home.arpa,alpha.home.arpa
"""


class T(unittest.TestCase):
    def test_caddy_sites(self):
        s = hn.parse_caddy(CADDY)
        self.assertEqual(set(s), {"alpha.home.arpa", "b.home.arpa", "c.home.arpa"})
        self.assertEqual(s["alpha.home.arpa"]["backend"], "198.51.100.1:81")
        self.assertEqual(s["c.home.arpa"]["backend"], "https://198.51.100.2:8443")

    def test_dns(self):
        hosts, names, wild = hn.parse_dns(DNS)
        self.assertEqual(len(hosts), 2)
        self.assertEqual(names["vault.home.arpa"], ("192.0.2.20", "pihole"))
        self.assertEqual(names["sec.home.arpa"][1], "dnsmasq")
        self.assertNotIn("old.home.arpa", names)
        self.assertEqual(hn.taken_by("x.media.home.arpa", names, wild, {}), "dnsmasq wildcard address=/media.home.arpa/")

    def test_block_roundtrip(self):
        added = CADDY.rstrip("\n") + "\n\n" + hn.block("new.home.arpa", "198.51.100.9:4400")
        s = hn.parse_caddy(added)
        self.assertTrue(s["new.home.arpa"]["managed"])
        self.assertFalse(s["alpha.home.arpa"]["managed"])
        removed = hn.block_re("new.home.arpa").sub("\n", added, count=1).rstrip("\n") + "\n"
        self.assertEqual(removed, CADDY)

    def test_names(self):
        self.assertEqual(hn.norm_name("Foo"), "foo.home.arpa")
        self.assertEqual(hn.norm_name("a.b.home.arpa."), "a.b.home.arpa")
        for bad in ("-x", "a_b", "x..y"):
            with self.assertRaises(SystemExit):
                hn.norm_name(bad)
        hn.DEFAULT_HOST = "198.51.100.5"
        self.assertEqual(hn.norm_backend("4400"), "198.51.100.5:4400")

    def test_config(self):
        self.addCleanup(setattr, hn, "ZONE", hn.ZONE)
        cfg = ('default_host = "198.51.100.5"\napp_ports = [8000, 8099]\n[pihole]\nip = "198.51.100.2"\nrun = ""\n'
               '[caddy]\nip = "198.51.100.3"\nrun = ""\ncaddyfile = "/etc/caddy/Caddyfile"\n')

        def load(text):
            with tempfile.NamedTemporaryFile("w", suffix=".toml") as f:
                f.write(text); f.flush()
                return hn.load_config(f.name)
        self.assertIn("missing 'caddy'", load(cfg.split("[caddy]")[0]))
        self.assertIn("not a valid DNS name", load('domain = "bad_name"\n' + cfg))
        self.assertIsNone(load('domain = "Lan"\n' + cfg))
        self.assertEqual(hn.norm_name("notes"), "notes.lan")
        self.assertIsNone(hn.OPEN_PORTS)

    def test_local_ips(self):
        out = ("1: lo    inet 127.0.0.1/8 scope host lo\n"
               "2: eno1    inet6 fe80::1/64 scope link\n"
               "2: eno1    inet6 fd00::5/64 scope global\n"
               "2: eno1    inet 192.0.2.5/24 brd 192.0.2.255 scope global eno1\n")
        real = hn.subprocess.run
        self.addCleanup(setattr, hn.subprocess, "run", real)
        hn.subprocess.run = lambda *a, **k: hn.subprocess.CompletedProcess(a, 0, out, "")
        self.assertEqual(hn.local_ips(), ["192.0.2.5", "fd00::5"])

    def test_bad_config(self):
        with mock.patch.object(hn, "ZONE", hn.ZONE):
            self.assertIn("no config at", hn.load_config("/nonexistent/config.toml"))
            for bad in ({"app_ports": [8000]}, {"app_ports": 8000}):
                with self.assertRaises((TypeError, ValueError)):
                    hn.configure({**LAB, **bad})

    def test_example_config_loads(self):
        with mock.patch.object(hn, "ZONE", hn.ZONE):
            self.assertIsNone(hn.load_config(_p.with_name("config.example.toml")))
            self.assertEqual(hn.norm_backend("8080"), "192.0.2.10:8080")

    def test_no_private_addresses_in_repo(self):
        private = re.compile(r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b")
        for f in ("README.md", "config.example.toml", "homenet", "install.sh", "test_homenet.py"):
            self.assertEqual(private.findall(_p.with_name(f).read_text()), [], f)


LAB = {"default_host": "192.0.2.10", "app_ports": [8000, 8099],
       "pihole": {"ip": "192.0.2.2", "run": ""},
       "caddy": {"ip": "192.0.2.3", "run": "", "caddyfile": ""}}

FAKES = {
    # logs every call; `reload` fails while the file reload-fails exists and the Caddyfile has the new site
    "caddy": """echo "caddy $1" >> "$LAB/calls"
if [ "$1" = validate ]; then cat >/dev/null; [ ! -e "$LAB/validate-fails" ]; exit; fi
! { [ -e "$LAB/reload-fails" ] && grep -q notes "$LAB/Caddyfile"; }""",
    "pihole-FTL": """if [ $# -eq 2 ]; then cat "$LAB/hosts"; exit; fi
echo "pihole write" >> "$LAB/calls"
if [ -e "$LAB/dns-fails" ]; then echo "FTL says no" >&2; exit 1; fi
if [ -e "$LAB/dns-write-once" ]; then [ ! -e "$LAB/written" ] || exit 1; touch "$LAB/written"; fi
echo "$3" | python3 -c 'import json, sys; h = json.load(sys.stdin); print("[ " + ", ".join(h) + " ]" if h else "[]")' > "$LAB/hosts"
""",
    "dig": """if [ -e "$LAB/dns-dead" ]; then exit 0; fi
grep -q "$6" "$LAB/hosts" && echo 192.0.2.3; true""",
    # someone else edits the Caddyfile while we check health, if asked to
    "curl": """[ -e "$LAB/edit" ] && cat "$LAB/edit" >> "$LAB/Caddyfile"
cat "$LAB/code" """,
    "sleep": ":",
    "flock": ":",
}


class AddRm(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lab = lab = pathlib.Path(tmp.name)
        (lab / "bin").mkdir()
        for name, body in FAKES.items():
            (lab / "bin" / name).write_text("#!/bin/sh\n" + body + "\n")
            (lab / "bin" / name).chmod(0o755)
        self.caddyfile, self.hosts = lab / "Caddyfile", lab / "hosts"
        self.caddyfile.write_text(CADDY)
        self.hosts.write_text("[ 192.0.2.3 alpha.home.arpa ]\n")
        (lab / "pihole.toml").write_text("")
        self.set("code", "200")
        env = mock.patch.dict(os.environ, LAB=str(lab), PATH=f"{lab}/bin:{os.environ['PATH']}")
        env.start()
        self.addCleanup(env.stop)
        for script in ("CADDY_APPLY", "DNS_APPLY", "DNS_READ"):
            text = getattr(hn, script)
            for real, fake in (("/root/homenet-backups", "backups"), ("/run/homenet.lock", "lock"),
                               ("/etc/pihole/pihole.toml", "pihole.toml"), ("/etc/dnsmasq.d", "dnsmasq.d")):
                text = text.replace(real, str(lab / fake))
            self.patch(hn, script, text)
        cfg = {**LAB, "caddy": {**LAB["caddy"], "caddyfile": str(self.caddyfile)}}
        for g in ("ZONE", "DEFAULT_HOST", "APP_PORTS", "OPEN_PORTS", "PIHOLE", "CADDY"):
            self.patch(hn, g, getattr(hn, g))
        self.patch(hn, "load_config", lambda: hn.configure(cfg))  # never the real config

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def set(self, flag, text=""):
        (self.lab / flag).write_text(text)

    def run_cli(self, *args):
        """Return (exit code, stdout, stderr)."""
        out, err, code = io.StringIO(), io.StringIO(), 0
        with mock.patch.object(sys, "argv", ["homenet", *args]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                hn.main()
            except SystemExit as e:
                code = e.code or 0
        return code, out.getvalue(), err.getvalue()

    def state(self):
        return self.caddyfile.read_text(), self.hosts.read_text()

    def calls(self):
        f = self.lab / "calls"
        return f.read_text().splitlines() if f.exists() else []

    def test_add_then_rm(self):
        before = self.state()
        code, out, err = self.run_cli("add", "notes", "8080")
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn(hn.block("notes.home.arpa", "192.0.2.10:8080"), self.caddyfile.read_text())
        self.assertIn("192.0.2.3 notes.home.arpa", self.hosts.read_text())
        self.assertEqual(self.run_cli("rm", "notes")[0], 0)
        self.assertEqual(self.state(), before)

    def test_dry_run_add_writes_nothing(self):
        before = self.state()
        code, out, _ = self.run_cli("add", "notes", "8080", "--dry-run")
        self.assertEqual(code, 0)
        for line in ("+notes.home.arpa {", "+\ttls internal", "+\treverse_proxy 192.0.2.10:8080",
                     "caddy: notes.home.arpa -> 192.0.2.10:8080 (would be added)",
                     "+192.0.2.3 notes.home.arpa", "dry run: nothing was written"):
            self.assertIn(line, out.splitlines())
        self.assertEqual(self.state(), before)
        self.assertEqual(self.calls(), [])
        self.assertFalse((self.lab / "backups").exists())

    def test_dry_run_matches_the_real_add(self):
        before = self.caddyfile.read_text().splitlines()
        out = self.run_cli("add", "notes", "8080", "--dry-run")[1]
        self.run_cli("add", "notes", "8080")
        added = self.caddyfile.read_text().splitlines()[len(before):]
        plan = out.split("Pi-hole dns.hosts")[0].splitlines()
        self.assertEqual([l[1:] for l in plan if l.startswith("+")], added)

    def test_dry_run_replace_and_rm(self):
        self.run_cli("add", "notes", "8080")
        before, calls = self.state(), self.calls()
        code, out, _ = self.run_cli("add", "notes", "8081", "--replace", "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("-\treverse_proxy 192.0.2.10:8080\n+\treverse_proxy 192.0.2.10:8081\n", out)
        self.assertNotIn("dns.hosts", out)
        code, out, _ = self.run_cli("rm", "notes", "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("-192.0.2.3 notes.home.arpa", out.splitlines())
        self.assertIn("-notes.home.arpa {", out.splitlines())
        self.assertEqual((self.state(), self.calls()), (before, calls))

    def test_dry_run_reports_a_taken_name(self):
        code, _, err = self.run_cli("add", "alpha", "8080", "--dry-run")
        self.assertEqual(code, 1)
        self.assertIn("is taken by", err)

    def assert_rolled_back(self, before, want_code, *args):
        code, out, err = self.run_cli(*(args or ("add", "notes", "8080")))
        self.assertEqual(code, want_code, out + err)
        self.assertIn("rolled back", err)
        self.assertEqual(self.state(), before)
        return err

    def test_reload_failure_restores_caddyfile(self):
        self.set("reload-fails")
        err = self.assert_rolled_back(self.state(), 1)
        self.assertIn("caddy reload failed; previous Caddyfile restored", err)
        self.assertEqual(self.calls(), ["caddy validate", "caddy reload", "caddy reload"])  # DNS never touched

    def test_validate_failure_writes_nothing(self):
        self.set("validate-fails")
        self.assert_rolled_back(self.state(), 1)
        self.assertEqual(self.calls(), ["caddy validate"])

    def test_dns_failure_reverts_caddy(self):
        self.set("dns-fails")
        self.assertIn("FTL says no", self.assert_rolled_back(self.state(), 1))

    def test_dead_backend_reverts_both(self):
        self.set("code", "502")
        self.assert_rolled_back(self.state(), 3)

    def test_dns_check_failure_reverts_both(self):
        self.set("dns-dead")
        self.assert_rolled_back(self.state(), 1)

    def test_interrupt_reverts_both(self):
        before = self.state()
        self.patch(hn, "verify", mock.Mock(side_effect=KeyboardInterrupt))
        with self.assertRaises(KeyboardInterrupt):
            self.run_cli("add", "notes", "8080")
        self.assertEqual(self.state(), before)

    def test_failed_replace_goes_back_to_old_backend(self):
        self.run_cli("add", "notes", "8080")
        self.set("code", "502")
        self.assert_rolled_back(self.state(), 3, "add", "notes", "8081", "--replace")

    def test_unchanged_add_is_not_removed_when_backend_is_down(self):
        self.run_cli("add", "notes", "8080")
        before = self.state()
        self.set("code", "502")
        code, _, err = self.run_cli("add", "notes", "8080")
        self.assertEqual((code, err, self.state()), (3, "", before))

    def test_rollback_keeps_other_edits(self):
        other = "\nother.home.arpa {\n\treverse_proxy 192.0.2.10:9000\n}\n"
        self.set("edit", other)
        self.set("code", "502")
        self.run_cli("add", "notes", "8080")
        caddy, hosts = self.state()
        self.assertNotIn("notes", caddy + hosts)
        self.assertEqual(caddy.count("other.home.arpa {"), 1)
        self.assertTrue(caddy.startswith(CADDY))

    def test_incomplete_rollback_says_so(self):
        self.set("code", "502")
        self.set("dns-write-once")
        code, _, err = self.run_cli("add", "notes", "8080")
        self.assertEqual(code, 3)
        self.assertIn("ROLLBACK INCOMPLETE", err)
        self.assertNotIn("rolled back;", err)
        # The Caddy marker stays, so homenet still owns the name and `rm` can finish.
        (self.lab / "dns-write-once").unlink()
        self.assertEqual(self.run_cli("rm", "notes")[0], 0)
        self.assertNotIn("notes", "".join(self.state()))


if __name__ == "__main__":
    unittest.main()
