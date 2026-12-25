"""Offline checks for homenet. Run: python3 -m unittest test_homenet

The add/rm tests run the real shell scripts against a Caddyfile and a hosts list in a temp folder,
with fake caddy, pihole-FTL, dig and curl first on PATH. Nothing leaves this machine.
"""
import contextlib, importlib.machinery, importlib.util, io, os, pathlib, re, subprocess, sys, tempfile, threading, time, unittest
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
echo "$1 $BACKEND" >> "$LAB/seen"
if [ "$1" = validate ]; then pwd > "$LAB/validated-in"; cat >/dev/null; [ -e "$LAB/validate-fails" ] || exit 0; echo "bad upstream $BACKEND" >&2; exit 1; fi
! { [ -e "$LAB/reload-fails" ] && grep -q notes "$LAB/Caddyfile"; }""",
    "pihole-FTL": """if [ $# -eq 2 ]; then cat "$LAB/hosts"; exit; fi
echo "pihole write" >> "$LAB/calls"
if [ -e "$LAB/dns-fails" ]; then echo "FTL says no" >&2; exit 1; fi
if [ -e "$LAB/dns-write-once" ]; then [ ! -e "$LAB/written" ] || exit 1; touch "$LAB/written"; fi
echo "$3" | python3 -c 'import json, sys; h = json.load(sys.stdin); print("[ " + ", ".join(h) + " ]" if h else "[]")' > "$LAB/hosts.new" && mv "$LAB/hosts.new" "$LAB/hosts"
""",
    "dig": """if [ -e "$LAB/dns-dead" ]; then exit 0; fi
grep -q "$6" "$LAB/hosts" && echo 192.0.2.3; true""",
    # someone else edits the Caddyfile while we check health, if asked to
    "curl": """[ -e "$LAB/edit" ] && cat "$LAB/edit" >> "$LAB/Caddyfile"
cat "$LAB/code" """,
    # caddy.service exists, with pid 77, while the file unit does; it holds the unit's properties
    "systemctl": """[ -e "$LAB/unit" ] || exit 1
case "$*" in *MainPID*) echo 77;; *ExecStart*) cat "$LAB/execstart";; *) cat "$LAB/unit";; esac""",
    # like the real one: starts from an empty environment, and later properties win
    "systemd-run": """env="LAB=$LAB PATH=$PATH"; dir=$PWD; cd /
while :; do case $1 in
  --same-dir) cd "$dir";;
  --property=Environment=*) env="$env ${1#*=*=}";;
  --property=EnvironmentFile=-*) ;;
  --property=EnvironmentFile=*) env="$env $(cat "${1#*=*=}")" || exit 1;;
  --*) ;;
  *) exec env -i $env "$@";;
esac; shift; done""",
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
        self.start_caddy("BACKEND=from-process")
        self.attach(lab)

    def attach(self, lab):
        """Point homenet at the stand-ins in this folder."""
        for script in ("LOCKED", "CADDY_APPLY", "DNS_APPLY", "DNS_READ"):
            text = getattr(hn, script)
            for real, fake in (("/root/homenet-backups", "backups"), ("/run/homenet.lock", "lock"),
                               ("/etc/pihole/pihole.toml", "pihole.toml"), ("/etc/dnsmasq.d", "dnsmasq.d"), ("/proc/", "proc/")):
                text = text.replace(real, f"{lab}/{fake}")
            self.patch(hn, script, text)
        cfg = {**LAB, "caddy": {**LAB["caddy"], "caddyfile": f"{lab}/Caddyfile"}}
        for g in ("ZONE", "DEFAULT_HOST", "APP_PORTS", "OPEN_PORTS", "PIHOLE", "CADDY"):
            self.patch(hn, g, getattr(hn, g))
        self.patch(hn, "load_config", lambda: hn.configure(cfg))  # never the real config

    def start_caddy(self, *env, args=(), pid=77, group="session-1.scope"):
        """A running Caddy, as /proc shows it."""
        p = self.lab / "proc" / str(pid)
        for d in (p, self.lab / "proc/self"):
            (d / "ns").mkdir(parents=True, exist_ok=True)
            (d / "ns/pid").unlink(missing_ok=True)
            (d / "ns/pid").symlink_to("pid:[1]")
        (p / "comm").write_text("caddy\n")
        (p / "cmdline").write_text("\0".join(["caddy", "run", *args, ""]))
        (p / "environ").write_text("\0".join([f"LAB={self.lab}", f"PATH={self.lab}/bin:{os.environ['PATH']}", *env, ""]))
        (p / "status").write_text(f"Name:\tcaddy\nUid:\t{os.getuid()}\t0\t0\t0\nGid:\t{os.getgid()}\t0\t0\t0\n")
        (p / "cgroup").write_text(f"0::/system.slice/{group}\n")

    def start_unit(self, props, start="/usr/bin/caddy"):
        self.start_caddy("BACKEND=from-process", group="caddy.service")
        self.set("unit", props)
        self.set("execstart", f"{{ path={start} ; argv[]={start} run ; ignore_errors=no }}\n")

    def seen(self):
        """What each caddy command found in $BACKEND."""
        return (self.lab / "seen").read_text().splitlines()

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

    # caddy fills in {$VAR} from the environment of the `caddy` command, so that has to be the server's

    def test_add_rm_and_rollback_use_the_environment_of_the_process(self):
        self.run_cli("add", "notes", "8080")
        self.run_cli("rm", "notes")
        self.set("code", "502")
        self.assert_rolled_back(self.state(), 3)
        self.assertEqual(self.seen(), ["validate from-process", "reload from-process"] * 4)

    def test_failed_reload_is_undone_with_the_same_environment(self):
        self.set("reload-fails")
        self.assert_rolled_back(self.state(), 1)
        self.assertEqual(self.seen(), ["validate from-process"] + ["reload from-process"] * 2)

    def test_unit_environment_as_systemd_would_build_it(self):
        self.set("env1", "BACKEND=old")
        self.set("env2", "BACKEND=from-file")
        self.start_unit(f"User=caddy\nGroup=\nEnvironment=BACKEND=from-unit\nEnvironmentFiles={self.lab}/env1 (ignore_errors=no)\n"
                        f"EnvironmentFiles={self.lab}/env2 (ignore_errors=no)\nEnvironmentFiles=/nonexistent (ignore_errors=yes)\n")
        self.assertEqual(self.run_cli("add", "notes", "8080")[0], 0)
        self.assertEqual(self.seen(), ["validate from-file", "reload from-file"])

    def test_unit_that_starts_caddy_through_a_wrapper(self):
        self.start_unit("Environment=BACKEND=from-unit\n", start="/usr/bin/env")
        self.assertEqual(self.run_cli("add", "notes", "8080")[0], 0)
        self.assertEqual(self.seen(), ["validate from-process", "reload from-process"])

    def assert_refused(self, why):
        err = self.assert_rolled_back(self.state(), 1)
        self.assertIn(why, err)
        self.assertEqual(self.calls(), [])  # caddy and Pi-hole never touched
        return err

    def test_refuses_without_the_right_environment(self):
        site = "\nx.home.arpa {\n\treverse_proxy {$BACKEND} {$OTHER:1.2.3.4} # {$NOT_USED}\n}\n"
        self.caddyfile.write_text(CADDY + site)
        self.start_caddy("SECRET=hunter22")
        self.assertNotIn("hunter22", self.assert_refused("not in the environment of the running Caddy: BACKEND."))
        self.start_caddy("BACKEND=x", args=("--envfile", "/etc/caddy/env"))
        self.assert_refused("started with --envfile")
        self.start_unit("EnvironmentFiles=/nonexistent (ignore_errors=no)\n")
        self.assert_refused("could not run a command with the environment of caddy.service")
        (self.lab / "unit").unlink()
        self.start_caddy("BACKEND=x", pid=78)
        self.assert_refused("more than one Caddy")
        for pid in ("77", "78"):
            (self.lab / "proc" / pid / "comm").write_text("bash\n")
        self.assert_refused("Caddy is not running")

    def test_envfile_is_fine_when_the_caddyfile_uses_no_variables(self):
        self.start_caddy(args=("--envfile=/etc/caddy/env",))
        self.assertEqual(self.run_cli("add", "notes", "8080")[0], 0)

    def test_validate_errors_do_not_print_values(self):
        self.set("validate-fails")
        self.assertIn("bad upstream {$BACKEND}", self.assert_rolled_back(self.state(), 1))

    def test_docker_runs_caddy_in_the_container(self):
        (self.lab / "bin/docker").write_text('#!/bin/sh\necho "$*" >> "$LAB/docker"; shift 5; BACKEND=from-container exec "$@"\n')
        (self.lab / "bin/docker").chmod(0o755)
        load = hn.load_config
        self.patch(hn, "load_config", lambda: (load(), hn.CADDY.update(docker="caddy"))[0])
        self.assertEqual(self.run_cli("add", "notes", "8080")[0], 0)
        self.assertEqual(self.seen(), ["validate from-container", "reload from-container"])
        self.assertIn("exec -i -w /etc/caddy caddy caddy validate", (self.lab / "docker").read_text())

    def run_with_closed_pipe(self, *args):
        """Run homenet in its own process with stdout and stderr on a pipe nobody reads."""
        code = (f"import sys, test_homenet as t; h = t.AddRm('test_add_then_rm'); h.attach({str(self.lab)!r}); "
                f"sys.argv = ['homenet', *{args!r}]; t.hn.main()")
        r, w = os.pipe()
        os.close(r)
        try:
            return subprocess.run([sys.executable, "-c", code], cwd=_p.parent, stdout=w, stderr=w).returncode
        finally:
            os.close(w)

    def test_a_closed_pipe_ends_list_quietly(self):
        code = ("import os, sys, test_homenet as t; r, w = os.pipe(); os.close(r); os.dup2(w, 1); "
                f"h = t.AddRm('test_add_then_rm'); h.attach({str(self.lab)!r}); sys.argv = ['homenet', 'list']; t.hn.main()")
        r = subprocess.run([sys.executable, "-c", code], cwd=_p.parent, capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        r, w = os.pipe()
        os.close(r)
        r = subprocess.run([sys.executable, str(_p), "--help"], stdout=w, stderr=subprocess.PIPE, text=True)
        os.close(w)
        self.assertEqual((r.returncode, r.stderr), (0, ""))

    def test_a_closed_pipe_does_not_stop_add_rm_or_rollback(self):
        before = self.state()
        self.assertEqual(self.run_with_closed_pipe("add", "notes", "8080"), 0)
        self.assertIn("notes", self.caddyfile.read_text())
        self.assertIn("notes", self.hosts.read_text())
        self.assertEqual(self.run_with_closed_pipe("rm", "notes"), 0)
        self.assertEqual(self.state(), before)
        self.set("code", "502")
        self.assertEqual(self.run_with_closed_pipe("add", "notes", "8080"), 3)
        self.assertEqual(self.state(), before)

    def test_names_in_capitals_are_taken(self):
        self.hosts.write_text("[ 192.0.2.20 NAS.home.arpa ]\n")
        self.caddyfile.write_text("Wiki.home.arpa {\n\trespond ok\n}\n")
        for name in ("nas", "wiki"):
            self.assertEqual(self.run_cli("check", name)[0], 1, name)
            self.assertIn("is taken by", self.run_cli("add", name, "8080")[2])

    def test_rm_and_add_after_caddy_moved_to_a_new_address(self):
        self.run_cli("add", "notes", "8080")
        by_hand = "[ 192.0.2.3 alpha.home.arpa, fd00::9 notes.home.arpa"
        for moved in (f"{by_hand}, 192.0.2.99 notes.home.arpa ]\n",
                      f"{by_hand}, 192.0.2.99 notes.home.arpa, 192.0.2.3 notes.home.arpa ]\n"):
            self.hosts.write_text(moved)
            self.set("code", "502")
            self.assert_rolled_back(self.state(), 3)
            self.set("code", "200")
            self.assertEqual(self.run_cli("add", "notes", "8080")[0], 0)
            self.assertEqual(self.hosts.read_text(), f"{by_hand}, 192.0.2.3 notes.home.arpa ]\n")
        self.hosts.write_text(moved)
        self.assertEqual(self.run_cli("rm", "notes")[0], 0)
        self.assertEqual(self.state(), (CADDY, f"{by_hand} ]\n"))

    def test_validates_in_the_folder_of_the_caddyfile(self):
        """Caddy looks for `import extra.caddy` in its working directory when the Caddyfile comes on stdin."""
        for start in (lambda: None, lambda: self.start_unit("Environment=BACKEND=from-unit\n")):
            start()
            self.set("validated-in")
            self.assertEqual(self.run_cli("add", "notes", "8080")[0], 0)
            self.assertEqual((self.lab / "validated-in").read_text().strip(), str(self.lab))
            self.run_cli("rm", "notes")

    def test_port_and_local_ips_without_ip_and_ss(self):
        run = subprocess.run

        def without(cmd, *a, **k):
            if cmd[0] in ("ip", "ss"):
                raise FileNotFoundError(cmd[0])
            return run(cmd, *a, **k)
        self.patch(hn.subprocess, "run", without)
        self.assertEqual(hn.local_ips(), [])
        self.assertEqual(self.run_cli("port"), (0, "8000\n", ""))
        self.patch(hn, "local_ips", lambda: ["192.0.2.10"])
        self.assertEqual(self.run_cli("port"), (0, "8000\n", ""))

    def test_rollback_waits_for_a_write_that_outlived_its_connection(self):
        """Ctrl-C ends the local ssh while the script on the Caddy host is still validating."""
        before = self.state()
        (self.lab / "bin/flock").unlink()  # the real one
        real, late = hn.sh, []

        def sh(host, script, *args):
            if script == hn.CADDY_APPLY and not late:
                slow = script.replace("in_env \"$bin\" validate", "touch \"$LAB/started\"; /bin/sleep 1; in_env \"$bin\" validate")
                late.append(threading.Thread(target=real, args=(host, slow, *args)))
                late[0].start()
                while not (self.lab / "started").exists():
                    time.sleep(0.01)
                raise KeyboardInterrupt
            return real(host, script, *args)
        self.patch(hn, "sh", sh)
        with self.assertRaises(KeyboardInterrupt):
            self.run_cli("add", "notes", "8080")
        late[0].join()
        self.assertEqual(self.state(), before)

    def test_port_skips_every_port_in_the_caddyfile(self):
        self.patch(hn, "local_ips", lambda: [])
        self.caddyfile.write_text("a.home.arpa {\n\thandle /api/* {\n\t\treverse_proxy 192.0.2.10:8001\n\t}\n"
                                  "\treverse_proxy https://192.0.2.10:8000\n}\n"
                                  "x.example.com {\n\treverse_proxy {\n\t\tto 192.0.2.10:8002-8004\n\t}\n}\n")
        self.assertEqual(self.run_cli("port"), (0, "8005\n", ""))

    def test_ten_adds_at_once(self):
        (self.lab / "bin/flock").unlink()  # the real one
        code = (f"import sys, test_homenet as t; h = t.AddRm('test_add_then_rm'); h.attach({str(self.lab)!r}); "
                "sys.argv = ['homenet', 'add', sys.argv[1], '8080']; t.hn.main()")
        ps = [subprocess.Popen([sys.executable, "-c", code, f"app{i}"], cwd=_p.parent, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True) for i in range(10)]
        out = [p.communicate()[0] for p in ps]
        self.assertEqual([p.returncode for p in ps], [0] * 10, "\n".join(out))
        caddy, hosts = self.state()
        for i in range(10):
            self.assertEqual((caddy.count(f"begin app{i}."), hosts.count(f" app{i}.")), (1, 1))

    def test_caddyfile_without_a_last_newline(self):
        self.run_cli("add", "notes", "8080")
        self.caddyfile.write_text(self.caddyfile.read_text().rstrip("\n"))
        self.assertEqual(self.run_cli("add", "notes", "8081", "--replace")[0], 0)
        self.caddyfile.write_text(self.caddyfile.read_text().rstrip("\n"))
        self.assertEqual(self.run_cli("rm", "notes")[0], 0)
        self.assertEqual(self.caddyfile.read_text(), CADDY)

    def test_a_site_whose_end_marker_is_gone_is_left_alone(self):
        self.run_cli("add", "notes", "8080")
        self.caddyfile.write_text(self.caddyfile.read_text().replace("# homenet:end notes.home.arpa\n", ""))
        before = self.state()
        for args in (("rm", "notes"), ("add", "notes", "8080")):
            code, _, err = self.run_cli(*args)
            self.assertEqual((code, self.state()), (1, before))
            self.assertIn("notes.home.arpa", err)

    def test_every_name_of_a_line_that_has_several_is_taken(self):
        self.caddyfile.write_text("a.home.arpa,\n# and\nb.home.arpa {\n\trespond ok\n}\nhttp://c.home.arpa:80 d.home.arpa {\n\trespond ok\n}\n")
        (self.lab / "dnsmasq.d").mkdir()
        self.set("dnsmasq.d/x.conf", "address=/e.home.arpa/f.home.arpa/192.0.2.9\ncname=g.home.arpa,h.home.arpa,vault.home.arpa,60\n"
                                     "host-record=nas1,i.home.arpa,j.home.arpa,192.0.2.7,fd00::7,60\n")
        for n in "abcdefghij":
            self.assertEqual(self.run_cli("check", n)[0], 1, n)
        self.assertEqual(self.run_cli("check", "k")[0], 0)
        names = hn.load()[2]
        self.assertIn("nas1", names)
        self.assertEqual((names["h.home.arpa"][0], names["j.home.arpa"][0]), ("cname:vault.home.arpa", "192.0.2.7"))

    def test_caddyfile_with_windows_line_endings(self):
        windows = CADDY.replace("\n", "\r\n").encode()
        self.caddyfile.write_bytes(windows)
        self.assertEqual(self.run_cli("add", "notes", "8080")[0], 0)
        self.assertTrue(self.caddyfile.read_bytes().startswith(windows.rstrip()))
        self.caddyfile.write_bytes(self.caddyfile.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        self.assertEqual(self.run_cli("rm", "notes")[0], 0)
        self.assertNotIn(b"notes", self.caddyfile.read_bytes())

    def init(self, *answers, ports="", **scripts):
        """Run `homenet init` with these answers after domain, app host and port range. Pi-hole and Caddy are not there."""
        self.patch(hn, "CONFIG", str(self.lab / "config.toml"))
        for f, body in {"id": "echo ${FAKE_UID:-0}", "pihole-FTL": '[ -e "$LAB/pihole" ] && echo "[]"', **scripts}.items():
            (self.lab / "bin" / f).write_text("#!/bin/sh\n" + body + "\n")
            (self.lab / "bin" / f).chmod(0o755)
        self.patch(hn, "PIHOLE_INSTALL", 'echo pihole >> "$LAB/calls"; touch "$LAB/pihole"; echo "homenet-password s3cret"')
        self.patch(hn, "CADDY_INSTALL", 'echo caddy >> "$LAB/calls"')
        self.patch(hn, "local_ips", lambda: ["192.0.2.10"])
        with mock.patch("builtins.input", side_effect=["", "", ports, *answers]):
            return self.run_cli("init")

    def test_init_does_not_offer_an_install_when_the_host_cannot_be_reached(self):
        code, out, err = self.init("192.0.2.2", "ssh root@192.0.2.2", "", "", "", "", "y", "y",
                                   ssh="echo 'Permission denied (publickey).' >&2; exit 255")
        self.assertEqual(code, 1)
        self.assertIn("no root shell on 192.0.2.2 with `ssh root@192.0.2.2`: Permission denied (publickey).", err)
        self.assertEqual(self.calls(), [])

    def test_init_says_when_the_shell_is_not_root(self):
        code, out, err = self.init("", "", "", "", "", "", "y", "y", id="echo 1000")
        self.assertEqual(code, 1)
        self.assertIn("no root shell on 192.0.2.10 with this machine's own shell: it runs as uid 1000", err)
        self.assertEqual(self.calls(), [])

    def test_init_refuses_an_address_that_is_not_an_ip(self):
        code, _, err = self.init("pihole.lan", "", "", "", "", "")
        self.assertEqual(code, 1)
        self.assertIn("bad answer: 'pihole.lan'", err)

    def test_init_takes_a_port_range_in_other_words(self):
        code, _, err = self.init("", "", "", "", "", str(self.caddyfile), "y", ports="8000 to 8099")
        self.assertEqual(code, 0, err)
        self.assertIn("app_ports = [8000, 8099]", (self.lab / "config.toml").read_text())
        (self.lab / "config.toml").unlink()
        self.assertIn("bad answer", self.init("", "", "", "", "", "", ports="many")[2])

    def test_init_shows_the_password_of_the_pihole_it_installed(self):
        self.patch(hn.shutil, "which", lambda t: t)
        code, out, err = self.init("", "", "", "", "", str(self.caddyfile), "y")
        self.assertEqual((code, self.calls()), (0, ["pihole"]), err)
        self.assertIn("Pi-hole admin: http://192.0.2.10:8081/admin  password: s3cret", out)
        self.assertNotIn("s3cret", (self.lab / "config.toml").read_text())

    def test_installed_pihole_gets_a_password_only_if_it_has_none(self):
        for have, want in (("", True), ("$BALLOON-SHA256$x", False)):
            self.set("pwhash", have + "\n")
            for f, body in {"pihole-FTL": 'cat "$LAB/pwhash"', "pihole": 'echo "$1 $2" >> "$LAB/set"'}.items():
                (self.lab / "bin" / f).write_text("#!/bin/sh\n" + body + "\n")
                (self.lab / "bin" / f).chmod(0o755)
            (self.lab / "set").unlink(missing_ok=True)
            out = hn.sh({"run": ""}, hn.PIHOLE_PASSWORD).stdout
            if want:
                pw = re.fullmatch(r"homenet-password (\w{16})\n", out)[1]
                self.assertEqual((self.lab / "set").read_text(), f"setpassword {pw}\n")
            else:
                self.assertEqual((out, (self.lab / "set").exists()), ("", False))

    def test_init_without_a_terminal(self):
        r = subprocess.run([sys.executable, str(_p), "init"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, env={**os.environ, "HOME": str(self.lab)})
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stdout)
        # in the order it happened, also through a pipe
        self.assertLess(r.stdout.index("Answer each question"), r.stdout.index("homenet: init asks questions"))


if __name__ == "__main__":
    unittest.main()
