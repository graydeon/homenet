![homenet: http://192.0.2.10:8080 becomes https://notes.home.arpa](assets/banner.png)

# homenet

`homenet add notes 8080` turns `http://192.0.2.10:8080` into `https://notes.home.arpa`. It adds the DNS record to your Pi-hole and the HTTPS route to your Caddy, then checks that the name works.

**You need** a Pi-hole v6 and a Caddy, with root SSH to both (or both on this machine). Don't have them? `homenet init` can install them on Debian. [Details](#requirements)

```
$ homenet add notes 8080 --dry-run      # print the exact changes, write nothing
$ homenet add notes 8080
caddy: notes.home.arpa -> 192.0.2.10:8080 (added)
dns:   notes.home.arpa -> 192.0.2.3 (added)
check: dns notes.home.arpa -> 192.0.2.3 ok
check: https notes.home.arpa -> 200 (tls trusted) ok
```

**If anything fails, `add` undoes itself** and exits non-zero: a rejected Caddyfile, a failed Caddy reload, a failed DNS write, or a health check that does not pass. Start your app first, since an app that is not answering fails the health check:

```
$ homenet add notes 8080
caddy: notes.home.arpa -> 192.0.2.10:8080 (added)
dns:   notes.home.arpa -> 192.0.2.3 (added)
check: dns notes.home.arpa -> 192.0.2.3 ok
check: https notes.home.arpa -> 502 (tls trusted) backend not answering
homenet: add failed, rolling back notes.home.arpa
homenet: rolled back; notes.home.arpa is as it was before this add
$ echo $?
3
```

**Any domain works.** `home.arpa` is the default; set `domain` in the config to `lan`, `internal` or a domain you own.

The `192.0.2.x` addresses here are documentation placeholders (RFC 5737). Use your own.

## How it stays safe

- `--dry-run` on `add` and `rm` reads the live state and prints the Caddyfile and `dns.hosts` lines that would change. It does not ask Caddy to validate them; the real run does.
- Rollback takes back only what this `add` changed. A failed `--replace` returns to the old backend, a re-run that changed nothing removes nothing, and edits others made in the meantime are kept. If the rollback itself cannot finish (a host went away), it prints `ROLLBACK INCOMPLETE` and what to run.
- Compare-and-set: every write checks the Caddyfile or `dns.hosts` is still what homenet read, under a lock, and retries if someone else changed it.
- Caddy validates the new Caddyfile before it is written.
- `{$VAR}` in your Caddyfile keeps its value: homenet validates and reloads as the Caddy service's user and with its environment (`Environment=` and `EnvironmentFile=`, drop-ins included), or with the running process's environment if Caddy was started another way. If a variable is missing there, it refuses and writes nothing. Values are never printed.
- Each write keeps a timestamped backup in `/root/homenet-backups/` on that host; the last 30 are kept.
- Ownership markers: homenet only changes or removes sites between its own `# homenet:begin/end NAME` comments, and refuses names that exist anywhere else.
- Re-running `add` or `rm` changes nothing when the state is already right. `rm` does not roll back: if it stops halfway, run it again.

Measured: `homenet init` took a fresh Debian box to a working setup in 1m03.8s; `add` takes 1.5s on a fresh box.

## Requirements

- Pi-hole v6 (homenet edits `dns.hosts` through `pihole-FTL --config`).
- Caddy, either installed on the host or in Docker with the Caddyfile bind-mounted at `/etc/caddy/Caddyfile`. homenet writes sites with `tls internal`. It has to be running. A Caddy on the host that systemd does not start directly also needs `bash` there.
- SSH key access as root to the Pi-hole and Caddy hosts, or run homenet as root on the machine that has them.
- On the machine running homenet: Python 3.11+, `dig` and `curl` (Debian/Ubuntu: `apt install python3 dnsutils curl`).

Don't have Pi-hole or Caddy yet? `homenet init` can install them on a Debian host (it asks first). The check also accepts Ubuntu and other Debian derivatives, but only Debian 13 was tested.

## Install

On a new Debian or Ubuntu, first `apt install python3 dnsutils curl` (with `sudo` if you are not root). Then:

```bash
curl -fsSL https://raw.githubusercontent.com/graydeon/homenet/main/install.sh | bash
```

Or read it first: `curl -fsSLO https://raw.githubusercontent.com/graydeon/homenet/main/install.sh`, look at it, then `bash install.sh`.
From a clone: `git clone https://github.com/graydeon/homenet && cd homenet && ./install.sh`.

Manual install: `install -m 755 homenet ~/.local/bin/homenet` (any directory on PATH works), then `homenet init`.

`init` asks where Pi-hole and Caddy live and how to reach them, checks that both answer, offers to install whichever is missing, and writes `~/.config/homenet/config.toml`. To put both on one new Debian box, run it there as root and press Enter at every question, then answer `y` to the two installs. If it is interrupted, run it again.

No app yet? `mkdir /tmp/hello && python3 -m http.server 8080 -d /tmp/hello` on that box is enough to try `homenet add notes 8080`.

If `init` installs Pi-hole, it uses the installer from `install.pi-hole.net` and prints the admin page's address and password once; `pihole setpassword` on that host changes it. **homenet v0.2.1 and older set no password**, so anyone on your network could change that Pi-hole's settings: if one of those installed yours, run `pihole setpassword` there now.

To write the config by hand instead, start from [config.example.toml](config.example.toml):

```toml
domain = "home.arpa"
default_host = "192.0.2.10"
app_ports = [8000, 8099]

[pihole]
ip = "192.0.2.2"
run = "ssh root@192.0.2.2"

[caddy]
ip = "192.0.2.3"
run = "ssh root@192.0.2.3"
caddyfile = "/etc/caddy/Caddyfile"
# docker = "caddy"
```

`domain` is your choice: `home.arpa` (reserved for home networks by RFC 8375, the default), `internal`, `lan`, anything that is valid DNS. Avoid `.local`: it belongs to mDNS and tends to break. `run` is the command that gives a root shell on that host, for example `ssh root@pve pct exec 100 --` for a Proxmox container, or empty for the local machine.

## Open it in a browser

`homenet add` checks the name by asking the Pi-hole directly. Your devices need two more things, once:

1. **Use the Pi-hole for DNS.** Point your router's DHCP DNS setting at the Pi-hole, or set the DNS server on one device to try it. Until then the browser says the name does not exist.
2. **Trust Caddy's certificate authority.** Copy `/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt` (in Docker: `/data/caddy/pki/authorities/local/root.crt`) from the Caddy host and add it to the device's trusted certificates. The file appears after the first `add`. Until then the browser shows a certificate warning, and homenet's own check says `tls untrusted CA on this client`, which is not a failure.

## Commands

```
homenet init                   detect or install Pi-hole and Caddy, write the config
homenet list [--json]          every name in your domain and where it points
homenet check NAME             exit 0 if free, 1 if taken
homenet port                   next free port in app_ports on the default host
homenet add NAME BACKEND       BACKEND is ip:port, or a bare port on the default host
homenet add NAME BACKEND --replace   repoint a name homenet added
homenet rm NAME                remove a name homenet added
homenet add|rm ... --dry-run   print the DNS and Caddy changes, write nothing
homenet verify NAME            check DNS, the HTTPS route and the backend
```

Bind your app to `0.0.0.0` or the default host's LAN address, not `127.0.0.1`, so Caddy can reach it. Exit codes: 0 working, 1 error or name taken, 3 the backend is not answering. When `add` exits 1 or 3, it has rolled back what it changed.

## Limits

- `list` sees Pi-hole `dns.hosts`, `/etc/dnsmasq.d/*.conf` and the Caddyfile's sites. A name defined anywhere else is invisible to it.
- One Pi-hole and one Caddy. Backends are IPv4 `ip:port`.
- `{$VAR}`: a Caddy on the host started with `--envfile` is refused if the Caddyfile uses `{$VAR}` or `import`, since `caddy reload` cannot read that file; use `EnvironmentFile=` in the unit. In imported files a missing variable is not noticed. In Docker, set variables on the container (`-e`, `--env-file`): ones set by an entrypoint script or `--envfile` are not seen.
- `init` installs only on Debian-family systems; only Debian 13 was tested. Caddy in Docker must already be running.
- Tested with Caddy in Docker inside a Proxmox container reached via `ssh ... pct exec`, and with Debian's Caddy package plus Pi-hole v6 on Debian 13 (installed by hand and by `init`), reached locally and over `ssh root@`.

Tests: `python3 -m unittest test_homenet` (offline, with fake Pi-hole and Caddy commands).

Also by me: [sbx](https://github.com/graydeon/sbx) · [dibs](https://github.com/graydeon/dibs) · [Mousa](https://github.com/graydeon/mousa)

## License

MIT
