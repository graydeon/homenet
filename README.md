# homenet

**One command gives an app on your home network an HTTPS name.**
`homenet add notes 8080` turns `http://192.0.2.10:8080` into `https://notes.home.arpa`: it adds the DNS record to your Pi-hole and the route to your Caddy, then checks the name over HTTPS. If the check fails, it undoes both.

It is for people who already run Pi-hole v6 and Caddy at home, start small web apps on ports, and are tired of adding each name in two places. If your apps are Docker containers with labels, or one wildcard DNS record is enough for you, [you may not need it](#similar-tools).

![Terminal and browser: homenet add notes 8080 runs, then https://notes.home.arpa opens](assets/demo.gif)

*Pi-hole v6 and Caddy on one Debian 13 box, not sped up. This browser already trusts Caddy's certificate authority.*

```bash
curl -fsSL https://raw.githubusercontent.com/graydeon/homenet/main/install.sh | bash
export PATH="$HOME/.local/bin:$PATH"   # if it is not on your PATH yet
homenet init        # asks where your Pi-hole and Caddy are
```

**Before you install:**

- It needs root on the Pi-hole and Caddy hosts, over SSH or by running on them.
- The certificates come from Caddy's own authority, so [every phone and laptop must trust it once](#open-it-in-a-browser). Until then browsers show a warning. That authority is not limited to your names: whoever gets its root key from the Caddy host can make certificates those devices accept for any site.
- Your devices must use the Pi-hole for DNS, or the names do not open.
- Pi-hole in Docker is not supported by `init` and not tested: `init` looks for `pihole-FTL` on the host.
- The machine you run it on needs Python 3.11+, `dig` and `curl` (Debian/Ubuntu: `apt install python3 dnsutils curl`).

The `192.0.2.x` addresses here are documentation placeholders (RFC 5737). `home.arpa` is the default domain; [others work](#install).

## When something fails

`add` undoes itself and exits non-zero on a rejected Caddyfile, a failed Caddy reload, a failed DNS write or a health check that does not pass. Start your app first, since an app that is not answering fails the health check:

```
$ homenet add notes 8080
caddy: notes.home.arpa -> 192.0.2.10:8080 (added)
dns:   notes.home.arpa -> 192.0.2.10 (added)
check: dns notes.home.arpa -> 192.0.2.10 ok
check: https notes.home.arpa -> 502 (tls trusted) backend not answering
homenet: add failed, rolling back notes.home.arpa
homenet: rolled back; notes.home.arpa is as it was before this add
$ echo $?
3
```

## Similar tools

- **A wildcard DNS record** replaces homenet's DNS half: on Pi-hole v6, `address=/home.arpa/CADDY_IP` in `misc.dnsmasq_lines` answers for every name, and each new app then needs only a Caddy block. homenet writes that block too, tests the name, and leaves names you never added unanswered.
- **[caddy-docker-proxy](https://github.com/lucaslorentz/caddy-docker-proxy)** makes Caddy routes from Docker labels. If all your apps are containers, use it, with a wildcard record or dnsweaver for the DNS. homenet is for apps on a plain `ip:port`.
- **[dnsweaver](https://github.com/maxfield-allison/dnsweaver)** runs all the time and keeps DNS records in step with Traefik, Caddy labels, nginx-proxy, Kubernetes, Proxmox or Incus, on Pi-hole and many other DNS servers. It does not write the proxy route.
- **[Crenel](https://github.com/crenelhq/crenel)** is the closest: one command for the route and the DNS, read back afterwards. It also does Traefik, nginx, AdGuard Home, public Cloudflare records, a login in front of the app, and a second Pi-hole. homenet does less: a private name, one Pi-hole, one Caddy.
- **[Nginx Proxy Manager](https://github.com/NginxProxyManager/nginx-proxy-manager)** has a web page and a large community. Choose it if you do not want a command line.
- **A domain you own with a DNS-01 certificate** needs nothing installed on your devices. homenet needs no domain and no DNS provider key, but each device has to trust Caddy's authority. It cannot write DNS-01 sites.

## What it does to your files

- `--dry-run` on `add` and `rm` prints the Caddyfile and `dns.hosts` lines that would change and writes nothing. It does not ask Caddy to validate them; the real run does.
- Rollback takes back only what this `add` changed. A failed `--replace` returns to the old backend, a re-run that changed nothing removes nothing, and edits others made in the meantime are kept. If the rollback itself cannot finish (a host went away), it prints `ROLLBACK INCOMPLETE` and what to run.
- Compare-and-set: every write checks the Caddyfile or `dns.hosts` is still what homenet read, under a lock, and retries if someone else changed it.
- Caddy validates the new Caddyfile before it is written.
- `{$VAR}` in your Caddyfile keeps its value: homenet validates and reloads as the Caddy service's user and with its environment (`Environment=` and `EnvironmentFile=`, drop-ins included), or with the running process's environment if Caddy was started another way. If a variable is missing there, it refuses and writes nothing. Values are never printed.
- Each write keeps a timestamped backup in `/root/homenet-backups/` on that host; the last 30 are kept.
- Ownership markers: homenet only changes or removes sites between its own `# homenet:begin/end NAME` comments, and refuses names it finds anywhere else ([where it looks](#limits)).
- Re-running `add` or `rm` changes nothing when the state is already right. `rm` does not roll back: if it stops halfway, run it again.

## Requirements

- Pi-hole v6 (homenet edits `dns.hosts` through `pihole-FTL --config`).
- Caddy, either installed on the host or in Docker with the Caddyfile bind-mounted at `/etc/caddy/Caddyfile`. homenet writes sites with `tls internal`. It has to be running. A Caddy on the host that systemd does not start directly also needs `bash` there.
- Root on both hosts, by SSH key or by running homenet there.
- On the machine running homenet: Python 3.11+, `dig` and `curl` (Debian/Ubuntu: `apt install python3 dnsutils curl`).

Don't have Pi-hole or Caddy yet? `homenet init` can install them on a Debian host (it asks first). The check also accepts Ubuntu and other Debian derivatives, but only Debian 13 was tested.

## Install

The [two lines at the top](#homenet) are the install. To read the script first: `curl -fsSLO https://raw.githubusercontent.com/graydeon/homenet/main/install.sh`, look at it, then `bash install.sh`.
From a clone: `git clone https://github.com/graydeon/homenet && cd homenet && ./install.sh`.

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
- A wildcard `address=` line in `/etc/dnsmasq.d` makes homenet refuse every name under it as taken, even when Pi-hole ignores that folder (v6 does unless `misc.etc_dnsmasq_d` is on). Remove the old file. One in `misc.dnsmasq_lines` is not seen, and `add` works beside it.
- Pi-hole in Docker: `init` does not find it and offers to install a second one. Not tested.
- One Pi-hole and one Caddy: no second Pi-hole is kept in step. Backends are IPv4 `ip:port`.
- `{$VAR}`: a Caddy on the host started with `--envfile` is refused if the Caddyfile uses `{$VAR}` or `import`, since `caddy reload` cannot read that file; use `EnvironmentFile=` in the unit. In imported files a missing variable is not noticed. In Docker, set variables on the container (`-e`, `--env-file`): ones set by an entrypoint script or `--envfile` are not seen.
- `init` installs only on Debian-family systems; only Debian 13 was tested. Caddy in Docker must already be running.
- Tested with Caddy in Docker inside a Proxmox container reached via `ssh ... pct exec`, and with Debian's Caddy package plus Pi-hole v6 on Debian 13 (installed by hand and by `init`), reached locally and over `ssh root@`.

Tests: `python3 -m unittest test_homenet` (offline, with fake Pi-hole and Caddy commands).

Also by me: [sbx](https://github.com/graydeon/sbx) · [dibs](https://github.com/graydeon/dibs) · [Mousa](https://github.com/graydeon/mousa)

## License

MIT
