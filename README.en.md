# RustDesk Control Panel

[Deutsch](README.md) · [Changelog, German](CHANGELOG.md)

**The all-in-one solution for your own RustDesk server.** One script turns an empty server into a complete setup: Docker, firewall, the
official RustDesk server and a web administration with accounts, devices, address books and permissions. It is designed to run behind a
firewall and a reverse proxy.

- **Simple:** The script asks for the details it needs and does the rest. Updates and backups then run from the web interface.
- **Secure:** By default RustDesk is reachable only through a single encrypted port, and the RustDesk server itself is isolated. Access from
  outside is off until you enable it.
- **Controlled:** With the free RustDesk server, address and key are enough to use it. Here, connections from outside always require an
  account. With "Enforce permissions" this also applies to the internal network, and users reach only the devices they are allowed to use.
- **Free and open source:** licensed under AGPL-3.0, with no subscription and no limit on devices or users.

> Standalone project for RustDesk servers. Reviewed internally against OWASP ASVS 5.0. Tested among other things: permissions on all
> admin and account routes, CSRF and origin checks, access only to one's own devices and address books, session rotation and logout,
> 2FA for admin access from outside, CSV export hardened against formula injection, rejection of ambiguous RustDesk messages, a
> common-password check, HSTS, single-use TOTP codes and overload protection (hardened in 1.0.4, 1.0.6 and 1.0.7).
> **Use from the internet at your own risk.**

![Device list with an active session in the administration](docs/bilder/devices.png)

<details>
<summary>More screenshots</summary>

**My account:** users manage their own devices and sign-ins.

![Account page with the user's own devices](docs/bilder/account.png)

**Backup:** schedule, download and restore

![Backups with versions and schedule](docs/bilder/backup-en.png)

</details>

All screenshots show made-up test data.

It adds what the free RustDesk server (hbbs/hbbr) lacks: accounts with 2FA and recovery codes, an account page for users,
a device list with approval, device groups and permissions, personal and shared address books, active sessions with
disconnect, a searchable log with CSV export, email notifications, automatic encrypted backups, German and English,
optional OIDC. It also lets clients reach the free hbbs over WebSocket (wss) on port 443.

## Install on a new server

Requires a fresh Debian 13, Ubuntu 24.04 LTS or Ubuntu 26.04 LTS with systemd (amd64, or arm64 untested), 1 GB RAM, 4 GB free under `/opt`, a
fixed internal IPv4 address and a DNS name pointing to the server or your reverse proxy.

Replace `user` and the IP address with your own values. The script runs as root, so read [`install.sh`](install.sh) first if you like.

### Example: Debian 13

    ssh user@192.168.1.10
    su -
    apt-get update && apt-get install -y curl
    curl -fsSLO https://raw.githubusercontent.com/Marco-Studer-CH/rustdesk-control-panel/main/install.sh
    bash install.sh

### Example: Ubuntu 24.04 LTS or 26.04 LTS

Ubuntu has no root password by default, so switch to root with `sudo -i`:

    ssh user@192.168.1.10
    sudo -i
    apt-get update && apt-get install -y curl
    curl -fsSLO https://raw.githubusercontent.com/Marco-Studer-CH/rustdesk-control-panel/main/install.sh
    bash install.sh

The script (its dialogue is German) asks everything first and changes nothing before the summary. If it stops, start it again and it
continues. It sets up Docker from the official repository, a firewall (`ufw`, plus the `DOCKER-USER` chain, because container ports
bypass ufw), hbbs and hbbr in an internal Docker network without open ports, and the control panel with backup and update service.
The reverse proxy itself is not installed; the script tells you what to enter there. Folders: `/opt/rustdesk-control-panel`,
`/opt/rustdesk-server`, `/opt/rustdesk-setup`.

    /opt/rustdesk-setup/install.sh -update           # same as the button in the administration
    /opt/rustdesk-setup/install.sh -backup           # complete backup in /root, stops everything briefly
    /opt/rustdesk-setup/install.sh -uninstall        # RustDesk, panel, both, or everything including Docker
    bash install.sh -restore /root/rustdesk-backup-DATE.tar.gz    # on an empty server
    bash install.sh -connect                         # connect a control panel installed by hand to GitHub

The administration also has buttons for hbbs/hbbr, for the Linux packages of the server (nothing is removed, no automatic reboot) and
one that updates everything in turn. A full encrypted backup is made before every update there; if it fails, nothing is updated. Restoring a
backup can also reset the control panel and the RustDesk server to the versions of that time, but never Linux packages.

Every uninstall first writes a complete backup to `/root` and keeps it. It is **not encrypted** (readable by root only) and contains
all keys. Docker is not removed while other containers or volumes exist.

## Install by hand

Only needed without `install.sh`, for example next to an existing RustDesk server. Requires Docker with Compose, a DNS name pointing to
this server or your reverse proxy (port 443), and hbbs started with `-r <that name>`. Put this repository in
`/opt/rustdesk-control-panel` and run as root:

    cd /opt/rustdesk-control-panel && ./setup.sh && nano .env     # API_HOST, BIND_IP, UI_LANGUAGE=en
    docker compose up -d --build
    docker compose exec api python -m app.cli admin NAME              # first admin
    ./install-service.sh                                             # optional: full backups, update button

## First steps

Open `https://<API_HOST>/admin`, enter the public key of your RustDesk server under "Set up clients", then import the shown
line (or QR code) in each client and turn on **Use WebSocket**. Signed-in clients need WebSocket, because the free hbbs does
not support the key exchange they otherwise ask for.

Behind a reverse proxy: target `https://<BIND_IP>:<HTTPS_PORT>`, WebSocket on, Host header unchanged. Enter the proxy's IP
under "Access" and run the check there.

## Access outside the local network

Off by default; everything that is not enabled answers "not found". Three switches under "Access": app connection (RustDesk clients),
account page (`/konto`) and admin page (`/admin`, only for admins with 2FA; VPN is safer). Each works on its own, only the admin page turns on the account page as well. Forward **only** port 443 to
the proxy, never 21115-21119.

## Changing the domain

Under "Access" > "Domain": add the new one, check it, make it the main domain, move the clients, then remove the old one. Both
work in the meantime. Set up DNS and the reverse proxy first (and `hbbs -r` in the compose file if you did not use `install.sh`). Locked out? This returns to the
domain from `.env`:

    docker compose exec api python -m app.cli domain-reset && docker compose restart api

## Expired certificate

The administration warns 14 days ahead for the certificate on the reverse proxy (only if the proxy is entered as a single IP address) and 21
days ahead for an uploaded one or the one of the internal CA, also by email if that is set up.

- **Uploaded certificate:** from the next connection on, the control panel uses its internal CA again. The browser warns but allows an
  exception. Then upload a new certificate under "Access".
- **Certificate on the reverse proxy:** renew it there. Until then an exception in the browser lets you in.
- **No exception offered:** the browser still remembers an HSTS period, for example from version 1.0.4 or 1.0.5 or from the proxy. Use a browser
  that has never opened the page.

The control panel limits HSTS to 7 days and ends it one day before the certificate does. Leave HSTS **off** in the reverse proxy for this domain
(Nginx Proxy Manager sets two years): the browser would then receive both values. The check under "Access" reports it. RustDesk clients
usually need a valid certificate, so renewing it is what counts.

## Passwords

New passwords need 12 characters and must not be easy to guess: the 10,000 most common ones of that length are refused, as are common words
with digits added, keyboard sequences, repetitions, the user name and the domain. This also applies to the first administrator in
`install.sh`. Existing passwords stay valid.

## Permissions

Users see their own devices and those of their groups. Shared address books are granted to groups or single users; the highest
right wins. With "Enforce permissions" the gateway checks sign-in and permission
for every connection. This covers WebSocket only: anyone who reaches 21115-21119 directly bypasses it, so block those ports.

## Operation

    ./update.sh                                    # GitHub (if connected), base image, packages; tests, rolls back on failure
    ./restore.sh control-panel-DATE.rcpbackup      # restore a backup

The container runs as non-root with a read-only file system, no capabilities, no Docker socket and one published port. It can
only drop request files for the optional host service. The only data it can pass is names of existing backups to delete or
restore. Deleted backups stay in a root-only trash folder for 7 days.

Known limits: "Sign out everywhere" ends all sign-ins (the account stays active), but RustDesk keeps showing the name until it restarts or refreshes the
address book. Clients send device and log data with only ID and uuid. Recovery codes work only in the browser. Strategies and
recording upload are not included. OIDC has not been tried with a real authentik yet.

Development: `pip install -r requirements.txt pytest && python -m pytest tests`. Texts are German in the code, English is in
`app/en.json`; a test fails if a translation is missing.

License: AGPL-3.0-only
