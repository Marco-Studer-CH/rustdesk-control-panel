#!/bin/bash
# RustDesk-Server und RustDesk Control Panel auf einem frischen Debian 13 oder Ubuntu LTS einrichten.
#
#   bash install.sh                  installieren (fragt zuerst alles ab)
#   bash install.sh -uninstall       entfernen, mit Auswahl. Vorher entsteht immer ein Backup in /root
#   bash install.sh -backup          nur ein komplettes Backup in /root anlegen
#   bash install.sh -restore DATEI   aus diesem Backup neu aufsetzen
#   bash install.sh -update          neuste Version von GitHub, wie der Knopf in der Verwaltung
#   bash install.sh -connect         von Hand eingerichtetes Control Panel mit GitHub verbinden
#
# Ordner:  /opt/rustdesk-control-panel  Control Panel (Kopie des GitHub-Repositorys)
#          /opt/rustdesk-server         hbbs und hbbr mit Schlüssel und Daten
#          /opt/rustdesk-setup          dieses Skript, Einstellungen, Firewall, Zugang zu GitHub
#
# Quellen: docs.docker.com/engine/install (debian, ubuntu), docs.docker.com/engine/network/firewall-iptables,
#          rustdesk.com/docs/en/self-host, docs.github.com (Deploy Keys, SSH über Port 443)
# SPDX-License-Identifier: AGPL-3.0-only
set -Eeuo pipefail
umask 022
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin   # "su" ohne "-" lässt sbin weg
export PATH LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a

REPO=Marco-Studer-CH/rustdesk-control-panel
PANEL=/opt/rustdesk-control-panel
SERVER=/opt/rustdesk-server
SETUP=/opt/rustdesk-setup
CONF=$SETUP/install.conf
KEYFILE=$SETUP/github_key
FW_UNIT=/etc/systemd/system/rustdesk-firewall.service
PRIVATE_NETS="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 fe80::/10"
DOCKER_PKGS=(docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin)
# Fingerabdruck laut docs.docker.com, Host-Schlüssel laut docs.github.com
DOCKER_FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88
GITHUB_HOST_KEY='[ssh.github.com]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
VOLUMES=(data ca tls)
STAGE=
# Wird in install.conf gespeichert
SAVED=(DOMAIN BIND_IP HTTPS_PORT PROXY_IP ALLOWED_NETS DIRECT TZ_NAME UI_LANG AUTO_UPDATES DONE
    DOCKER_BY_US DAEMON_JSON_BY_US UFW_BY_US AUTO_UPDATES_BY_US CONNECT_ONLY)
for v in "${SAVED[@]}"; do printf -v "$v" ''; done

# ---------- Ausgabe und Fragen ----------

say() { printf '%s\n' "$*"; }
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
warn() { printf '\033[33mAchtung:\033[0m %s\n' "$*"; }
die() { printf '\033[31mAbbruch:\033[0m %s\n' "$*" >&2; exit 1; }
cleanup() { [ -t 0 ] && stty echo 2>/dev/null; [ -z "$STAGE" ] || rm -rf "${STAGE:?}"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
trap 'printf "\033[31mFehler\033[0m in Zeile %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

readline() { read -r "$1" || die "Keine Eingabe mehr"; }
ask() { # Variable, Frage, Vorschlag, Prüffunktion
    local input
    while :; do
        printf '%s%s: ' "$2" "${3:+ [$3]}"
        readline input
        input=${input:-$3}
        if "$4" "$input"; then printf -v "$1" '%s' "$input"; return; fi
    done
}
yes_no() { # Frage, Vorschlag (j oder n)
    local input
    while :; do
        printf '%s [%s]: ' "$1" "$([ "$2" = j ] && echo J/n || echo j/N)"
        readline input
        case ${input:-$2} in [jJyY]*) return 0 ;; [nN]*) return 1 ;; esac
    done
}
weak_list() { # setzt WEAK_LIST: die Liste aus dem Control Panel. Ohne Netz bleibt sie leer, dann prüft erst das Control Panel
    WEAK_LIST=
    if [ -f "$PANEL/app/weakpw.txt" ]; then
        WEAK_LIST=$(grep -v '^#' "$PANEL/app/weakpw.txt")
    elif command -v curl >/dev/null; then
        WEAK_LIST=$(curl -fsSL --proto '=https' --max-time 10 "https://raw.githubusercontent.com/$REPO/main/app/weakpw.txt" 2>/dev/null | grep -v '^#') || WEAK_LIST=
    fi
}
weak_password() { # leicht zu erraten? Dieselben Regeln wie in app/weakpw.py. Danach Namen, die nicht vorkommen dürfen
    local low=${1,,} twice core word
    shift
    twice=$low$low
    [[ $low =~ ^[0-9]+$ || ${twice:1:${#twice}-2} == *"$low"* ]] && return
    core=$(sed -E '1s/^[^a-z]+//; $s/[^a-z]+$//' <<< "$low")
    for word in "$low" "$core"; do
        word=$(printf '%s' "$word" | base64 -w 0)
        [ -n "$word" ] && [ -n "$WEAK_LIST" ] && grep -qxF "$word" <<< "$WEAK_LIST" && return
    done
    for word in rustdesk controlpanel remotedesktop qwert asdfgh zxcvb $(tr -cs 'a-z0-9' ' ' <<< "${*,,}"); do
        [ ${#word} -ge 4 ] && [[ $low == *"$word"* ]] && return
    done
    return 1
}
ask_password() { # Variable, Frage, "leer" = leere Eingabe erlaubt
    local one two
    while :; do
        printf '%s: ' "$2"
        [ -t 0 ] && stty -echo
        readline one
        [ -t 0 ] && stty echo
        echo
        if [ -z "$one" ] && [ "${3:-}" = leer ]; then printf -v "$1" ''; return; fi
        [ ${#one} -ge 12 ] || { say "  Mindestens 12 Zeichen"; continue; }
        if weak_password "$one" "$DOMAIN" "${ADMIN:-}"; then say "  Zu leicht zu erraten. Wähle ein anderes, zum Beispiel vier zufällige Wörter"; continue; fi
        printf 'Wiederholen: '
        [ -t 0 ] && stty -echo
        readline two
        [ -t 0 ] && stty echo
        echo
        [ "$one" = "$two" ] && { printf -v "$1" '%s' "$one"; return; }
        say "  Die Passwörter sind nicht gleich"
    done
}

# ---------- Prüfungen der Eingaben ----------

ip_number() { local a b c d; IFS=. read -r a b c d <<< "$1"; echo $(((a << 24) + (b << 16) + (c << 8) + d)); }
is_ip() {
    local part
    [[ $1 =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    for part in ${1//./ }; do [ "$part" -le 255 ] || return 1; done
}
in_net() { # IPv4 $1 im Netz $2?
    local net=${2%/*} bits=${2#*/} mask
    [ "$net" != "$2" ] || bits=32
    is_ip "$net" || return 1
    mask=$((bits == 0 ? 0 : (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF))
    [ $(($(ip_number "$1") & mask)) = $(($(ip_number "$net") & mask)) ]
}
is_private() { in_net "$1" 10.0.0.0/8 || in_net "$1" 172.16.0.0/12 || in_net "$1" 192.168.0.0/16; }
ok_domain() {
    if is_ip "$1"; then say "  Bitte einen DNS-Namen angeben, keine IP. RustDesk verschlüsselt sonst nicht"; return 1; fi
    [[ ${#1} -le 253 && $1 =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$ ]] && return
    say "  Kein gültiger Name, Beispiel: rustdesk.example.ch (kleingeschrieben, ohne https://)"; return 1
}
local_ips() { ip -4 -o addr show scope global | awk '{sub("/.*", "", $4); print $4}'; }
ok_own_ip() {
    if ! is_ip "$1"; then say "  Keine gültige IPv4-Adresse"; return 1; fi
    grep -qxF "$1" <<< "$(local_ips)" && return
    say "  Diese Adresse hat der Server nicht. Vorhanden: $(local_ips | tr '\n' ' ')"; return 1
}
ok_proxy_ip() {
    if ! is_ip "$1"; then say "  Keine gültige IPv4-Adresse"; return 1; fi
    is_private "$1" && return
    say "  Der Proxy muss eine interne Adresse haben (10.x, 172.16-31.x, 192.168.x)"; return 1
}
port_free() { [ -z "$(ss -Hltn "sport = :$1")" ]; }
ok_port() {
    if ! [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] || [ "$1" -gt 65535 ]; then say "  Kein gültiger Port"; return 1; fi
    if [ "$1" = 21114 ]; then say "  21114 geht nicht, RustDesk entfernt diesen Port aus https-Adressen"; return 1; fi
    case $1 in 2111[5-9]) say "  Diesen Port benutzt der RustDesk-Server"; return 1 ;; esac
    [ "$1" = "$OWN_PORT" ] || port_free "$1" && return
    say "  Port $1 ist auf diesem Server schon belegt"; return 1
}
ok_nets() {
    local net bits
    [ -n "$1" ] || return 1
    for net in $1; do
        if [[ $net =~ ^[0-9a-fA-F:]*:[0-9a-fA-F:]*/([0-9]{1,3})$ ]] && [ "${BASH_REMATCH[1]}" -le 128 ]; then continue; fi
        bits=${net#*/}
        if [[ $net == */* && $bits =~ ^[0-9]{1,2}$ ]] && [ "$bits" -le 32 ] && is_ip "${net%/*}"; then
            [ "$bits" -ge 8 ] && is_private "${net%/*}" && continue
            say "  $net ist kein internes Netz. Das Control Panel lässt nur interne Netze direkt zu"; return 1
        fi
        say "  Kein gültiges Netz: $net. Beispiel: 192.168.1.0/24"; return 1
    done
}
ok_name() { [[ $1 =~ ^[A-Za-z0-9._-]{1,64}$ ]] || { say "  Erlaubt sind Buchstaben, Ziffern, Punkt, Strich"; return 1; }; }
ok_tz() { [[ $1 =~ ^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$ ]] && [ -f "/usr/share/zoneinfo/$1" ] || { say "  Unbekannte Zeitzone, Beispiel: Europe/Zurich"; return 1; }; }
ok_lang() { [ "$1" = de ] || [ "$1" = en ] || { say "  de oder en"; return 1; }; }

# ---------- Einstellungen, Pakete ----------

save_conf() {
    install -d -m 700 "$SETUP"
    local v
    {
        echo "# Von install.sh geschrieben. Merkt sich auch, was für die Deinstallation wichtig ist."
        for v in "${SAVED[@]}"; do printf "%s='%s'\n" "$v" "${!v//\'/}"; done
    } > "$CONF.neu"
    chmod 600 "$CONF.neu"
    mv -f "$CONF.neu" "$CONF"
}
load_conf() { # shellcheck source=/dev/null
    [ ! -f "$CONF" ] || . "$CONF"
}
list_packages() { dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | awk '$1 == "ii" {print $2}' | sort -u; }
apt_install() { # merkt sich, welche Pakete dadurch neu dazukommen
    local before
    before=$(list_packages)
    apt-get install -y -q "$@"
    install -d -m 700 "$SETUP"
    comm -13 <(echo "$before") <(list_packages) >> "$SETUP/pakete"
    sort -u -o "$SETUP/pakete" "$SETUP/pakete"
}
installed() { [ "$(dpkg-query -W -f '${db:Status-Abbrev}' "$1" 2>/dev/null | cut -c1-2)" = ii ]; }
set_env() { # Datei, Name, Wert
    if grep -q "^$2=" "$1"; then sed -i "s|^$2=.*|$2=$3|" "$1"; else printf '%s=%s\n' "$2" "$3" >> "$1"; fi
}
drop_env() { sed -i "/^$2=/d" "$1"; }
panel_compose() { (cd "$PANEL" && docker compose "$@"); }
server_compose() { (cd "$SERVER" && docker compose "$@"); }
healthy() {
    local i id
    for ((i = 0; i < 40; i++)); do
        id=$(panel_compose ps -q api)
        [ -n "$id" ] && [ "$(docker inspect -f '{{.State.Health.Status}}' "$id")" = healthy ] && return 0
        sleep 3
    done
    return 1
}

preflight() { # $1 = connect: Dort ist Docker schon da, die Version des Systems spielt keine Rolle
    [ "$(id -u)" = 0 ] || die "Bitte als root ausführen (zuerst: su)"
    # shellcheck source=/dev/null
    . /etc/os-release
    case "$ID ${VERSION_ID:-}" in
        "debian 13" | "ubuntu 24.04" | "ubuntu 26.04") ;;
        debian* | ubuntu*) [ "${1:-}" = connect ] || die "Nur für Debian 13, Ubuntu 24.04 LTS und Ubuntu 26.04 LTS, hier läuft $PRETTY_NAME" ;;
        *) die "Nur für Debian und Ubuntu, hier läuft ${PRETTY_NAME:-etwas anderes}" ;;
    esac
    case $(dpkg --print-architecture) in amd64 | arm64) ;; *) die "Nur für amd64 und arm64" ;; esac
    [ -d /run/systemd/system ] || die "systemd läuft hier nicht"
    [ "$(df -Pk /opt | awk 'NR == 2 {print $4}')" -gt 4000000 ] || die "Unter /opt sind weniger als 4 GB frei"
    [ "$(awk '/^MemTotal/ {print $2}' /proc/meminfo)" -gt 900000 ] || warn "Weniger als 1 GB RAM, der Bau des Images kann scheitern"
    case $(systemd-detect-virt -c 2>/dev/null || true) in
        lxc*) warn "Dies ist ein LXC-Container. Docker braucht darin die Option 'nesting', eine VM ist besser getrennt" ;;
    esac
}

# ---------- Fragen ----------

questions() { # $1 = restore: nur, was vom Server abhängt
    local ip net guess before=$PROXY_IP
    step "Einstellungen"
    say "Vorschläge stehen in eckigen Klammern, Enter übernimmt sie. Geändert wird erst nach der Zusammenfassung."
    OWN_PORT=
    [ -z "$(docker ps -q --filter label=com.docker.compose.project=rustdesk-control-panel 2>/dev/null)" ] || OWN_PORT=$HTTPS_PORT
    echo
    [ "${1:-}" = restore ] || ask DOMAIN "Domain für RustDesk und das Control Panel" "$DOMAIN" ok_domain
    guess=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}' | head -1)
    if [ -n "$BIND_IP" ] && grep -qxF "$BIND_IP" <<< "$(local_ips)"; then guess=$BIND_IP; fi
    ask BIND_IP "IP-Adresse dieses Servers" "${guess:-$(local_ips | head -1)}" ok_own_ip
    echo
    say "Der Reverse Proxy (z. B. Nginx Proxy Manager, Zoraxy) wird nicht installiert, nur vorbereitet."
    if yes_no "Steht ein Reverse Proxy davor?" "$([ -n "$DOMAIN" ] && [ -z "$PROXY_IP" ] && [ -n "$DONE$HTTPS_PORT" ] && echo n || echo j)"; then
        ask PROXY_IP "Interne IP-Adresse des Reverse Proxys" "$PROXY_IP" ok_proxy_ip
        guess=21443
        DIRECT=0
    else
        PROXY_IP=
        guess=443
    fi
    # Früherer Port nur, wenn sich am Proxy nichts Grundsätzliches ändert
    if [ -n "$HTTPS_PORT" ] && [ "${before:+1}" = "${PROXY_IP:+1}" ]; then guess=$HTTPS_PORT; fi
    ask HTTPS_PORT "Port des Control Panels auf diesem Server" "$guess" ok_port
    echo
    net=$(ip -4 route show scope link 2>/dev/null | awk -v ip="$BIND_IP" '$0 ~ "src " ip {print $1; exit}')
    say "Diese Netze dürfen SSH und das Control Panel direkt erreichen. Ohne eigene Angabe sind das alle"
    say "internen Netze, damit auch VPN funktioniert. Enger wäre nur dein LAN${net:+: $net}"
    ask ALLOWED_NETS "Erlaubte Netze, mit Leerzeichen getrennt" "${ALLOWED_NETS:-$PRIVATE_NETS}" ok_nets
    if [ -z "$PROXY_IP" ]; then
        echo
        say "hbbs und hbbr sind normalerweise nur über das Control Panel erreichbar (TLS). Clients müssen dafür"
        say "'WebSocket verwenden' eingeschaltet haben. Ältere Clients bräuchten die offenen Ports 21115-21117."
        if yes_no "Diese Ports für die erlaubten Netze zusätzlich öffnen? (weniger sicher)" "$([ "$DIRECT" = 1 ] && echo j || echo n)"; then DIRECT=1; else DIRECT=0; fi
    fi
    if [ "${1:-}" != restore ]; then
        echo
        weak_list
        ask ADMIN "Name des Administrators im Control Panel" admin ok_name
        ask_password ADMIN_PW "Passwort für $ADMIN (mindestens 12 Zeichen, bleibt unsichtbar)"
        echo
        ask_password BACKUP_PW "Passwort für die Backups der Verwaltung (leer = eines erzeugen)" leer
        BACKUP_GENERATED=
        if [ -z "$BACKUP_PW" ]; then
            BACKUP_PW=$(head -c 18 /dev/urandom | base64)
            BACKUP_GENERATED=1
        fi
        echo
        ask TZ_NAME "Zeitzone" "${TZ_NAME:-$(readlink /etc/localtime | sed -n 's|.*/zoneinfo/||p' | grep -v '^Etc/' || echo Europe/Zurich)}" ok_tz
        ask UI_LANG "Sprache der Oberfläche (de oder en)" "${UI_LANG:-de}" ok_lang
    fi
    if [ -f /etc/apt/apt.conf.d/20auto-upgrades ]; then
        AUTO_UPDATES=${AUTO_UPDATES:-0}
    elif yes_no "Sicherheitsupdates von Linux automatisch installieren?" j; then AUTO_UPDATES=1; else AUTO_UPDATES=0; fi

    step "Zusammenfassung"
    say "Domain:            $DOMAIN"
    say "Control Panel:     https://$BIND_IP:$HTTPS_PORT"
    say "Reverse Proxy:     ${PROXY_IP:-keiner}"
    say "Erlaubte Netze:    $ALLOWED_NETS"
    say "RustDesk-Ports:    $([ "$DIRECT" = 1 ] && echo '21115-21117 offen für die erlaubten Netze' || echo 'alle geschlossen, nur über das Control Panel')"
    say "Automatische Sicherheitsupdates: $([ "$AUTO_UPDATES" = 1 ] && echo ja || echo 'unverändert')"
    ip=$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '{print $1; exit}' || true)
    if [ -z "$ip" ]; then
        warn "$DOMAIN lässt sich noch nicht auflösen. Der DNS-Eintrag muss auf ${PROXY_IP:-$BIND_IP} zeigen."
    elif [ "$ip" != "${PROXY_IP:-$BIND_IP}" ] && [[ $ip != 127.* ]]; then
        warn "$DOMAIN zeigt hier auf $ip, erwartet wird intern ${PROXY_IP:-$BIND_IP}."
    fi
    echo
    yes_no "Stimmt alles? Dann wird installiert" j || die "Nichts geändert"
}

# ---------- Docker ----------

remove_docker_repos() { # jede vorhandene Docker-Quelle entfernen, alles andere in den Dateien bleibt
    local file keep
    install -d -m 700 "$SETUP/apt-alt"
    for file in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
        [ -f "$file" ] && grep -q 'download\.docker\.com' "$file" || continue
        cp -p "$file" "$SETUP/apt-alt/"
        case $file in
            *.sources) keep=$(awk 'BEGIN {RS = ""; ORS = "\n\n"} !/download\.docker\.com/' "$file") ;;
            *) keep=$(grep -v 'download\.docker\.com' "$file" || true) ;;
        esac
        if grep -qE '^[^#[:space:]]' <<< "$keep"; then
            printf '%s\n' "$keep" > "$file"
        elif [ "$file" = /etc/apt/sources.list ]; then
            printf '%s\n' "$keep" > "$file"
        else
            rm -f "$file"
        fi
        say "Alte Docker-Quelle entfernt: $file (Kopie in $SETUP/apt-alt)"
    done
    rm -f /etc/apt/keyrings/docker.asc /etc/apt/keyrings/docker.gpg
}

install_docker() {
    local pkg found=() other fpr
    step "Docker"
    if command -v snap >/dev/null && snap list docker >/dev/null 2>&1; then die "Docker ist als Snap installiert. Bitte zuerst selbst entfernen"; fi
    for pkg in docker.io docker-compose docker-compose-v2 docker-doc docker-buildx podman-docker containerd runc; do
        if installed "$pkg"; then found+=("$pkg"); fi
    done
    if [ ${#found[@]} -gt 0 ]; then
        warn "Diese Pakete vertragen sich nicht mit dem offiziellen Docker: ${found[*]}"
        say "Images, Container und Volumes unter /var/lib/docker bleiben erhalten, laufende Container halten kurz an."
        yes_no "Durch das offizielle Docker ersetzen?" n || die "Ohne das offizielle Docker geht es nicht weiter"
    fi
    remove_docker_repos
    apt-get update -q
    apt_install ca-certificates curl gpg git openssl openssh-client iproute2
    if [ ${#found[@]} -gt 0 ]; then apt-get remove -y -q "${found[@]}"; fi

    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL --proto '=https' --tlsv1.2 "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
    fpr=$(gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')
    if [ "$fpr" != "$DOCKER_FPR" ]; then
        rm -f /etc/apt/keyrings/docker.asc
        die "Der Schlüssel von Docker hat einen unerwarteten Fingerabdruck: ${fpr:-keiner}"
    fi
    chmod a+r /etc/apt/keyrings/docker.asc
    cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/$ID
Suites: $VERSION_CODENAME
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
    apt-get update -q
    if ! installed docker-ce; then
        [ -n "$DOCKER_BY_US" ] || DOCKER_BY_US=1
        if [ ! -e /etc/docker/daemon.json ] && [ ${#found[@]} = 0 ]; then
            install -d -m 755 /etc/docker
            # Container laufen bei Docker-Updates weiter, Logs wachsen nicht unbegrenzt
            printf '%s\n' '{' '  "live-restore": true,' '  "log-driver": "json-file",' \
                '  "log-opts": {"max-size": "10m", "max-file": "3"}' '}' > /etc/docker/daemon.json
            DAEMON_JSON_BY_US=1
        fi
        save_conf
    else
        say "Docker ist schon da und wird aktualisiert. Laufende Container können dabei kurz neu starten."
    fi
    apt_install "${DOCKER_PKGS[@]}"
    systemctl enable --now docker >/dev/null 2>&1
    docker info >/dev/null 2>&1 || die "Docker startet nicht: journalctl -u docker"
    [ "$(docker info -f '{{.FirewallBackend.Driver}}' 2>/dev/null)" != nftables ] ||
        die "Docker benutzt hier das nftables-Backend. Dort gibt es DOCKER-USER nicht, die Firewall-Regeln griffen nicht"
    other=$(docker ps -q | wc -l)
    say "$(docker --version), $(docker compose version). Andere laufende Container: $other"
}

# ---------- Firewall ----------

ssh_settings() { # Ubuntu startet sshd erst bei Bedarf, bis dahin fehlt der Ordner, den die Prüfung braucht
    command -v sshd >/dev/null || return 0
    install -d -m 755 /run/sshd
    sshd -T 2>/dev/null || true
}
foreign_firewall() { # gibt es schon Regeln, die nicht von ufw stammen?
    if systemctl is-active -q firewalld 2>/dev/null; then echo firewalld; return; fi
    command -v nft >/dev/null || return 0
    nft list ruleset 2>/dev/null | awk '
        /hook input/ {inside = 1; if (/policy drop/) hit = 1; next}
        inside && /}/ {inside = 0}
        inside && NF && !/ufw6?-/ {hit = 1}   # Reste eines ausgeschalteten ufw zählen nicht
        END {if (hit) print "eigene nftables- oder iptables-Regeln"}'
}
ufw_rule() { # Regel setzen und merken, damit die Deinstallation genau diese wieder entfernt
    # Ohne IPv6 im Kernel oder in ufw lehnt ufw solche Regeln ab, und es gibt auch nichts zu erlauben
    if [ "$1 $2" = "allow from" ] && [[ $3 == *:* ]] &&
        ! { [ -d /proc/sys/net/ipv6 ] && grep -qi '^IPV6=yes' /etc/default/ufw; }; then return; fi
    if grep -qxF "ufw $*" <<< "$(ufw show added 2>/dev/null)"; then return; fi
    ufw "$@" >/dev/null
    printf '%s\n' "$*" >> "$SETUP/ufw-regeln"
}
firewall() {
    local foreign port ports net peers peer fits listen line active
    step "Firewall"
    active=0
    if command -v ufw >/dev/null && grep -q '^Status: active' <<< "$(ufw status)"; then active=1; fi
    foreign=
    [ $active = 1 ] || foreign=$(foreign_firewall)
    if [ -n "$foreign" ]; then
        warn "Hier gibt es schon eine Firewall ($foreign). Sie bleibt unverändert, ufw wird nicht installiert."
        say "Die Ports des Control Panels schützt das Skript trotzdem über Docker."
    else
        apt_install ufw
        ports=$({ ssh_settings | awk '$1 == "port" {print $2}'
            systemctl show ssh.socket -p Listen --value 2>/dev/null | sed -n 's/.*:\([0-9]*\) (Stream)$/\1/p'   # Ubuntu
            ss -Hltnp | awk '/"sshd"/ {sub(/.*:/, "", $4); print $4}'; } | sort -un || true)
        # Lieber eine Regel zu viel, als sich auszusperren
        if [ -z "$ports" ] && installed openssh-server; then ports=22; fi
        for port in $ports; do
            for net in $ALLOWED_NETS; do
                ufw_rule allow from "$net" to any port "$port" proto tcp
            done
            # Wer gerade verbunden ist, darf sich nicht aussperren
            peers=$(ss -Htn state established "sport = :$port" | awk '{print $4}' | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//; s/^::ffff://; s/%.*//' | sort -u)
            for peer in $peers; do
                fits=0
                if is_ip "$peer"; then
                    for net in $ALLOWED_NETS; do [[ $net == *:* ]] || ! in_net "$peer" "$net" || fits=1; done
                fi
                [ $fits = 1 ] || { say "SSH bleibt auch offen für die laufende Verbindung von $peer"; ufw_rule allow from "$peer" to any port "$port" proto tcp; }
            done
        done
        if [ $active = 0 ]; then
            listen=$(ss -Hltunp | awk -v ssh=" ${ports//$'\n'/ } " '{
                addr = $5; port = addr; sub(/.*:/, "", port); sub(/:[0-9]+$/, "", addr)
                if (addr ~ /^(127\.|\[::1\])/ || index(ssh, " " port " ") || /docker-proxy/) next
                if ($1 == "udp" && (port == 68 || port == 546)) next
                who = "?"; if (match($0, /\(\("[^"]+/)) who = substr($0, RSTART + 3, RLENGTH - 3)
                print port "/" $1 " " who}' | sort -u)
            if [ -n "$listen" ]; then
                say "Auf diesem Server lauschen noch andere Dienste:"
                sed 's/^/  /' <<< "$listen"
                if yes_no "Sollen sie von überall erreichbar bleiben wie bisher?" j; then
                    while read -r line; do ufw_rule allow "${line%% *}"; done <<< "$listen"
                fi
            fi
            ufw default deny incoming >/dev/null
            ufw default allow outgoing >/dev/null
            [ -n "$ports" ] || say "Kein SSH-Server gefunden, es wird kein Port dafür geöffnet"
            ufw --force enable >/dev/null
            UFW_BY_US=1
            save_conf
        fi
        ufw status | sed 's/^/  /'
    fi
    # Regeln für die Ports, die Docker veröffentlicht. Läuft vor Docker, auch nach einem Neustart
    cat > "$FW_UNIT" <<EOF
[Unit]
Description=Firewall-Regeln für RustDesk und Control Panel (Docker)
Before=docker.service
After=ufw.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$SETUP/firewall.sh
ExecStop=$SETUP/firewall.sh --remove

[Install]
WantedBy=multi-user.target docker.service
EOF
    systemctl daemon-reload
    systemctl enable rustdesk-firewall.service >/dev/null 2>&1
}
apply_firewall() { "$SETUP/firewall.sh" && systemctl start rustdesk-firewall.service; }

auto_updates() {
    [ "$AUTO_UPDATES" = 1 ] && [ ! -f /etc/apt/apt.conf.d/20auto-upgrades ] || return 0
    step "Automatische Sicherheitsupdates"
    apt_install unattended-upgrades
    printf '%s\n' 'APT::Periodic::Update-Package-Lists "1";' 'APT::Periodic::Unattended-Upgrade "1";' > /etc/apt/apt.conf.d/20auto-upgrades
    AUTO_UPDATES_BY_US=1
    save_conf
    say "Eingeschaltet. Der Server startet dafür nie von selbst neu."
}

# ---------- GitHub ----------

git_ssh() { echo "ssh -i $KEYFILE -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$SETUP/known_hosts -o ConnectTimeout=15"; }
github_access() { # setzt URL. Öffentlich ohne Schlüssel, sonst mit einem Schlüssel, der nur lesen darf
    local tried='' answer
    step "Zugang zu GitHub"
    URL=${RCP_REPO_URL:-https://github.com/$REPO.git}      # RCP_REPO_URL: nur für Tests
    if answer=$(GIT_TERMINAL_PROMPT=0 git -c credential.helper= ls-remote -q "$URL" refs/heads/main 2>&1); then
        say "Das Repository ist ohne Anmeldung lesbar."
        return
    fi
    # Ein privates Repository fragt nach einer Anmeldung. Alles andere ist ein Problem mit dem Netz
    grep -qiE 'username|password|authentication|not found|terminal prompts' <<< "$answer" ||
        die "GitHub ist nicht erreichbar: $(head -n 1 <<< "$answer")"
    URL=ssh://git@ssh.github.com:443/$REPO.git
    install -d -m 700 "$SETUP"
    printf '%s\n' "$GITHUB_HOST_KEY" > "$SETUP/known_hosts"
    [ -f "$KEYFILE" ] || ssh-keygen -q -t ed25519 -N '' -C "rustdesk-$(hostname)" -f "$KEYFILE"
    chmod 600 "$KEYFILE"
    while ! GIT_SSH_COMMAND=$(git_ssh) git ls-remote -q "$URL" refs/heads/main >/dev/null 2>"$SETUP/fehler"; do
        say "Das Repository ist privat. Dieser Server braucht dafür einen eigenen Schlüssel, der nur lesen darf:"
        say "1. Öffne https://github.com/$REPO/settings/keys/new"
        say "2. Titel: $(hostname). Bei 'Key' diese Zeile einfügen:"
        echo
        cat "$KEYFILE.pub"
        echo
        say "3. 'Allow write access' NICHT ankreuzen, dann 'Add key'."
        [ -z "$tried" ] || { say "Es hat noch nicht geklappt. Antwort von GitHub:"; head -n 3 "$SETUP/fehler" | sed 's/^/   /'; }
        tried=1
        yes_no "Erledigt? Dann wird es nochmals versucht" j || die "Ohne Zugang zu GitHub geht es nicht weiter. Starte das Skript später einfach erneut"
    done
    rm -f "$SETUP/fehler"
    say "Zugang funktioniert."
}
keep_scripts() { # Skripte liegen ausserhalb des Control Panels, damit die Deinstallation immer geht
    install -m 700 "$PANEL/install.sh" "$SETUP/install.sh.neu" && mv -f "$SETUP/install.sh.neu" "$SETUP/install.sh"
    install -m 700 "$PANEL/firewall.sh" "$SETUP/firewall.sh.neu" && mv -f "$SETUP/firewall.sh.neu" "$SETUP/firewall.sh"
}
get_panel() {
    if [ -d "$PANEL/.git" ]; then
        say "$PANEL ist schon da"
    else
        rm -rf "$PANEL.neu"
        git clone -q --branch main --config core.fileMode=false --config core.sshCommand="$(git_ssh)" "$URL" "$PANEL.neu"
        mv "$PANEL.neu" "$PANEL"
    fi
    keep_scripts
}

# ---------- RustDesk-Server und Control Panel ----------

write_server_files() {
    install -d -m 755 "$SERVER"
    install -m 644 "$PANEL/rustdesk-server/compose.yml" "$PANEL/rustdesk-server/direct.yml" "$SERVER/"
    [ -f "$SERVER/.env" ] || : > "$SERVER/.env"
    chmod 600 "$SERVER/.env"
    set_env "$SERVER/.env" RELAY_HOST "$DOMAIN"
    set_env "$SERVER/.env" BIND_IP "$BIND_IP"
    if [ "$DIRECT" = 1 ]; then set_env "$SERVER/.env" COMPOSE_FILE compose.yml:direct.yml; else drop_env "$SERVER/.env" COMPOSE_FILE; fi
    install -d -o 10002 -g 10002 -m 700 "$SERVER/data"
}
start_server() {
    local i
    step "RustDesk-Server"
    write_server_files
    server_compose pull -q
    server_compose up -d hbbs          # legt beim ersten Start den Schlüssel an, hbbr liest ihn nur
    for ((i = 0; i < 30; i++)); do [ -s "$SERVER/data/id_ed25519.pub" ] && break; sleep 1; done
    [ -s "$SERVER/data/id_ed25519.pub" ] || { server_compose logs --tail 20; die "hbbs hat keinen Schlüssel erzeugt"; }
    chmod 600 "$SERVER/data/id_ed25519"
    server_compose up -d
    sleep 3
    for i in hbbs hbbr; do
        [ "$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$(server_compose ps -q $i)")" = "running 0" ] ||
            { server_compose logs --tail 20; die "$i läuft nicht"; }
    done
    say "hbbs und hbbr laufen. Öffentlicher Schlüssel: $(cat "$SERVER/data/id_ed25519.pub")"
}
configure_panel() {
    local env=$PANEL/.env
    "$PANEL/setup.sh" >/dev/null
    set_env "$env" API_HOST "$DOMAIN"
    set_env "$env" BIND_IP "$BIND_IP"
    set_env "$env" HTTPS_PORT "$HTTPS_PORT"
    set_env "$env" RUSTDESK_ID_WS hbbs:21118
    set_env "$env" RUSTDESK_RELAY_WS hbbr:21119
    set_env "$env" COMPOSE_FILE docker-compose.yml:rustdesk-net.yml
    set_env "$env" RUSTDESK_NETWORK rustdesk-server
    [ -z "$TZ_NAME" ] || set_env "$env" TZ "$TZ_NAME"
    [ -z "$UI_LANG" ] || set_env "$env" UI_LANGUAGE "$UI_LANG"
    printf "RUSTDESK_DIR='%s'\n" "$SERVER" > "$PANEL/service.conf"
    chmod 600 "$PANEL/service.conf" "$env"
}
start_panel() {
    step "Control Panel (Bau und Tests dauern einige Minuten)"
    panel_compose build --pull certs
    panel_compose up -d
    healthy || { panel_compose logs --tail 30; die "Das Control Panel startet nicht"; }
    say "Das Control Panel läuft"
}
panel_setup() { # Admin-Name, Passwort: Proxy und Schlüssel gleich eintragen
    local pw=$2 code
    while :; do
        code=0
        printf '%s\n%s\n%s\n%s\n' "$1" "$pw" "${PROXY_IP:--}" "$(cat "$SERVER/data/id_ed25519.pub")" |
            panel_compose exec -T api python -m app.cli setup || code=$?
        [ $code != 0 ] || break
        [ $code = 3 ] || die "Die Einrichtung des Control Panels hat nicht geklappt"
        ask_password pw "Anderes Passwort für $1 (mindestens 12 Zeichen)"   # nur, wenn die Liste vorhin nicht erreichbar war
    done
    panel_compose restart api
    healthy || die "Das Control Panel startet nicht mehr"
}
service() {
    (cd "$PANEL" && ./install-service.sh --refresh)
    printf 'ja\n' > "$PANEL/control/out/rustdesk-managed"
    (cd "$PANEL" && ./update.sh --check) || warn "Die Versionsprüfung hat nicht geklappt"
    "$PANEL/rustdesk-version.sh" || warn "Die Versionsprüfung des RustDesk-Servers hat nicht geklappt"
    "$PANEL/system-update.sh" --check || warn "Die Prüfung der Linux-Updates hat nicht geklappt"
}

finish() {
    local ca=$SETUP/control-panel-ca.crt
    panel_compose cp certs:/ca/ca.crt "$ca" >/dev/null 2>&1 || true
    DONE=1
    save_conf
    step "Fertig"
    say "Verwaltung:        https://${DOMAIN}$([ -n "$PROXY_IP" ] || [ "$HTTPS_PORT" = 443 ] || echo ":$HTTPS_PORT")/admin"
    say "RustDesk-Schlüssel: $(cat "$SERVER/data/id_ed25519.pub")"
    if [ -n "${BACKUP_GENERATED:-}" ]; then
        say "Backup-Passwort:   $BACKUP_PW"
        say "                   Notiere es jetzt ausserhalb des Servers. Ohne es ist kein Backup lesbar."
    fi
    echo
    say "Noch zu tun:"
    if [ -n "$PROXY_IP" ]; then
        say "- Reverse Proxy: Host $DOMAIN, Ziel https://$BIND_IP:$HTTPS_PORT, WebSocket ein, Host-Header unverändert,"
        say "  Zertifikat z. B. von Let's Encrypt. Prüfen unter /admin > Zugriff > Reverse Proxy."
        say "- DNS: $DOMAIN zeigt auf $PROXY_IP."
        if grep -qxF "$PROXY_IP" <<< "$(local_ips)"; then
            warn "Der Proxy läuft auf diesem Server. Das Control Panel sieht dann eventuell eine Docker-Adresse, die Prüfung zeigt welche."
        fi
    else
        say "- DNS: $DOMAIN zeigt auf $BIND_IP."
        say "- Zertifikat: unter /admin > Zugriff ein eigenes hochladen oder $ca auf jedem Client installieren."
    fi
    [ "$HTTPS_PORT" = 443 ] || [ -n "$PROXY_IP" ] || say "- Port $HTTPS_PORT statt 443: Clients brauchen zusätzlich die Option websocket-port."
    say "- 2FA für dein Konto einrichten, dann Clients nach /admin > Client einrichten."
    say "- Der Zugriff aus dem Internet ist aus, bis du ihn unter /admin > Zugriff einschaltest."
    echo
    say "Updates: /admin > Backup und Update. Entfernen: $SETUP/install.sh -uninstall"
    if grep -qx 'passwordauthentication yes' <<< "$(ssh_settings)"; then
        say "Tipp: SSH erlaubt Passwörter. Sicherer sind Schlüssel (PasswordAuthentication no). Das Skript ändert daran nichts."
    fi
    if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" != yes ]; then
        warn "Die Uhr ist nicht synchronisiert. 2FA-Codes brauchen die genaue Zeit (z. B. apt install systemd-timesyncd)."
    fi
}

# ---------- Backup und Wiederherstellung ----------

have_volume() { docker volume inspect "rustdesk-control-panel_$1" >/dev/null 2>&1; }
backup() { # setzt BACKUP_FILE. Hält die Dienste an, damit alle Daten zusammenpassen
    local v need free parts=()
    step "Komplettes Backup"
    [ -d "$PANEL" ] || [ -d "$SERVER" ] || die "Es gibt nichts zu sichern"
    STAGE=$(mktemp -d /root/.rustdesk-backup.XXXXXX)
    mkdir "$STAGE/volumes"
    [ ! -d "$PANEL" ] || panel_compose stop
    [ ! -d "$SERVER" ] || server_compose stop
    if [ -d "$PANEL" ]; then
        for v in "${VOLUMES[@]}"; do
            have_volume "$v" || continue
            tar --numeric-owner -cf "$STAGE/volumes/$v.tar" -C "$(docker volume inspect -f '{{.Mountpoint}}' "rustdesk-control-panel_$v")" .
        done
    fi
    for v in "$SETUP" "$SERVER" "$PANEL"; do [ ! -d "$v" ] || parts+=("${v#/}"); done
    need=$(du -skc "$STAGE" "${parts[@]/#//}" | awk 'END {print $1}')
    free=$(df -Pk /root | awk 'NR == 2 {print $4}')
    BACKUP_FILE=/root/rustdesk-backup-$(date +%Y-%m-%d-%H%M%S).tar.gz
    if [ "$free" -le $((need + 50000)) ] ||
        ! (umask 077 && tar --numeric-owner -czf "$BACKUP_FILE" -C "$STAGE" volumes -C / "${parts[@]}") ||
        ! tar -tzf "$BACKUP_FILE" >/dev/null; then
        rm -f "$BACKUP_FILE"
        [ ! -d "$SERVER" ] || server_compose start || true
        [ ! -d "$PANEL" ] || panel_compose start || true
        die "Das Backup ist fehlgeschlagen (genug Platz unter /root?). Nichts entfernt, alles läuft wieder"
    fi
    rm -rf "${STAGE:?}"
    STAGE=
    say "Gesichert: $BACKUP_FILE ($(du -h "$BACKUP_FILE" | cut -f1))"
    say "Nicht verschlüsselt, nur root kann es lesen. Es enthält Schlüssel und Passwörter: sicher aufbewahren."
}

restore() {
    local file=${1:-} v name bad
    preflight
    [ -f "$file" ] || die "Aufruf: bash install.sh -restore /root/rustdesk-backup-DATUM.tar.gz"
    bad=$(tar -tzf "$file" | grep -vE '^(volumes(/|/(data|ca|tls)\.tar)?|opt/rustdesk-(setup|server|control-panel)(/.*)?)$' || true)
    [ -z "$bad" ] || die "Das ist kein Backup dieses Skripts"
    ! grep -qE '(^|/)\.\.(/|$)' <<< "$(tar -tzf "$file")" || die "Das Backup enthält ungültige Pfade"
    [ ! -e "$PANEL" ] && [ ! -e "$SERVER" ] || die "Hier ist schon etwas installiert. Zuerst: $SETUP/install.sh -uninstall"
    STAGE=$(mktemp -d /opt/.rustdesk-restore.XXXXXX)
    tar --numeric-owner -xpzf "$file" -C "$STAGE"
    [ -d "$STAGE/opt/rustdesk-control-panel" ] && [ -d "$STAGE/opt/rustdesk-server" ] ||
        die "Dieses Backup enthält nur einen Teil. Es stammt von einem Stand, bei dem schon etwas entfernt war"
    # Was dieser Server selbst gemerkt hat (installierte Pakete), gilt weiter. Vom alten nur die Antworten
    load_conf
    local keep=("$DOCKER_BY_US" "$DAEMON_JSON_BY_US" "$UFW_BY_US" "$AUTO_UPDATES_BY_US")
    # shellcheck source=/dev/null
    . "$STAGE/opt/rustdesk-setup/install.conf"
    DOCKER_BY_US=${keep[0]} DAEMON_JSON_BY_US=${keep[1]} UFW_BY_US=${keep[2]} AUTO_UPDATES_BY_US=${keep[3]} DONE=
    questions restore
    save_conf
    for name in github_key github_key.pub known_hosts; do
        [ ! -f "$STAGE/opt/rustdesk-setup/$name" ] || cp -p "$STAGE/opt/rustdesk-setup/$name" "$SETUP/"
    done
    install_docker
    for v in "${VOLUMES[@]}"; do
        ! have_volume "$v" || die "Das Docker-Volume rustdesk-control-panel_$v gibt es schon. Nichts überschrieben"
    done
    mv "$STAGE/opt/rustdesk-server" "$SERVER"
    mv "$STAGE/opt/rustdesk-control-panel" "$PANEL"
    keep_scripts
    firewall
    apply_firewall
    auto_updates
    start_server
    configure_panel
    step "Daten zurückspielen"
    panel_compose build --pull certs
    panel_compose up --no-start
    for v in "${VOLUMES[@]}"; do
        [ ! -f "$STAGE/volumes/$v.tar" ] ||
            tar --numeric-owner -xpf "$STAGE/volumes/$v.tar" -C "$(docker volume inspect -f '{{.Mountpoint}}' "rustdesk-control-panel_$v")"
    done
    panel_compose up -d
    healthy || { panel_compose logs --tail 30; die "Das Control Panel startet nicht"; }
    panel_setup '' ''
    service
    finish
}

# ---------- Installieren ----------

install_all() {
    preflight
    load_conf
    if [ -n "$CONNECT_ONLY" ] || { [ -d "$PANEL" ] && [ ! -f "$CONF" ]; }; then
        die "In $PANEL ist schon ein Control Panel, das nicht von diesem Skript stammt. Mit GitHub verbinden: bash install.sh -connect"
    fi
    if [ "$DONE" = 1 ] && [ -d "$PANEL" ] && [ -d "$SERVER" ]; then
        die "Schon installiert. Aktualisieren: $SETUP/install.sh -update, entfernen: $SETUP/install.sh -uninstall"
    fi
    if [ ! -d "$SERVER" ] && [ -n "$(ss -Hltn 'sport >= :21115 and sport <= :21119')" ]; then
        die "Auf den Ports 21115-21119 läuft schon ein RustDesk-Server. Dieses Skript richtet eine neue Umgebung ein"
    fi
    for v in "${VOLUMES[@]}"; do
        if [ ! -d "$PANEL" ] && command -v docker >/dev/null && have_volume "$v"; then
            die "Es gibt noch Daten einer früheren Installation (Docker-Volume rustdesk-control-panel_$v). Nichts geändert"
        fi
    done
    say "RustDesk Control Panel: Einrichtung auf $PRETTY_NAME"
    questions
    DONE=
    save_conf
    install_docker
    github_access
    get_panel
    firewall
    apply_firewall
    auto_updates
    start_server
    configure_panel
    (umask 077 && printf '%s' "$BACKUP_PW" > "$PANEL/secrets/backup_password")
    start_panel
    panel_setup "$ADMIN" "$ADMIN_PW"
    service
    finish
}

refresh() { # ruft update.sh nach einem erfolgreichen Update auf
    load_conf
    keep_scripts
    [ -z "$CONNECT_ONLY" ] || return 0
    [ ! -f "$FW_UNIT" ] || "$SETUP/firewall.sh"
    [ -d "$SERVER" ] || return 0
    if ! cmp -s "$PANEL/rustdesk-server/compose.yml" "$SERVER/compose.yml" || ! cmp -s "$PANEL/rustdesk-server/direct.yml" "$SERVER/direct.yml"; then
        write_server_files
        server_compose up -d
        say "Compose-Dateien des RustDesk-Servers erneuert"
    fi
    "$PANEL/rustdesk-version.sh" || true
}

connect() { # Control Panel, das ohne git nach $PANEL kam, auf Updates von GitHub umstellen
    preflight connect
    [ -f "$PANEL/.env" ] && grep -q '^name: rustdesk-control-panel$' "$PANEL/docker-compose.yml" || die "In $PANEL ist kein Control Panel"
    [ ! -d "$PANEL/.git" ] || die "$PANEL ist schon mit GitHub verbunden"
    command -v docker >/dev/null || die "Docker fehlt"
    say "Das Control Panel in $PANEL holt seine Versionen danach direkt von GitHub. Einstellungen, Daten und"
    say "der RustDesk-Server bleiben unverändert, ebenso Docker und die Firewall."
    yes_no "Weiter?" j || die "Nichts geändert"
    apt-get update -q
    apt_install ca-certificates git openssh-client
    github_access
    load_conf
    CONNECT_ONLY=1
    save_conf
    tar -czf "$SETUP/programm-vor-github.tar.gz" -C "$PANEL" --exclude=./secrets --exclude=./control --exclude=./.env --exclude=./custom-cert .
    git -C "$PANEL" init -q -b main
    git -C "$PANEL" config core.fileMode false
    git -C "$PANEL" config core.sshCommand "$(git_ssh)"
    git -C "$PANEL" remote add origin "$URL"
    if ! git -C "$PANEL" fetch -q origin '+refs/heads/main:refs/remotes/origin/main'; then
        rm -rf "${PANEL:?}/.git"
        die "Das Repository liess sich nicht laden. Nichts geändert"
    fi
    git -C "$PANEL" reset -q --hard origin/main
    chown -R root:root "$PANEL/.git"
    keep_scripts
    (cd "$PANEL" && ./update.sh) || die "Das Update hat nicht geklappt, der bisherige Stand läuft weiter. Nochmals versuchen: $SETUP/install.sh -update. Altes Programm: $SETUP/programm-vor-github.tar.gz"
    step "Fertig"
    say "Neue Versionen gibt es jetzt unter /admin > Backup und Update."
}

# ---------- Deinstallieren ----------

remove_panel() {
    step "Control Panel entfernen"
    (cd "$PANEL" && ./install-service.sh --remove) || true
    panel_compose down -v --rmi local --remove-orphans
    docker image rm rustdesk-control-panel:local rustdesk-control-panel:vorher >/dev/null 2>&1 || true
    rm -rf "${PANEL:?}"
}
remove_server() {
    step "RustDesk-Server entfernen"
    server_compose down --rmi all --remove-orphans
    rm -rf "${SERVER:?}"
}
goes_too() { # was würde apt mit diesen Paketen zusammen entfernen, das nicht in der Datei $1 steht?
    local list=$1
    shift
    apt-get -s purge "$@" 2>/dev/null | awk '$1 == "Purg" || $1 == "Remv" {print $2}' | sort -u |
        comm -23 - "$list"
}
purge_packages() { # nur Pakete, die durch dieses Skript dazukamen und die sonst nichts braucht
    local list=$1 pkg wanted=() keep=()
    # Zertifikate bleiben: Ohne sie ginge apt mit https-Quellen nicht mehr
    while read -r pkg; do
        case $pkg in ca-certificates | openssl | openssl-provider-legacy | libssl3*) continue ;; esac
        if installed "$pkg"; then wanted+=("$pkg"); fi
    done < "$list"
    [ ${#wanted[@]} -gt 0 ] || return 0
    if [ -n "$(goes_too "$list" "${wanted[@]}")" ]; then   # langsam, deshalb nur wenn nötig einzeln
        for pkg in "${wanted[@]}"; do
            if [ -z "$(goes_too "$list" "$pkg")" ]; then keep+=("$pkg"); else say "Bleibt, weil etwas anderes es braucht: $pkg"; fi
        done
        wanted=("${keep[@]}")
    fi
    [ ${#wanted[@]} = 0 ] || apt-get purge -y -q "${wanted[@]}"
}
remove_docker() {
    step "Docker entfernen"
    systemctl disable --now docker.socket docker.service containerd.service >/dev/null 2>&1 || true
    local list=() pkg
    for pkg in "${DOCKER_PKGS[@]}" docker-ce-rootless-extras; do if installed "$pkg"; then list+=("$pkg"); fi; done
    [ ${#list[@]} = 0 ] || apt-get purge -y -q "${list[@]}"
    for pkg in /var/lib/docker /var/lib/containerd; do    # kann ein eigenes Laufwerk sein, dann nur leeren
        [ ! -d "$pkg" ] || find "$pkg" -mindepth 1 -delete
        rmdir "$pkg" 2>/dev/null || true
    done
    rmdir /opt/containerd/bin /opt/containerd/lib /opt/containerd 2>/dev/null || true
    rm -f /etc/apt/sources.list.d/docker.sources /etc/apt/keyrings/docker.asc
    [ "$DAEMON_JSON_BY_US" != 1 ] || rm -f /etc/docker/daemon.json
    rmdir /etc/docker 2>/dev/null || true
}
remove_rest() { # Firewall, Pakete und der Setup-Ordner
    local rule
    step "Aufräumen"
    if command -v ufw >/dev/null; then
        [ "$UFW_BY_US" != 1 ] || ufw --force disable >/dev/null
        if [ -f "$SETUP/ufw-regeln" ]; then
            # shellcheck disable=SC2086
            while read -r rule; do ufw --force delete $rule >/dev/null || true; done < "$SETUP/ufw-regeln"
        fi
    fi
    [ "$AUTO_UPDATES_BY_US" != 1 ] || rm -f /etc/apt/apt.conf.d/20auto-upgrades
    [ ! -f "$SETUP/pakete" ] || purge_packages "$SETUP/pakete"
    apt-get update -q || true
    rm -rf "${SETUP:?}"
}

uninstall() {
    local choice foreign='' word n
    [ "$(id -u)" = 0 ] || die "Bitte als root ausführen (zuerst: su)"
    load_conf
    [ -z "$CONNECT_ONLY" ] || die "Diese Installation wurde nicht mit install.sh aufgesetzt. Entfernen: siehe docs/einrichtung.md in $PANEL"
    [ -f "$CONF" ] || die "Hier gibt es keine Installation dieses Skripts"
    if command -v docker >/dev/null; then
        foreign=$( { docker ps -a --format '{{.Names}} {{.Label "com.docker.compose.project"}}' | awk '$2 != "rustdesk-control-panel" && $2 != "rustdesk-server" {print "Container " $1}'
            docker volume ls --format '{{.Name}}' | grep -v '^rustdesk-control-panel_' | sed 's/^/Volume /'; } || true)
    fi
    step "Deinstallieren"
    say "Vorher entsteht in jedem Fall ein komplettes Backup in /root, es bleibt liegen."
    say "  1) nur den RustDesk-Server (hbbs, hbbr)"
    say "  2) nur das Control Panel"
    say "  3) beides. Docker und die Firewall bleiben"
    say "  4) alles, auch Docker, Firewall-Regeln und die vom Skript installierten Pakete"
    while :; do
        printf 'Auswahl (1-4, leer = abbrechen): '
        readline choice
        case $choice in
            '') die "Nichts geändert" ;;
            1) [ -d "$SERVER" ] && break || say "  Der RustDesk-Server ist nicht installiert" ;;
            2) [ -d "$PANEL" ] && break || say "  Das Control Panel ist nicht installiert" ;;
            3) [ -d "$PANEL" ] || [ -d "$SERVER" ] && break || say "  Beides ist schon entfernt, es bleibt nur 4" ;;
            4)
                [ -z "$foreign" ] && break
                say "  Docker wird hier noch für anderes gebraucht:"
                sed 's/^/    /' <<< "$foreign"
                say "  Deshalb entfernt das Skript Docker nicht. Wähle 3 oder lösche diese Dinge zuerst selbst."
                ;;
        esac
    done
    case $choice in
        1) warn "Clients können sich danach nicht mehr verbinden. Das Control Panel läuft ohne RustDesk weiter." ;;
        2)
            warn "Ohne Control Panel erreicht niemand mehr den RustDesk-Server, denn er ist abgeschottet."
            say "Er bekommt deshalb die offenen Ports 21115-21117, erreichbar aus: $ALLOWED_NETS"
            say "Clients dürfen dann kein WebSocket benutzen, und $DOMAIN muss auf $BIND_IP zeigen."
            ;;
        4)
            [ "$DOCKER_BY_US" = 1 ] || warn "Docker war schon vor diesem Skript installiert und wird trotzdem entfernt."
            [ "$UFW_BY_US" != 1 ] || warn "Die Firewall (ufw) wird ausgeschaltet, sie kam mit diesem Skript."
            n=$(docker images -q 2>/dev/null | sort -u | wc -l || true)
            say "Gelöscht werden auch alle Docker-Images ($n) und der Build-Cache."
            ;;
    esac
    printf 'Zum Bestätigen LOESCHEN eintippen: '
    readline word
    [ "$word" = LOESCHEN ] || die "Nichts geändert"

    BACKUP_FILE=
    if [ -d "$PANEL" ] || [ -d "$SERVER" ]; then backup; fi
    case $choice in
        1)
            [ ! -d "$PANEL" ] || {
                set_env "$PANEL/.env" COMPOSE_FILE docker-compose.yml
                set_env "$PANEL/.env" RUSTDESK_ID_WS ''
                set_env "$PANEL/.env" RUSTDESK_RELAY_WS ''
                rm -f "$PANEL/control/out/rustdesk-managed"
                panel_compose up -d --force-recreate
            }
            remove_server
            [ ! -d "$PANEL" ] || healthy || warn "Das Control Panel ist noch nicht bereit"
            ;;
        2)
            remove_panel
            if [ -d "$SERVER" ]; then
                DIRECT=1
                set_env "$SERVER/.env" COMPOSE_FILE compose.yml:direct.yml
                save_conf
                "$SETUP/firewall.sh"
                server_compose up -d
            fi
            ;;
        *)
            [ ! -d "$PANEL" ] || remove_panel
            [ ! -d "$SERVER" ] || remove_server
            ;;
    esac
    DONE=
    save_conf
    if [ ! -d "$PANEL" ] && [ ! -d "$SERVER" ]; then
        systemctl disable --now rustdesk-firewall.service >/dev/null 2>&1 || true
        rm -f "$FW_UNIT"
        systemctl daemon-reload
    elif [ -f "$FW_UNIT" ]; then
        "$SETUP/firewall.sh"
    fi
    if [ "$choice" = 3 ]; then
        docker image rm python:slim >/dev/null 2>&1 || true
    fi
    if [ "$choice" = 4 ]; then
        remove_docker
        remove_rest
    fi
    step "Fertig"
    [ -z "$BACKUP_FILE" ] || say "Backup: $BACKUP_FILE. Wiederherstellen: bash install.sh -restore $BACKUP_FILE"
    if [ "$choice" = 4 ]; then
        say "Falls eingerichtet: Lösche den Schlüssel dieses Servers unter https://github.com/$REPO/settings/keys"
        say "Hebe install.sh und das Backup ausserhalb des Servers auf."
        say "Ein Neustart des Servers räumt die restlichen Netzwerkregeln von Docker weg."
    fi
}

main() {
    case ${1:-} in
        '') install_all ;;
        -uninstall | --uninstall) uninstall ;;
        -backup | --backup)
            [ "$(id -u)" = 0 ] || die "Bitte als root ausführen (zuerst: su)"
            load_conf
            [ -z "$CONNECT_ONLY" ] && [ -f "$CONF" ] || die "Nur für Installationen dieses Skripts. Sonst: /admin > Backup und Update"
            backup
            [ ! -d "$SERVER" ] || server_compose start
            [ ! -d "$PANEL" ] || panel_compose up -d
            ;;
        -restore | --restore) restore "${2:-}" ;;
        -update | --update) cd "$PANEL" && exec ./update.sh ;;
        -connect | --connect) connect ;;
        -refresh) refresh ;;
        *) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//' ;;
    esac
}
# Alles steht in Funktionen: So stört es nicht, wenn das Skript sich selbst ersetzt oder löscht
main "$@"
exit
