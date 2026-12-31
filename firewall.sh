#!/bin/bash
# Firewall für die Ports, die Docker veröffentlicht. ufw greift dort nicht, Docker leitet sie vorher um.
# Deshalb Regeln in der Kette DOCKER-USER, wie es die Docker-Anleitung vorsieht. Betroffen sind nur die
# eigenen Ports auf der eigenen Adresse, andere Container bleiben unberührt.
# Aufruf durch rustdesk-firewall.service, Werte aus install.conf. --remove nimmt die Regeln zurück.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
CHAIN=RUSTDESK-PANEL
ipt() { iptables -w 10 "$@"; }

if [ "${1:-}" = --remove ]; then
    while ipt -D DOCKER-USER -j $CHAIN 2>/dev/null; do :; done
    ipt -F $CHAIN 2>/dev/null || true
    ipt -X $CHAIN 2>/dev/null || true
    exit 0
fi

# shellcheck source=/dev/null
. "$(dirname "$(readlink -f "$0")")/install.conf"
[[ $BIND_IP =~ ^[0-9.]+$ ]]

# Läuft vor Docker: Die Kette gibt es dann schon, wenn der erste Container startet
ipt -N DOCKER-USER 2>/dev/null || true
ipt -N $CHAIN 2>/dev/null || true
allow() { # Protokoll, Port, Quellen...
    local proto=$1 port=$2 src
    shift 2
    # Nach dem Umleiten steht im Paket die Container-Adresse, conntrack kennt die ursprüngliche
    local match=(-p "$proto" -m conntrack --ctorigdst "$BIND_IP" --ctorigdstport "$port" --ctdir ORIGINAL)
    for src in "$@"; do
        case $src in *:*) continue ;; esac # veröffentlicht wird nur auf IPv4
        RULES+=("$(printf '%s ' -A $CHAIN -s "$src" "${match[@]}" -j RETURN)")
    done
    RULES+=("$(printf '%s ' -A $CHAIN "${match[@]}" -j DROP)")
}
RULES=()
read -ra nets <<< "$ALLOWED_NETS"
if [ -d /opt/rustdesk-control-panel ]; then
    panel=("${nets[@]}")
    [ -z "${PROXY_IP:-}" ] || panel+=("$PROXY_IP")
    allow tcp "$HTTPS_PORT" "${panel[@]}"
fi
if [ "${DIRECT:-0}" = 1 ]; then
    for port in 21115 21116 21117; do allow tcp $port "${nets[@]}"; done
    allow udp 21116 "${nets[@]}"
fi
# In einem Zug ersetzen: iptables-restore wendet alles oder nichts an
{
    echo '*filter'
    echo ":$CHAIN - [0:0]"
    [ ${#RULES[@]} = 0 ] || printf '%s\n' "${RULES[@]}"
    echo COMMIT
} | iptables-restore -w 10 --noflush
ipt -C DOCKER-USER -j $CHAIN 2>/dev/null || ipt -I DOCKER-USER -j $CHAIN
