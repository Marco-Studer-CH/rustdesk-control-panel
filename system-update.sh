#!/bin/sh
# Aktualisiert die Linux-Pakete des Servers (Debian, Ubuntu). --check: nur nachsehen, was offen ist.
# --name: Name und Version des Systems.
# Entfernt nie ein Paket, behält geänderte Einstellungen, startet den Server nie von selbst neu und
# wechselt nie auf eine neue Version des Betriebssystems.
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none NEEDRESTART_MODE=a
cd "$(dirname "$0")"
system_name() (
    # shellcheck source=/dev/null
    . /etc/os-release
    # Debian nennt in os-release nur die Hauptversion
    if [ "$ID" = debian ]; then echo "$NAME $(cat /etc/debian_version)"; else echo "$PRETTY_NAME"; fi
)
if [ "${1:-}" = --name ]; then system_name; exit 0; fi
[ "$(id -u)" = 0 ] || { echo "Bitte als root ausführen"; exit 1; }
command -v apt-get >/dev/null || { echo "Linux-Updates gehen nur mit apt (Debian, Ubuntu)"; exit 0; }

upgrade() {          # neue Pakete ja (z. B. Kernel), entfernen nein. Wartet, falls apt gerade läuft
    apt-get -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef \
        -o Dpkg::Options::=--force-confold --with-new-pkgs "$@" upgrade
}
kernel_kind() {      # 6.12.57+deb13-cloud-amd64: cloud-amd64, 6.8.0-45-generic: generic
    printf '%s\n' "$1" | sed -E 's/^[^-]*-//; s/^[0-9][0-9.]*-//'
}
reboot_needed() {
    [ ! -e /run/reboot-required ] || return 0
    running=$(uname -r)
    newest=$(for file in /boot/vmlinuz-*; do
        [ -e "$file" ] || continue
        file=${file#/boot/vmlinuz-}
        [ "$(kernel_kind "$file")" != "$(kernel_kind "$running")" ] || printf '%s\n' "$file"
    done | sort -V | tail -1)
    [ -n "$newest" ] && [ "$newest" != "$running" ]
}
note() {             # für die Anzeige unter /admin
    plan=$(upgrade -s)
    pending=$(printf '%s\n' "$plan" | grep -c '^Inst ' || true)
    security=$(printf '%s\n' "$plan" | grep -cE '^Inst .*(Debian-Security|-security)' || true)
    all=$(apt-get -s dist-upgrade | grep -c '^Inst ' || true)
    if reboot_needed; then reboot=1; else reboot=0; fi
    system=$(system_name)
    printf 'system=%s\npending=%s\nsecurity=%s\nheld=%s\nreboot=%s\ntime=%s\n' "$system" "$pending" "$security" \
        "$((all > pending ? all - pending : 0))" "$reboot" "$(date +%s)" > control/out/system.neu
    mv -f control/out/system.neu control/out/system
    echo "Offene Linux-Updates: $pending, davon Sicherheitsupdates: $security"
    [ $reboot = 0 ] || echo "Der Server muss neu gestartet werden, damit alle Updates wirken"
}

i=0
until apt-get -q -o APT::Update::Error-Mode=any update; do     # apt kann gerade anderweitig beschäftigt sein
    i=$((i + 1))
    [ $i -lt 4 ] || { echo "Die Paketlisten liessen sich nicht laden. Nichts geändert"; exit 1; }
    sleep 15
done
if [ "${1:-}" != --check ]; then
    upgrade -y -q || { echo "Das Linux-Update ist fehlgeschlagen"; note || true; exit 1; }
fi
note
