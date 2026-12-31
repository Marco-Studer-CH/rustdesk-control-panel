#!/bin/sh
# Richtet den Dienst für vollständige Backups und den Update-Knopf ein (systemd).
# Entfernen: ./install-service.sh --remove
# --refresh (benutzt update.sh): Units erneuern, ohne etwas zu fragen
set -eu
cd "$(dirname "$0")"
DIR=$(pwd -P)
[ "$(id -u)" = 0 ] || { echo "Bitte als root ausführen"; exit 1; }

if [ "${1:-}" = --remove ]; then
    systemctl disable --now rustdesk-control-panel.path 2>/dev/null || true
    rm -f /etc/systemd/system/rustdesk-control-panel.path /etc/systemd/system/rustdesk-control-panel.service
    rm -f control/out/enabled
    systemctl daemon-reload
    echo "Dienst entfernt. Backups in control/out/backups und secrets/backup_password bleiben."
    exit 0
fi
case $DIR in *[!A-Za-z0-9/._-]*) echo "Der Pfad $DIR enthält Sonderzeichen, das geht hier nicht"; exit 1;; esac
[ -f .env ] || { echo "Bitte zuerst ./setup.sh ausführen und .env anpassen"; exit 1; }
./setup.sh >/dev/null                             # legt fehlende Ordner an, ändert sonst nichts
# Der Dienst läuft als root: Niemand sonst darf ändern, was er ausführt
bad=$(find . -path ./secrets -prune -o -path ./control/in -prune -o -path ./custom-cert -prune -o \
    ! -type l \( ! -user root -o -perm /022 \) -print -exec chown -h root {} + -exec chmod go-w {} +)
[ -z "$bad" ] || { echo "Diese Dateien durfte nicht nur root ändern, das ist jetzt behoben:"; echo "$bad"; }

if [ "${1:-}" != --refresh ]; then
old=$(sed -n "s/^RUSTDESK_DIR='\(.*\)'$/\1/p" service.conf 2>/dev/null || true)
printf 'Ordner des RustDesk-Servers [%s]: ' "${old:-/home/rustdesk}"
read -r RD
RD=${RD:-${old:-/home/rustdesk}}
case $RD in /*) ;; *) echo "Bitte den vollständigen Pfad angeben"; exit 1;; esac
case $RD in *[!A-Za-z0-9/._-]*) echo "Der Pfad enthält Sonderzeichen, das geht hier nicht"; exit 1;; esac
[ -d "$RD" ] || { echo "$RD gibt es nicht"; exit 1; }
[ -n "$(find "$RD" -name id_ed25519 -type f | head -1)" ] || {
    echo "In $RD liegt kein id_ed25519. Ist es der richtige Ordner?"; exit 1; }
umask 077
printf "RUSTDESK_DIR='%s'\n" "$RD" > service.conf

if [ -s secrets/backup_password ]; then
    printf 'Backup-Passwort (leer = bisheriges behalten): '
else
    printf 'Backup-Passwort, mindestens 12 Zeichen: '
fi
stty -echo 2>/dev/null || true
trap 'stty echo 2>/dev/null; echo; exit 1' INT TERM
PW2=
read -r PW; echo
if [ -n "$PW" ]; then
    printf 'Wiederholen: '; read -r PW2; echo
fi
stty echo 2>/dev/null || true
trap - INT TERM
if [ -n "$PW" ]; then
    [ "$PW" = "$PW2" ] || { echo "Die Passwörter sind nicht gleich"; exit 1; }
    [ ${#PW} -ge 12 ] || { echo "Das Passwort ist zu kurz"; exit 1; }
    printf '%s' "$PW" > secrets/backup_password
elif [ ! -s secrets/backup_password ]; then
    echo "Ohne Passwort gibt es kein Backup"; exit 1
fi
chown root:root secrets/backup_password && chmod 600 secrets/backup_password
fi

umask 022
# Eine Unit für alle Aufträge. Welche es gibt, weiss nur job-runner.sh.
cat > /etc/systemd/system/rustdesk-control-panel.service <<EOF
[Unit]
Description=RustDesk Control Panel: Aufträge ausführen
After=docker.service
StartLimitIntervalSec=0

[Service]
Type=oneshot
Environment=HOME=/root
ExecStart=$DIR/job-runner.sh
TimeoutStartSec=90min
EOF
cat > /etc/systemd/system/rustdesk-control-panel.path <<EOF
[Unit]
Description=RustDesk Control Panel: wartet auf Aufträge

[Path]
DirectoryNotEmpty=$DIR/control/in

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable rustdesk-control-panel.path
systemctl restart rustdesk-control-panel.path
printf 'ja\n' > control/out/enabled
chmod 644 control/out/enabled
[ "${1:-}" != --refresh ] || { echo "Dienst erneuert"; exit 0; }
echo "Fertig. Backup und Update sind unter /admin > Backup und Update aktiv."
echo "Notiere das Backup-Passwort an einem anderen Ort. Ohne es ist jedes Backup wertlos."
