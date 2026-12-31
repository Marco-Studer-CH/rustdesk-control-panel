#!/bin/sh
# Spielt ein Backup aus /admin zurück: ./restore.sh DATEI
# --nur-panel (benutzt der Dienst): Ordner des RustDesk-Servers nicht auspacken
set -eu
[ "$(id -u)" = 0 ] || { echo "Bitte als root ausführen"; exit 1; }
ONLY=
[ "${1:-}" != --nur-panel ] || { ONLY=1; shift; }
[ $# = 1 ] && [ -f "$1" ] || { echo "Aufruf: ./restore.sh DATEI.rcpbackup"; exit 1; }
FILE=$(realpath "$1")
cd "$(dirname "$0")"
[ -f .env ] && [ -s secrets/data_key ] || { echo "Bitte zuerst ./setup.sh ausführen und .env anpassen"; exit 1; }
umask 077
if [ -z "${BACKUP_PASSWORD:-}" ]; then
    printf 'Backup-Passwort: '
    trap 'stty echo 2>/dev/null; echo; exit 1' INT TERM
    stty -echo 2>/dev/null || true
    read -r BACKUP_PASSWORD
    stty echo 2>/dev/null || true
    trap - INT TERM
    echo
fi
export BACKUP_PASSWORD
docker image inspect rustdesk-control-panel:local >/dev/null 2>&1 || docker compose build certs
TMP=$(mktemp -d)
trap 'rm -rf "${TMP:?}"' EXIT
docker compose stop api
if ! docker compose run --rm --no-deps -T -e BACKUP_PASSWORD backup python -m app.backup restore < "$FILE" > "$TMP/teile.tar"; then
    echo "Nichts zurückgespielt, starte den bisherigen Stand"
    docker compose up -d
    exit 1
fi
mkdir "$TMP/teile"
tar --no-same-owner -xf "$TMP/teile.tar" -C "$TMP/teile"
stamp=$(date +%Y%m%d-%H%M%S)
for name in data_key oidc_client_secret; do
    cp -p "secrets/$name" "secrets/$name.vor-$stamp"
    install -o 10001 -g 10001 -m 400 "$TMP/teile/secrets/$name" "secrets/$name.neu"
    mv -f "secrets/$name.neu" "secrets/$name"
done
for f in "$TMP"/teile/custom-cert/*; do
    [ -f "$f" ] || continue
    [ -e "custom-cert/$(basename "$f")" ] || install -o 10001 -g 10001 -m 400 "$f" custom-cert/
done
install -m 600 "$TMP/teile/.env" .env.aus-backup
RD=
if [ -z "$ONLY" ] && [ -f "$TMP/teile/rustdesk.tar.gz" ]; then
    RD=rustdesk-aus-backup-$stamp
    mkdir "$RD"
    tar -xzf "$TMP/teile/rustdesk.tar.gz" -C "$RD"
fi
docker compose up -d --force-recreate
echo "Zurückgespielt. Alle Benutzer müssen sich neu anmelden."
echo "Die gesicherten Einstellungen liegen in .env.aus-backup. Aktiv bleibt deine .env, damit auf"
echo "einem neuen Server nicht die alte IP eingetragen wird. Unterschiede: diff .env .env.aus-backup"
if [ -n "$RD" ]; then
    echo
    echo "Der Ordner des RustDesk-Servers liegt in $(pwd)/$RD und wurde NICHT eingespielt."
    echo "Brauchst du ihn: RustDesk anhalten, Ordner ersetzen, RustDesk starten. Danach den Ordner"
    echo "hier löschen, er enthält den privaten Schlüssel."
fi
