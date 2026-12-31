#!/bin/sh
# Holt die neuste Version von GitHub (sofern verbunden), das aktuelle Python-Image und die Pakete.
# Bei Problemen zurück zum vorherigen Stand, samt Datenbank.
# --check: nur nachsehen, ob es eine neue Version gibt. --neu COMMIT: zweiter Teil, ruft sich selbst auf.
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Bitte als root ausführen"; exit 1; }
umask 022
API=rustdesk-control-panel:local
KEPT=rustdesk-control-panel:vorher
BRANCH=main

commit() { git rev-parse --verify "$1^{commit}"; }
note_release() {     # für die Anzeige unter /admin
    [ -d .git ] && git rev-parse -q --verify "origin/$BRANCH" >/dev/null || return 0
    version=$(git show "origin/$BRANCH:app/hostjobs.py" | sed -n 's/^VERSION = "\([0-9.]*\)"$/\1/p')
    printf 'version=%s\ncommit=%s\nrunning=%s\ntime=%s\n' "$version" "$(commit "origin/$BRANCH")" \
        "$(commit HEAD)" "$(date +%s)" > control/out/release.neu
    mv -f control/out/release.neu control/out/release
}
fetch() {
    git fetch --quiet origin "+refs/heads/$BRANCH:refs/remotes/origin/$BRANCH" || {
        echo "GitHub ist nicht erreichbar oder der Deploy Key gilt nicht mehr. Nichts geändert."
        exit 1
    }
}

if [ "${1:-}" = --check ]; then
    [ -d .git ] || { echo "Dieser Ordner ist nicht mit GitHub verbunden: ./install.sh -connect"; exit 1; }
    fetch
    note_release
    echo "Installiert: $(commit HEAD), auf GitHub: $(commit "origin/$BRANCH")"
    exit 0
fi

OLD=
if [ "${1:-}" = --neu ]; then
    OLD=$(commit "$2")
elif [ -d .git ]; then
    fetch
    old=$(commit HEAD)
    new=$(commit "origin/$BRANCH")
    if [ "$old" != "$new" ]; then
        changed=$(git status --porcelain --untracked-files=no)
        [ -z "$changed" ] || {
            echo "Diese Programmdateien wurden auf dem Server geändert, ein Update würde sie überschreiben:"
            echo "$changed"
            echo "Nichts geändert. Eigene Werte gehören in .env. Zurücksetzen: git checkout -- ."
            exit 1
        }
        git merge-base --is-ancestor "$old" "$new" || {
            echo "Der Verlauf auf GitHub passt nicht zu diesem Stand. Aus Sicherheit nichts geändert."
            exit 1
        }
        echo "Neue Version: $(git log --oneline -1 "$new")"
        git reset --quiet --hard "$new"
        exec ./update.sh --neu "$old"       # ab hier läuft schon das neue Skript
    fi
    echo "Programm ist aktuell, erneuere Python-Image und Pakete"
fi

undo_code() {
    [ -z "$OLD" ] || { git reset --quiet --hard "$OLD"; note_release; }
}
# Endet das Skript unerwartet, darf kein halber Stand liegen bleiben
end() {
    code=$?
    [ $code = 0 ] || [ -n "${BUILT:-}" ] || { echo "Abgebrochen, der bisherige Stand läuft weiter"; undo_code; }
    docker image rm "$KEPT" >/dev/null 2>&1 || true
    exit $code
}
trap end EXIT

./setup.sh >/dev/null    # legt neue Ordner an, vorhandene Dateien bleiben unverändert
# Eigener Name für das alte Image: Ohne Namen löscht Docker es seit Version 29 schon beim Bauen
old_api=
if docker tag "$API" "$KEPT" 2>/dev/null; then old_api=$KEPT; fi

healthy() {
    i=0
    while [ $i -lt 24 ]; do
        id=$(docker compose ps -q api)
        [ -n "$id" ] && [ "$(docker inspect -f '{{.State.Health.Status}}' "$id")" = healthy ] && return 0
        i=$((i + 1))
        sleep 5
    done
    return 1
}
database() {         # Kopie der Datenbank anlegen (save) oder zurückholen (load)
    docker compose run --rm --no-deps -T backup python -c '
import pathlib, shutil, sys
data, kept = pathlib.Path("/data"), pathlib.Path("/data/vor-update")
src, dst = (data, kept) if sys.argv[1] == "save" else (kept, data)
if sys.argv[1] == "save":
    shutil.rmtree(kept, ignore_errors=True)
    kept.mkdir(mode=0o700)
elif not (kept / "panel.db").exists():
    raise SystemExit("Keine Kopie der Datenbank vorhanden")
for name in ("panel.db", "panel.db-wal", "panel.db-shm"):
    if sys.argv[1] == "load":
        (dst / name).unlink(missing_ok=True)
    if (src / name).exists():
        shutil.copy2(src / name, dst / name)
' "$1" </dev/null
}

docker compose build --pull --no-cache certs   # enthält die Tests; bei Fehler endet das Skript hier
BUILT=1
saved=
if docker compose stop api && database save; then
    saved=1
    if docker compose up -d --force-recreate --remove-orphans && healthy; then
        if [ -f control/out/enabled ] && ! ./install-service.sh --refresh; then
            echo "ACHTUNG: Der Dienst für Backup und Update liess sich nicht erneuern (Grund siehe oben)."
            echo "Bitte ausführen: ./install-service.sh"
        fi
        # Installationsskript, Firewall und Compose-Dateien von RustDesk gleich mit erneuern
        if [ -f /opt/rustdesk-setup/install.conf ]; then ./install.sh -refresh; fi
        note_release
        [ -f control/out/system ] || ./system-update.sh --check || true
        echo "Aktualisiert und gesund"
        exit 0
    fi
fi
echo "Neuer Stand ist nicht gesund, gehe zurück"
docker compose logs --tail 30 || true
docker compose stop api || true
[ -z "$saved" ] || database load || echo "Die Datenbank liess sich nicht zurückholen"
undo_code
[ -z "$old_api" ] || docker tag "$old_api" "$API"
docker compose up -d --force-recreate --no-build
healthy && echo "Vorheriger Stand läuft wieder"
exit 1
