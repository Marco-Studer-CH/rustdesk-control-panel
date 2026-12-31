#!/bin/sh
# Wird nur vom Dienst gestartet (install-service.sh). Der Container kann einen Auftrag auslösen.
# Mitgeben kann er nur Namen von Backups, und nur für restore und delete, dazu bei restore die Zeile
# «versionen». Was nicht genau wie ein Backup heisst und in control/out/backups liegt, wird ignoriert.
# Vor jedem Update entsteht ein vollständiges Backup. Gelingt es nicht, wird nichts aktualisiert.
# Achtung: «set -e» wirkt in den Funktionen unten nicht, weil ihr Ergebnis geprüft wird. Jeder Schritt,
# der gelingen muss, braucht deshalb sein eigenes «|| exit 1».
set -u
cd "$(dirname "$0")" || exit 1
JOB=${1:-}
if [ -z "$JOB" ]; then      # Aufruf durch systemd: alles abarbeiten, was da ist
    # Liegengebliebenes nie verspätet ausführen, Unbekanntes wegräumen
    find control/in -mindepth 1 -maxdepth 1 -mmin +60 -exec rm -rf -- {} +
    for job in check all system rustdesk update backup restore delete; do
        if [ -e "control/in/$job" ] || [ -L "control/in/$job" ]; then ./job-runner.sh "$job"; fi
    done
    find control/in -mindepth 1 -maxdepth 1 -mmin +1 ! -name check ! -name update ! -name rustdesk \
        ! -name system ! -name all ! -name backup ! -name restore ! -name delete -exec rm -rf -- {} +
    sleep 1                 # bremst, falls jemand Aufträge am Laufband ablegt
    exit 0
fi
case $JOB in check|update|rustdesk|system|all|backup|restore|delete) ;; *) echo "Unbekannter Auftrag"; exit 1;; esac
umask 022
TZ=$(sed -n 's/^TZ=//p' .env | tail -1)      # Namen in derselben Zeit wie die Anzeige
export TZ="${TZ:-Europe/Zurich}"
OUT=control/out
KEEP=14              # so viele Backups bleiben auf dem Server
say() { printf '%s\n' "$@" > "$OUT/$JOB.status.neu" && mv -f "$OUT/$JOB.status.neu" "$OUT/$JOB.status"; }

NAMES=
VERSIONS=            # restore: auch die Programme zurücksetzen
if [ "$JOB" = restore ] || [ "$JOB" = delete ]; then
    [ -f "control/in/$JOB" ] && [ ! -L "control/in/$JOB" ] &&
        ORDER=$(timeout 5 head -c 4000 "control/in/$JOB" | tr -d '\000') &&
        NAMES=$(printf '%s\n' "$ORDER" | grep -axE 'control-panel-[0-9-]{10,20}\.rcpbackup')
    if printf '%s\n' "${ORDER:-}" | grep -qaxF versionen; then VERSIONS=1; fi
fi
rm -rf -- "control/in/${JOB:?}"

trash() {            # gelöschte Backups bleiben 7 Tage, falls jemand die Verwaltung missbraucht
    mv -f -- "control/out/backups/${1:?}" control/papierkorb/ && touch -- "control/papierkorb/$1"
    [ ! -f "control/out/backups/$1.versionen" ] || mv -f -- "control/out/backups/$1.versionen" control/papierkorb/
}

versions() {         # was gerade läuft, liegt neben dem Backup. Unbekanntes fehlt
    printf 'panel=%s\n' "$(sed -n 's/^VERSION = "\([0-9.]*\)"$/\1/p' app/hostjobs.py)"
    [ ! -d .git ] || printf 'commit=%s\n' "$(git rev-parse --verify 'HEAD^{commit}')"
    if [ -f "$OUT/rustdesk-managed" ]; then
        id=$(cd /opt/rustdesk-server && docker compose ps -aq hbbs)
        image=$([ -z "$id" ] || docker inspect -f '{{.Image}}' "$id")
        [ -z "$image" ] || {
            printf 'rustdesk=%s\n' "$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$image")"
            printf 'digest=%s\n' "$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$image" |
                sed -n 's/^rustdesk\/rustdesk-server@\(sha256:[0-9a-f]\{64\}\)$/\1/p' | head -1)"
        }
    fi
    printf 'system=%s\n' "$(./system-update.sh --name)"
}

backup() (
    umask 077
    [ -f service.conf ] || { echo "service.conf fehlt, bitte ausführen: ./install-service.sh"; exit 1; }
    . ./service.conf                 # RUSTDESK_DIR, gehört root
    TMP=$(mktemp -d) || exit 1
    trap 'rm -rf "${TMP:?}"' EXIT
    [ -d "$RUSTDESK_DIR" ] || { echo "$RUSTDESK_DIR gibt es nicht"; exit 1; }
    [ -n "$(find "$RUSTDESK_DIR" -name id_ed25519 -type f | head -1)" ] || {
        echo "In $RUSTDESK_DIR fehlt id_ed25519, das Backup wäre unvollständig"; exit 1; }
    code=0                           # 1 heisst: Eine Datei änderte sich beim Lesen, das ist normal
    tar -czf "$TMP/rustdesk.tar.gz" -C "$(dirname "$RUSTDESK_DIR")" "$(basename "$RUSTDESK_DIR")" || code=$?
    [ $code -le 1 ] && gzip -t "$TMP/rustdesk.tar.gz" || { echo "$RUSTDESK_DIR liess sich nicht packen"; exit 1; }
    size=$(stat -c %s "$TMP/rustdesk.tar.gz")
    [ "$size" -lt 104857600 ] || { echo "$RUSTDESK_DIR ist gepackt grösser als 100 MB"; exit 1; }
    BACKUP_PASSWORD=$(cat secrets/backup_password) || exit 1
    export BACKUP_PASSWORD
    docker compose run --rm --no-deps -T -e BACKUP_PASSWORD backup < "$TMP/rustdesk.tar.gz" > "$TMP/fertig" || {
        echo "Das Backup liess sich nicht erstellen"; exit 1; }
    [ -s "$TMP/fertig" ] || { echo "Das Backup ist leer"; exit 1; }
    versions > "$TMP/versionen"
    name=control-panel-$(date +%Y-%m-%d-%H%M%S).rcpbackup
    # Die Versionen zuerst: Sobald das Backup sichtbar ist, ist es vollständig
    install -o root -g 10001 -m 640 "$TMP/versionen" "control/out/backups/$name.versionen" &&
        install -o root -g 10001 -m 640 "$TMP/fertig" "control/out/backups/$name.neu" &&
        mv "control/out/backups/$name.neu" "control/out/backups/$name" || {
        rm -f -- "control/out/backups/$name.neu" "control/out/backups/$name.versionen"
        echo "Das Backup liess sich nicht speichern"; exit 1; }
    # shellcheck disable=SC2010  # die Namen legt dieses Skript selbst fest
    ls -1 control/out/backups | grep '^control-panel-.*\.rcpbackup$' | sort -r | tail -n +$((KEEP + 1)) |
        while read -r old; do trash "$old"; done
    echo "Gesichert: $name"
)
backup_first() {     # vor jedem Update. Bei «Alles aktualisieren» genügt eines am Anfang
    [ -z "${RCP_SAVED:-}" ] || return 0
    echo "Sichere zuerst den jetzigen Stand"
    backup || { echo "Ohne dieses Backup wird nichts aktualisiert"; return 1; }
}

all() {              # nacheinander, das Control Panel zuletzt. Jeder Teil hat eigenen Status und eigene Ausgabe
    (flock 9 && backup_first) 9> "$OUT/lock" || return 1
    export RCP_SAVED=1
    failed=0
    for part in system rustdesk update; do
        case $part in
            system) name="Linux";;
            rustdesk) name="RustDesk-Server"; [ -f "$OUT/rustdesk-managed" ] || continue;;
            update) name="Control Panel";;
        esac
        begun=$(date +%s)
        code=0; ./job-runner.sh "$part" || code=1
        ran=$(sed -n 's/^started=\([0-9][0-9]*\)$/\1/p' "$OUT/$part.status" 2>/dev/null)
        if [ "${ran:-0}" -lt "$begun" ]; then echo "$name: übersprungen, lief gerade eben schon"
        elif [ $code = 0 ]; then echo "$name: erfolgreich"
        else echo "$name: fehlgeschlagen, siehe Ausgabe dort"; failed=1; fi
    done
    return $failed
}
if [ "$JOB" = all ]; then            # vor der Sperre, denn die Teile nehmen sie selbst
    start=$(date +%s)
    last=$(sed -n 's/^started=\([0-9][0-9]*\)$/\1/p' "$OUT/all.status" 2>/dev/null)
    [ $((start - ${last:-0})) -ge 300 ] || { echo "Letzter Lauf vor weniger als 300 Sekunden, Auftrag verworfen"; sleep 1; exit 0; }
    say state=running "started=$start"
    if all > "$OUT/all.log" 2>&1; then state=ok; else state=failed; fi
    say "state=$state" "started=$start" "finished=$(date +%s)"
    [ "$state" = ok ]
    exit
fi
exec 9> "$OUT/lock" && flock 9      # immer nur ein Auftrag
case $JOB in update|rustdesk|system|backup) PAUSE=300;; restore) PAUSE=60;; check) PAUSE=30;; *) PAUSE=0;; esac
start=$(date +%s)
last=$(sed -n 's/^started=\([0-9][0-9]*\)$/\1/p' "$OUT/$JOB.status" 2>/dev/null)
if [ $((start - ${last:-0})) -lt $PAUSE ]; then   # Schutz vor Dauerauslösung
    echo "Letzter Lauf vor weniger als $PAUSE Sekunden, Auftrag verworfen"
    sleep 1
    exit 0
fi

delete() (
    [ -n "$NAMES" ] || { echo "Kein gültiges Backup angegeben"; exit 1; }
    for name in $NAMES; do
        [ -f "control/out/backups/$name" ] && trash "$name" && echo "Gelöscht: $name"
    done
    true
)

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

to_commit() (        # Programm auf diesen Stand bringen: bauen, testen, bei Problemen zurück (update.sh)
    umask 022        # sonst könnte der Container die Dateien nicht lesen
    from=$(git rev-parse --verify 'HEAD^{commit}') || exit 1
    [ "$from" != "$1" ] || exit 0
    git reset --quiet --hard "$1" && ./update.sh --neu "$from"
)

restore() (
    umask 077
    name=$(printf '%s\n' "$NAMES" | head -1)
    [ -n "$name" ] && [ -f "control/out/backups/$name" ] || { echo "Dieses Backup gibt es nicht"; exit 1; }
    TMP=$(mktemp -d) || exit 1
    trap 'rm -rf "${TMP:?}"' EXIT
    cp "control/out/backups/$name" "$TMP/gewuenscht" || exit 1
    commit=; digest=; now=
    if [ -n "$VERSIONS" ]; then      # erst alles prüfen, dann etwas ändern
        file=control/out/backups/$name.versionen
        [ -f "$file" ] || { echo "Zu diesem Backup sind keine Versionen bekannt. Nichts geändert"; exit 1; }
        commit=$(sed -n 's/^commit=\([0-9a-f]\{40\}\)$/\1/p' "$file")
        digest=$(sed -n 's/^digest=\(sha256:[0-9a-f]\{64\}\)$/\1/p' "$file")
        if [ -n "$commit" ]; then
            now=$(git rev-parse --verify 'HEAD^{commit}') && git merge-base --is-ancestor "$commit" origin/main || {
                echo "Die damalige Version gehört nicht zum Verlauf auf GitHub. Nichts geändert"; exit 1; }
            [ -z "$(git status --porcelain --untracked-files=no)" ] || {
                echo "Programmdateien wurden auf dem Server geändert. Nichts geändert"; exit 1; }
        fi
        if [ -n "$digest" ] && [ -f "$OUT/rustdesk-managed" ]; then
            docker pull --quiet "rustdesk/rustdesk-server@$digest" || {
                echo "Das damalige Image des RustDesk-Servers gibt es nicht mehr. Nichts geändert"; exit 1; }
        else digest=; fi
    fi
    echo "Sichere zuerst den jetzigen Stand"
    backup || { echo "Ohne diese Sicherung wird nichts zurückgespielt"; exit 1; }
    cp "$(ls -1 control/out/backups/control-panel-*.rcpbackup | sort | tail -1)" "$TMP/vorher" || exit 1
    BACKUP_PASSWORD=$(cat secrets/backup_password) || exit 1
    export BACKUP_PASSWORD
    if [ -n "$commit" ]; then
        echo "Setze das Control Panel auf die damalige Version"
        to_commit "$commit" || { echo "Die damalige Version startet nicht. Daten nicht zurückgespielt"; exit 1; }
    fi
    echo "Spiele $name zurück"
    ./restore.sh --nur-panel "$TMP/gewuenscht" || {
        [ -z "$commit" ] || to_commit "$now"
        echo "Hast du das Backup-Passwort seither geändert? Dann auf dem Server: ./restore.sh DATEI"; exit 1; }
    healthy || {
        echo "Dieser Stand startet nicht, gehe zurück"
        docker compose logs --tail 30 api
        [ -z "$commit" ] || to_commit "$now"
        ./restore.sh --nur-panel "$TMP/vorher" && healthy && echo "Der vorherige Stand läuft wieder"
        exit 1
    }
    echo "Zurückgespielt und gesund"
    if [ -n "$digest" ]; then
        echo "Setze den RustDesk-Server auf die damalige Version"
        rustdesk "$digest" || { echo "Das Control Panel ist zurückgesetzt, der RustDesk-Server nicht"; exit 1; }
    fi
)

rustdesk() (         # nur, wenn install.sh den RustDesk-Server eingerichtet hat. Mit Prüfsumme: genau dieses Image
    [ -f "$OUT/rustdesk-managed" ] || { echo "Der RustDesk-Server wurde nicht mit install.sh eingerichtet"; exit 1; }
    cd /opt/rustdesk-server || exit 1
    REPO=rustdesk/rustdesk-server
    IMAGE=$REPO:latest
    KEPT=$REPO:vorher     # ohne eigenen Namen wäre das alte Image gleich weg
    old=
    if docker tag "$IMAGE" "$KEPT" 2>/dev/null; then old=$KEPT; fi
    trap 'docker image rm "$KEPT" >/dev/null 2>&1 || true' EXIT
    running() {      # beide laufen und starten nicht dauernd neu
        sleep 10
        for name in hbbs hbbr; do
            id=$(docker compose ps -q "$name")
            [ -n "$id" ] && [ "$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$id")" = "running 0" ] || return 1
        done
    }
    if [ -n "${1:-}" ]; then
        docker pull --quiet "$REPO@$1" && docker tag "$REPO@$1" "$IMAGE"
    else
        docker compose pull --quiet
    fi || { echo "Das Image liess sich nicht herunterladen. Nichts geändert"; exit 1; }
    if docker compose up -d --remove-orphans --pull never && running; then
        docker compose logs --tail 3
        echo "RustDesk-Server läuft, Version $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$IMAGE")"
        exit 0
    fi
    docker compose logs --tail 20
    echo "Der neue Stand läuft nicht, gehe zurück"
    [ -z "$old" ] || docker tag "$old" "$IMAGE"
    docker compose up -d --force-recreate --pull never
    exit 1
)

find control/papierkorb -name 'control-panel-*.rcpbackup*' -type f -mtime +7 -delete
say state=running "started=$start"
case $JOB in
    check)
        code=0
        [ ! -d .git ] || ./update.sh --check || code=1
        ./rustdesk-version.sh || code=1
        ./system-update.sh --check || code=1
        [ $code = 0 ];;
    system) backup_first && ./system-update.sh;;
    update) backup_first && ./update.sh;;
    rustdesk) backup_first && rustdesk; code=$?; ./rustdesk-version.sh || true; [ $code = 0 ];;
    backup) backup;;
    restore) restore; code=$?; ./rustdesk-version.sh || true; [ $code = 0 ];;
    delete) delete;;
esac > "$OUT/$JOB.log" 2>&1 && state=ok || state=failed
say "state=$state" "started=$start" "finished=$(date +%s)"
[ "$state" = ok ]
