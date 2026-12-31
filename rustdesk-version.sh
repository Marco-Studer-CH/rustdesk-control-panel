#!/bin/sh
# Welche Version von hbbs und hbbr läuft, und welche ist die neuste? Ergebnis für die Anzeige unter
# /admin. Beides steht im offiziellen Image selbst (Label), verglichen wird die Prüfsumme des Images:
# Versionsnummern allein taugen nicht, auf Docker Hub liegen auch Tags, die nie als latest erschienen.
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
cd "$(dirname "$0")"
[ -f control/out/rustdesk-managed ] || exit 0     # nur, wenn install.sh den Server eingerichtet hat
IMAGE=rustdesk/rustdesk-server
LABEL='{{index .Config.Labels "org.opencontainers.image.version"}}'

image=$(docker inspect -f '{{.Image}}' "$(cd /opt/rustdesk-server && docker compose ps -aq hbbs)") || {
    echo "Der RustDesk-Server läuft nicht"
    exit 1
}
installed=$(docker image inspect -f "$LABEL" "$image")
digests=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$image")

# Eine Zeile: Prüfsumme, dann die Version je Architektur
found=$(timeout 60 docker buildx imagetools inspect "$IMAGE:latest" \
    --format "{{.Manifest.Digest}}{{range .Image}} $LABEL{{end}}") || found=
digest=${found%% *}
latest=$(printf '%s\n' "$found" | cut -s -d' ' -f2)
new=
if [ -n "$digest" ]; then
    new=1
    if printf '%s\n' "$digests" | grep -qxF "$IMAGE@$digest"; then new=0; fi
fi
printf 'installed=%s\nlatest=%s\nnew=%s\ntime=%s\n' "$installed" "$latest" "$new" "$(date +%s)" > control/out/rustdesk.neu
mv -f control/out/rustdesk.neu control/out/rustdesk
[ -n "$digest" ] || { echo "Docker Hub ist nicht erreichbar, die neuste Version des RustDesk-Servers ist unbekannt"; exit 1; }
echo "RustDesk-Server installiert: ${installed:-unbekannt}, auf Docker Hub: ${latest:-unbekannt}"
