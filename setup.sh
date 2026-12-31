#!/bin/sh
# Erstellt .env und die Secrets. Vorhandene Dateien bleiben unverändert.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Bitte als root ausführen (Secrets gehören UID 10001)"; exit 1; }
umask 077
[ -f .env ] || cp .env.example .env
mkdir -p secrets custom-cert control/in control/out
[ -s secrets/data_key ] || openssl rand -base64 32 | tr '+/' '-_' > secrets/data_key
[ -f secrets/oidc_client_secret ] || : > secrets/oidc_client_secret
chown 10001:10001 secrets/data_key secrets/oidc_client_secret custom-cert
chmod 400 secrets/data_key secrets/oidc_client_secret
chmod 711 secrets
chown 10001:10001 control/in && chmod 700 control/in   # nur hier darf der Container schreiben
chown root:root control control/out && chmod 755 control control/out
mkdir -p control/out/backups && chown root:10001 control/out/backups && chmod 750 control/out/backups
mkdir -p control/papierkorb && chown root:root control/papierkorb && chmod 700 control/papierkorb
chmod 755 custom-cert app app/templates app/static
echo "Fertig. Jetzt .env anpassen. secrets/data_key sichern: ohne ihn sind Adressbücher verloren."
