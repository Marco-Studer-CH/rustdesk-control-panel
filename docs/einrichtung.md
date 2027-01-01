# Einrichtung von Hand

[Zurück zur Übersicht](../README.md)

Nur nötig, wenn du `install.sh` nicht benutzt, zum Beispiel neben einem bestehenden RustDesk-Server. Voraussetzung sind git und Docker mit Compose.

## 1. Vorbereiten

Alle Befehle laufen als root (`su`), der Inhalt dieses Repositorys liegt in `/opt/rustdesk-control-panel`.

    git clone https://github.com/Marco-Studer-CH/rustdesk-control-panel.git /opt/rustdesk-control-panel
    cd /opt/rustdesk-control-panel && ./setup.sh && nano .env
    ss -ltnp | grep ':443 '    # muss leer sein

`API_HOST` ist ein interner DNS-Name, der direkt auf diesen Server zeigt (keine IP). Bei einer IP baut RustDesk WebSocket-Verbindungen unverschlüsselt auf.

## 2. authentik

Provider vom Typ OAuth2/OpenID anlegen:

- Client-Typ: Confidential
- Redirect URI (Strict): `https://<API_HOST>/api/oidc/callback`
- Signing Key: einen Schlüssel wählen (ohne ihn wird die Anmeldung abgelehnt)
- Scopes: openid, profile, email

Dann in `.env` `OIDC_ISSUER` (`https://<authentik>/application/o/<slug>/`), `OIDC_CLIENT_ID` und die Gruppen
setzen, das Client Secret in `secrets/oidc_client_secret` schreiben:

    sh -c 'umask 077; cat > secrets/oidc_client_secret'   # einfügen, Enter, Strg+D

Ohne `OIDC_USER_GROUP` darf sich jeder anmelden, den authentik für die Anwendung zulässt.
Hat authentik ein Zertifikat einer eigenen CA: Datei in `custom-cert/` legen und `OIDC_CA_FILE=/custom/<datei>`.

## 3. Starten

    docker compose up -d --build
    docker compose exec api python -m app.cli admin notfall     # Notfallkonto, fragt nach Passwort
    docker compose cp certs:/ca/ca.crt ./control-panel-ca.crt

**Einfacher mit einem öffentlichen Zertifikat** (z. B. Let's Encrypt aus Zoraxy oder Nginx Proxy Manager): unter
`/admin` > Zugriff > Zertifikat hochladen, als ZIP oder PEM-Dateien. Es gilt sofort und ohne Neustart, liegt verschlüsselt in
der Datenbank, und die Clients brauchen keine CA. Nach jeder Erneuerung neu hochladen. Läuft es ab, gilt wieder
die interne CA ([was dann zu tun ist](betrieb.md#zertifikat-abgelaufen)).

Sonst mit der internen CA: Fingerabdruck prüfen (`openssl x509 -in control-panel-ca.crt -noout -fingerprint -sha256`) und die CA auf jedem
Client als vertrauenswürdige Stammzertifizierungsstelle installieren. Sie kann nur für `API_HOST` gelten.

Im Client **nie** `allow-insecure-tls-fallback` einschalten.

## 4. Clients einrichten

Einmalig unter `/admin` > Client einrichten den öffentlichen Schlüssel eintragen (Inhalt von `data/id_ed25519.pub`).
Danach pro Gerät, ohne Kommandozeile:

1. Die angezeigte Zeile kopieren, in RustDesk unter Einstellungen > Netzwerk > ID/Relay-Server über das Import-Symbol
   einfügen und speichern. Auf dem Handy stattdessen den QR-Code scannen.
2. **WebSocket verwenden** einschalten. RustDesk warnt, der freie Server unterstütze das nicht. Mit dem Control Panel geht es.
3. Unter Konto anmelden.

Wer angemeldet ist, **braucht** WebSocket. Sonst verlangt RustDesk einen Schlüsseltausch, den der freie hbbs nicht
kennt (`Failed to secure tcp: deadline has elapsed`).

Port 443 ist wichtig: Bei jedem anderen Port braucht jeder Client zusätzlich `websocket-port` (ab 1.5.1).
hbbs muss mit `-r <API_HOST>` laufen, damit auch das Relay über denselben Namen geht.

### Wie das mit dem freien hbbs funktioniert

Der freie hbbs lehnt Geräteanmeldungen über WebSocket ab. Das Control Panel nimmt sie über TLS an und übersetzt sie auf dem
Server: Anmeldung per UDP an 21116, Online-Status per TCP an 21115, der Rest an 21118 und 21119. Die Bildübertragung
bleibt zwischen den Geräten Ende-zu-Ende verschlüsselt, das Control Panel kann sie nicht lesen. hbbs sieht für diese Geräte die
IP des Control Panels. Den Schutz der Geräte-IDs übernimmt deshalb das Control Panel (gleiche uuid nötig, neuer Schlüssel nur von
der bisherigen IP). Nach einer Neuinstallation eines Geräts hilft `/admin` > Geräte > Bearbeiten > «Gerät entfernen».

### Hinter einem Reverse Proxy

Der Proxy spricht das Control Panel per **https** an, WebSocket muss eingeschaltet sein, der Host-Header bleibt `API_HOST`. HSTS dort ausgeschaltet lassen.
Ziel ist `https://<Container-IP>:8443` (Proxy auf demselben Docker-Host) oder `https://<BIND_IP>:<HTTPS_PORT>`.
Stabiler als die Container-IP, die sich ändern kann, ist `https://control-panel:8443` mit `proxy-net.yml` (siehe `.env`).
Belegt der Proxy auf diesem Server 443, dann `HTTPS_PORT=21443` setzen. Die IP des Proxys unter `/admin` > Zugriff >
Reverse Proxy eintragen und dort die Verbindung prüfen lassen. Der DNS-Name zeigt dann auf den Proxy. Geräte ohne WebSocket erreichen RustDesk so nicht mehr.

## 5. RustDesk abschotten (erst wenn alle Clients WebSocket nutzen)

Danach braucht im LAN niemand mehr 21115-21119. Das Control Panel selbst muss 21115/tcp, 21116/udp, 21118/tcp und 21119/tcp
weiter erreichen.

- **RustDesk mit `network_mode: host`:** diese Ports aus dem LAN per Firewall sperren, aus dem Docker-Netz des Control Panels erlauben.
- **RustDesk im eigenen Docker-Netz:** in `.env` Variante B aktivieren (Netzname: `docker network ls`), dann in der
  RustDesk-Compose-Datei die `ports:` entfernen.

Die Strecke zwischen Control Panel und RustDesk ist unverschlüsselt, verlässt den Server aber nicht. Mit WebSocket laufen
alle Sitzungen über das Relay.

## 6. Updates von GitHub

Kam das Control Panel ohne git auf den Server, etwa aus einem ZIP-Archiv, verbindet es dieser Befehl einmalig mit GitHub. `.env`,
Schlüssel, Daten, Docker, Firewall und der RustDesk-Server bleiben unverändert:

    bash install.sh -connect

## Entfernen

    ./install-service.sh --remove      # nur falls installiert
    docker compose down -v --rmi all   # löscht auch alle Daten
