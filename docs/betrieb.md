# Betrieb

[Zurück zur Übersicht](../README.md)

## Zugriff ausserhalb des lokalen Netzwerks (optional)

Standard ist aus. Voraussetzung ist ein Reverse Proxy, der unter `/admin` eingetragen ist. Dann unter Zugriff
die **App-Verbindung** von aussen erlauben. Von aussen gilt:

- `/admin` ist gesperrt, bis du es unter Zugriff eigens freigibst.
- Verbinden nur mit gültiger Anmeldung, geprüft bei jedem Verbindungsaufbau.
- Neue Geräte müssen sich einmal anmelden, erst dann dürfen sie sich registrieren.
- Relay-Sitzungen nur, wenn sie vorher über das Control Panel vermittelt wurden.
- Admin-Konten nur mit 2FA. Für alle anderen ist 2FA empfohlen, jeder richtet es unter `/konto` selbst ein. Diese Seite ist
  von aussen gesperrt, bis du sie unter Zugriff freigibst. Ohne 2FA schützt nur
  das Passwort. Falsche Versuche sind pro Adresse, pro Konto und insgesamt begrenzt, getrennt vom internen Netz.

authentik ist dafür nicht nötig. Leite im Router **nur** 443 auf den Reverse Proxy weiter, nie 21115-21119: hbbs und
hbbr kennen diese Regeln nicht. 2FA-Gerät verloren: mit einem Wiederherstellungscode unter `/konto` anmelden oder den Admin fragen, beim letzten Admin mit
`docker compose exec api python -m app.cli admin NAME`.

Alles, was von aussen nicht freigegeben ist, antwortet mit «nicht gefunden». Unter Zugriff gibt es drei Schalter:
App-Verbindung (RustDesk-Clients), Konto-Seite (`/konto`, auch bei Aufruf der blossen Domain) und Admin-Seite (`/admin`, nur für
Admins mit 2FA). Jeder gilt für sich, nur die Admin-Seite schaltet die Konto-Seite mit ein. Die Admin-Seite über VPN zu erreichen ist sicherer.

## Domain wechseln

Unter `/admin` > Zugriff > Domain. Alte und neue Domain gelten gleichzeitig, bis du die alte entfernst; die Tabelle zeigt, wie
viele Geräte noch über welche kommen. Vorher DNS und Reverse Proxy für die neue Domain einrichten, bei einem
RustDesk-Server ohne `install.sh` auch `hbbs -r` in dessen Compose-Datei anpassen. Ohne Reverse Proxy braucht es ein hochgeladenes Zertifikat, das beide Namen enthält.
`API_HOST` in `.env` bleibt unverändert. Ausgesperrt? Zurück zur Domain aus `.env`:

    docker compose exec api python -m app.cli domain-reset && docker compose restart api

## Zertifikat abgelaufen

Die Verwaltung warnt 14 Tage vorher beim Zertifikat des Reverse Proxys und 21 Tage vorher beim eigenen, auf der Übersicht, unter Zugriff und
per E-Mail, wenn der Versand eingerichtet ist. Beim Proxy geht das nur, wenn er mit einzelner IP-Adresse eingetragen ist, nicht als Netz.

- **Hochgeladenes Zertifikat:** Ab der nächsten Verbindung nimmt das Control Panel automatisch wieder das der internen CA. Der Browser warnt dann, lässt aber eine
  Ausnahme zu. Danach unter Zugriff ein neues Zertifikat hochladen.
- **Zertifikat auf dem Reverse Proxy:** dort erneuern. Bis dahin kommst du mit einer Ausnahme im Browser hinein.
- **Proxy ganz ausgefallen:** Auf deinem Computer in der hosts-Datei den Namen auf den Server zeigen lassen, zum Beispiel
  `192.168.1.10 rustdesk.example.ch`, und `https://rustdesk.example.ch:21443/admin` öffnen. Den Eintrag danach wieder entfernen.
- **Der Browser bietet keine Ausnahme an:** Er hat noch eine HSTS-Frist gespeichert, zum Beispiel aus Version 1.0.4 oder 1.0.5 oder vom
  Proxy. Nimm einen Browser, in dem du die Seite noch nie geöffnet hast. Jeder Besuch mit gültigem Zertifikat ersetzt die alte Frist.

Schalte HSTS im Reverse Proxy für diese Domain **nicht** ein (Nginx Proxy Manager setzt dort zwei Jahre). Die Prüfung unter Zugriff >
Reverse Proxy meldet das. Verhindern kann es das Control Panel nicht: Der Browser bekommt dann beide Werte, und der des Proxys kann ihn aussperren. RustDesk-Clients brauchen in der Regel ein gültiges Zertifikat, für sie zählt also das Erneuern.

## Gruppen und Rechte

Benutzer sehen eigene Geräte und die ihrer Gruppen. Gemeinsame Adressbücher gibst du für Gruppen oder einzelne Benutzer
frei, bei mehreren Rechten gilt das höchste. Ohne «Rechte erzwingen» ist das nur eine Anzeige. Mit dieser
Einstellung prüft das Gateway bei jeder Verbindung Anmeldung und Recht, auch intern. Das gilt nur für WebSocket: Wer im LAN
21115-21119 direkt erreicht, umgeht es. Dagegen hilft es, [RustDesk abzuschotten](einrichtung.md#5-rustdesk-abschotten-erst-wenn-alle-clients-websocket-nutzen), `install.sh` macht das von selbst. «Seiten wechseln» geht dann nur, wenn auch das andere
Gerät angemeldet und berechtigt ist.

## Aktualisieren

Unter `/admin` > Backup und Update gibt es Knöpfe für das Control Panel, den RustDesk-Server und die Linux-Pakete. «Alles aktualisieren»
macht alle drei nacheinander, das Control Panel zuletzt.

- **Control Panel:** holt den Zweig `main` von GitHub, das aktuelle `python:slim` und die aktuellen Python-Pakete, führt die Tests aus und
  startet neu. Scheitert etwas, gehen Programm, Image und Datenbank auf den vorherigen Stand zurück. `install.sh`, die
  Firewall-Regeln und die Compose-Dateien des RustDesk-Servers werden mit erneuert.
- **RustDesk-Server:** holt das neuste offizielle Image. Schlüssel und Daten bleiben.
- **Linux:** aktualisiert alle Pakete des Servers mit apt. Es wird nichts entfernt, geänderte Einstellungen bleiben, die Version des
  Betriebssystems bleibt, und der Server startet nie von selbst neu.

Von Hand auf dem Server:

    cd /opt/rustdesk-control-panel && ./update.sh
    docker compose logs -f

`requirements.txt` nennt nur Mindestversionen und sperrt neue Hauptversionen. Die Pakete sind bewusst nicht per Hash fixiert:
aktueller, aber mit mehr Vertrauen in PyPI und Docker Hub.

## Dienst für Backup und Update

    ./install-service.sh            # entfernen: ./install-service.sh --remove

Fragt nach dem Ordner des RustDesk-Servers und einem Backup-Passwort und legt eine systemd-Unit an, die für alle Aufträge
gilt. Neue Versionen des Control Panels ändern sie nicht. Die Knöpfe unter `/admin`
und der Zeitplan hinterlegen eine Datei in `control/in/`, und der Dienst startet `job-runner.sh`. Der Container kann einen
Auftrag nur auslösen, Update und Backup höchstens alle 5 Minuten. Mitgeben kann er nur Namen vorhandener Backups zum
Löschen oder Wiederherstellen, dazu den Wunsch, auch die damaligen Versionen einzusetzen.

## Backup und Wiederherstellung

Das vollständige Backup enthält Datenbank, Schlüssel, `.env`-Werte, `custom-cert/` und den Ordner des RustDesk-Servers.
Verschlüsselt wird mit AES-256-GCM und dem Backup-Passwort (scrypt) in einem kurzlebigen Container ohne Netzwerk. Das
Passwort liegt nur für root lesbar in `secrets/backup_password`. Die letzten 14 Dateien bleiben in `control/out/backups/`,
herunterladen, löschen, wiederherstellen oder per E-Mail schicken lassen geht unter `/admin`. Anmeldungen und die interne CA sind nicht enthalten.

Vor jedem Update über `/admin` entsteht automatisch ein vollständiges Backup, bei «Alles aktualisieren» eines am Anfang. Gelingt
es nicht, wird nichts aktualisiert. Neben jedem Backup steht, welche Versionen liefen (`*.versionen`).

Wiederherstellen unter `/admin` sichert zuerst den jetzigen Stand und setzt dann die Daten des Control Panels zurück. Auf Wunsch
gehen auch die Programme auf die Versionen von damals zurück: das Control Panel auf den Stand aus dem Git-Verlauf, mit aktuellem
Python und aktuellen Paketen, der RustDesk-Server auf genau das damalige Image, solange Docker Hub es anbietet. Linux bleibt
unverändert, weil sich Linux-Pakete nicht zuverlässig zurücksetzen lassen ([Debian dazu](https://wiki.debian.org/SystemDowngrade)). Dafür brauchst du einen Snapshot der VM.
Der Ordner des RustDesk-Servers bleibt, wie er ist. Startet der alte Stand nicht, geht es automatisch zurück. Gelöschte Backups bleiben 7 Tage in
`control/papierkorb/`, wo nur root hinkommt. Backups von einem anderen Ort:

    ./restore.sh control-panel-DATUM.rcpbackup

Auf einem neuen Server vorher `setup.sh` ausführen und `.env` anpassen. Der bisherige Stand wird aufgehoben
(`*.vor-DATUM`), die gesicherten Einstellungen liegen danach in `.env.aus-backup`, der RustDesk-Ordner in
`rustdesk-aus-backup-DATUM/`. Ihn setzt du selbst ein.

## E-Mail

Unter `/admin` > E-Mail: Gmail mit App-Passwort, Microsoft 365 mit registrierter App (OAuth), oder jeder SMTP-Server mit
STARTTLS oder TLS. Unverschlüsselt geht nicht. Eigene CA des Mailservers: `custom-cert/mail-ca.pem`.

## Entwicklung

    pip install -r requirements.txt pytest && python -m pytest tests
    python tests/check_client.py    # vergleicht API-Pfade und Protokollfelder mit dem aktuellen Quellcode des RustDesk-Clients

Texte stehen auf Deutsch im Code, Englisch in `app/en.json`. Ein Test schlägt fehl, wenn eine Übersetzung fehlt.
