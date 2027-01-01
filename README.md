# RustDesk Control Panel

[English](README.en.md) · [Einrichtung von Hand](docs/einrichtung.md) · [Betrieb](docs/betrieb.md) · [Sicherheit](docs/sicherheit.md) · [Änderungen](CHANGELOG.md)

**Die Komplettlösung für einen eigenen RustDesk-Server.** Ein Skript richtet auf einem leeren Server alles ein, was es dafür braucht:
Docker, Firewall, den offiziellen RustDesk-Server und eine Webverwaltung mit Konten, Geräten, Adressbüchern und Rechten.
Ausgelegt ist das Ganze für den Betrieb hinter einer Firewall und einem Reverse Proxy.

- **Einfach:** Das Skript fragt die nötigen Angaben ab und erledigt den Rest. Updates und Backups laufen danach über die Weboberfläche.
- **Sicher:** RustDesk ist standardmässig nur über einen einzigen, verschlüsselten Port erreichbar, der RustDesk-Server selbst ist
  abgeschottet. Der Zugriff von aussen ist ausgeschaltet, bis du ihn freigibst.
- **Kontrolliert:** Beim freien RustDesk-Server genügen Adresse und Schlüssel, um ihn zu benutzen. Hier brauchen Verbindungen von aussen
  immer ein Konto. Mit der Einstellung «Rechte erzwingen» gilt das auch im internen Netz, und jeder erreicht nur die Geräte, für die er
  berechtigt ist.
- **Kostenlos und Open Source:** lizenziert unter der AGPL-3.0, ohne Abo und ohne Einschränkung bei Geräten oder Benutzern.

> Eigenständiges Projekt für RustDesk-Server. Intern nach OWASP ASVS 5.0 geprüft, keine unabhängige Prüfung und keine
> Zertifizierung. Was geprüft wurde, steht unter [Sicherheit](docs/sicherheit.md). **Zugriff aus dem Internet auf eigenes Risiko.**

![Geräteliste mit laufender Sitzung in der Verwaltung](docs/bilder/geraete.png)

<details>
<summary>Weitere Bilder</summary>

**Mein Konto:** Benutzer verwalten ihre Geräte und Anmeldungen selbst.

![Konto-Seite mit eigenen Geräten](docs/bilder/konto.png)

**Backup:** Zeitplan, Herunterladen und Wiederherstellen

![Backups mit Versionen und Zeitplan](docs/bilder/backup.png)

</details>

Alle Bilder zeigen erfundene Testdaten.

## Funktionen

- **Konten:** Passwort, 2FA und Wiederherstellungscodes, optional Anmeldung über OIDC (authentik)
- **Mein Konto:** Benutzer geben eigene Geräte frei, entfernen sie, weisen sie ihren Gruppen zu und trennen eigene Sitzungen
- **Geräte:** Liste mit Freigabe, Besitzer, Gruppen und Rechten
- **Adressbücher:** persönlich und gemeinsam, mit Rechten für Gruppen oder einzelne Benutzer
- **Sitzungen und Protokoll:** laufende Sitzungen sehen und trennen, Suche, Export als CSV
- **Zugriff von aussen:** App-Verbindung, Konto-Seite und Admin-Seite einzeln freigeben, alles ist zuerst aus
- **Backups:** verschlüsselt, nach Zeitplan und vor jedem Update, Wiederherstellen auf Wunsch samt damaliger Versionen
- **Updates per Knopf:** Control Panel, RustDesk-Server und Linux, einzeln oder alles zusammen
- **E-Mail:** Benachrichtigungen über Gmail, Microsoft 365 oder jeden SMTP-Server mit TLS
- **Sprachen:** Deutsch und Englisch

## Voraussetzungen

| | |
|---|---|
| Betriebssystem | Debian 13, Ubuntu 24.04 LTS oder Ubuntu 26.04 LTS, frisch installiert, mit systemd |
| Architektur | amd64 oder arm64 (arm64 ist nicht getestet) |
| Hardware | mindestens 1 GB RAM und 4 GB frei unter `/opt` |
| Netzwerk | feste interne IPv4-Adresse |
| DNS | ein Name wie `rustdesk.example.ch`, der auf den Server oder den Reverse Proxy zeigt (keine IP) |
| Empfohlen | ein Reverse Proxy mit öffentlichem Zertifikat, z. B. Nginx Proxy Manager oder Zoraxy |

Läuft schon ein RustDesk-Server, geht es mit der [Einrichtung von Hand](docs/einrichtung.md).

## Installation

`install.sh` fragt zuerst alles ab und ändert erst nach der Zusammenfassung etwas. Bricht es ab, starte es erneut, es macht dort weiter.

`benutzer` und die IP ersetzt du durch deine Werte. Das Skript läuft als root, lies [`install.sh`](install.sh) bei Bedarf vorher durch.

### Beispiel Debian 13

Anmelden, mit `su -` und dem root-Passwort zu root wechseln, starten:

    ssh benutzer@192.168.1.10
    su -
    apt-get update && apt-get install -y curl
    curl -fsSLO https://raw.githubusercontent.com/Marco-Studer-CH/rustdesk-control-panel/main/install.sh
    bash install.sh

### Beispiel Ubuntu 24.04 LTS oder 26.04 LTS

Ubuntu hat ab Werk kein root-Passwort, `su -` geht deshalb nicht. Einmal mit `sudo -i` zu root wechseln, danach ist alles gleich:

    ssh benutzer@192.168.1.10
    sudo -i
    apt-get update && apt-get install -y curl
    curl -fsSLO https://raw.githubusercontent.com/Marco-Studer-CH/rustdesk-control-panel/main/install.sh
    bash install.sh

### Beispiel für die Antworten

Enter übernimmt den Vorschlag in eckigen Klammern.

| Frage | Beispiel |
|---|---|
| Domain für RustDesk und das Control Panel | `rustdesk.example.ch` |
| IP-Adresse dieses Servers | `192.168.1.10` |
| Steht ein Reverse Proxy davor? | `j`, dann seine IP `192.168.1.5` |
| Port des Control Panels auf diesem Server | `21443` mit Proxy, `443` ohne |
| Erlaubte Netze | Enter für alle internen Netze, enger: `192.168.1.0/24` |
| Administrator und Passwort | mindestens 12 Zeichen |
| Passwort für die Backups | Enter erzeugt eines. **Ohne es ist kein Backup lesbar, notiere es an einem anderen Ort** |
| Zeitzone und Sprache | `Europe/Zurich`, `de` |

### Was eingerichtet wird

- **Docker** aus der offiziellen Quelle, der Schlüssel wird am Fingerabdruck geprüft. Pakete, die sich damit nicht vertragen, ersetzt das
  Skript nur nach Rückfrage.
- **Firewall:** `ufw` für den Server, SSH nur aus den erlaubten Netzen. Ports von Containern gehen an ufw vorbei, darum schützt
  `rustdesk-firewall.service` sie über die Kette `DOCKER-USER`. Eine schon vorhandene andere Firewall bleibt unverändert.
- **RustDesk-Server** (hbbs und hbbr) in einem internen Docker-Netz ohne offenen Port, nicht als root, mit Schlüsselzwang.
- **Control Panel** samt Dienst für Backup und Update. RustDesk-Schlüssel und Proxy sind schon eingetragen.

| Ordner | Inhalt |
|---|---|
| `/opt/rustdesk-control-panel` | Control Panel, Kopie dieses Repositorys |
| `/opt/rustdesk-server` | hbbs und hbbr mit Schlüssel und Daten |
| `/opt/rustdesk-setup` | `install.sh`, Einstellungen, Firewall-Skript, Zugang zu GitHub |

## Erste Schritte

1. **Reverse Proxy**, falls vorhanden: Host `rustdesk.example.ch`, Ziel `https://192.168.1.10:21443`, WebSocket ein, Host-Header
   unverändert. Prüfen unter `/admin` > Zugriff > Reverse Proxy.
2. **Anmelden** auf `https://rustdesk.example.ch/admin` und unter Mein Konto 2FA einrichten.
3. **Client einrichten:** die Zeile unter `/admin` > Client einrichten kopieren und in RustDesk unter Einstellungen > Netzwerk >
   ID/Relay-Server über das Import-Symbol einfügen. Auf dem Handy den QR-Code scannen.
4. **WebSocket verwenden** im Client einschalten. RustDesk warnt, der freie Server unterstütze das nicht, mit dem Control Panel geht es.
5. **Im Client anmelden** und das Gerät unter Mein Konto oder `/admin` freigeben.

## Aktualisieren, sichern, entfernen

Updates und Backups gibt es unter `/admin` > Backup und Update. Vor jedem Update entsteht dort automatisch ein Backup. Klappt ein
Update des Control Panels nicht, geht es samt Datenbank auf den vorherigen Stand zurück. Auf dem Server, als root:

    /opt/rustdesk-setup/install.sh -update       # neuste Version des Control Panels
    /opt/rustdesk-setup/install.sh -backup       # komplettes Backup in /root, hält kurz alles an
    /opt/rustdesk-setup/install.sh -uninstall    # nur RustDesk, nur Control Panel, beides oder alles samt Docker
    bash install.sh -restore /root/rustdesk-backup-DATUM.tar.gz    # auf einem leeren Server

Vor jeder Deinstallation entsteht ein komplettes Backup in `/root`. Diese Backups sind **nicht verschlüsselt** und enthalten alle
Schlüssel, nur root kann sie lesen. Docker bleibt, solange es andere Container oder Volumes gibt.

## Lizenz

[AGPL-3.0-only](LICENSE)
