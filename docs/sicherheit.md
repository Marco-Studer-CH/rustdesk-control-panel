# Sicherheit

[Zurück zur Übersicht](../README.md)

Eine Lücke gefunden? Bitte vertraulich melden, siehe [SECURITY.md](../SECURITY.md).

## Intern geprüft

Das Panel wurde intern nach OWASP ASVS 5.0 geprüft. Mit einer Testinstallation (Panel, hbbs/hbbr und Reverse Proxy, innen und
aussen getrennt) wurde unter anderem getestet:

- Rechte auf allen Admin- und Konto-Routen; CSRF- und Origin-Prüfung greifen überall.
- Jeder sieht und bearbeitet nur eigene Geräte und Adressbücher, nicht die fremder Konten.
- Sitzungen: Die Kennung wechselt bei der Anmeldung, Abmelden macht die Tokens ungültig.
- Zugriff von aussen: Für Admins ist 2FA nötig, gefälschte Weiterleitungs-Header bleiben wirkungslos, Pfad- und Host-Tricks laufen ins Leere.
- Der CSV-Export ist gegen Formelinjektion abgesichert.
- Mehrdeutige RustDesk-Nachrichten, die «Rechte erzwingen» umgehen wollten, werden abgewiesen.
- In 1.0.4 gehärtet: Abgleich neuer Passwörter gegen häufige, HSTS-Header, Einmalcode der 2FA nur noch einmal gültig,
  Schutz gegen Überlastung durch angenommene, aber nicht angemeldete Verbindungen.

Gefundene Punkte sind in Version 1.0.4 behoben. In 1.0.6 kamen die grössere Passwortliste und der Deckel für wartende Verbindungen dazu,
in 1.0.7 die Grenzen für Verbindungen schon vor und während des TLS-Aufbaus.

## Auswirkung auf den Docker-Host

Ein dauerhaft laufender Container, ein eigenes Netz, ein offener Port. Kein Host-Netzwerk, keine Capabilities,
kein Docker-Socket, kein Zugriff auf andere Container. Vom Host sieht er nur `custom-cert/`, `control/out/` und die
zwei Secret-Dateien (nur lesend) sowie `control/in/`, wo er einen Auftrag für Update oder Backup ablegen kann. Höchstens 2 CPU-Kerne, 768 MB RAM, 100 Prozesse, 30 MB Logs.
Beim Start und beim Backup läuft kurz ein zweiter Container ohne Netzwerk. Der optionale [Dienst](betrieb.md#dienst-für-backup-und-update) besteht aus
systemd-Units auf dem Host. Ausgehend verbindet sich der Container nur mit RustDesk, dem DNS und, falls eingerichtet, dem
Mailserver oder OIDC-Anbieter.

| Port | Dienst | Im LAN offen |
|---|---|---|
| 443/tcp | Control Panel: API, Admin, RustDesk über wss | ja, der einzige |
| 21115-21119 | RustDesk (hbbs, hbbr) | nein mit `install.sh`, von Hand geschlossen erst nach [Schritt 5](einrichtung.md#5-rustdesk-abschotten-erst-wenn-alle-clients-websocket-nutzen) |
| 21114 | nicht verwenden: der Client entfernt ihn aus https-Adressen | nein |

## Schutzmassnahmen

- Nur TLS 1.2/1.3, kein HTTP-Listener, falscher Hostname wird abgelehnt, nur private Netze erlaubt. Antworten mit CSP, `nosniff`, `no-store` und HSTS (für die eigene Domain).
  Solange HSTS im Browser gespeichert ist, lässt er für diesen Namen kein HTTP und keine Ausnahme für ungültige Zertifikate zu, auch nicht
  auf anderen Ports. Damit ein abgelaufenes Zertifikat niemanden aussperrt, gilt es höchstens 7 Tage und endet einen Tag vor dem Zertifikat,
  das der Browser sieht. Ist dieses unbekannt oder nicht öffentlich vertrauenswürdig, wird HSTS gelöscht. Das ist eine bewusste Abweichung:
  OWASP ASVS 5.0 (3.4.1) verlangt mindestens ein Jahr und ab Stufe 2 auch die Unterdomains.
- Container: nicht root, Dateisystem nur lesbar, keine Capabilities, `no-new-privileges`.
- Der CA-Schlüssel liegt in einem eigenen Volume, auf das der laufende Dienst keinen Zugriff hat.
- Weitergeleitete IP-Header zählen nur von Proxys, die unter `/admin` eingetragen sind. Ohne Client-Adresse wird ein Proxy abgewiesen. Ein TLS-Aufbau, der
  nicht fertig wird, endet nach 10 s, eine Verbindung ohne fertige Anfrage nach 15 s. Warten zu viele gleichzeitig, weicht zuerst die älteste
  der Adresse mit den meisten. Eine feste Grenze pro Adresse gibt es dabei nicht, denn hinter Reverse Proxy oder NAT kommen viele Clients von derselben.
- Neue Passwörter brauchen 12 Zeichen. Abgelehnt werden die 10000 häufigsten dieser Länge, häufige Wörter mit Ziffern oder Zeichen darum,
  Tastaturfolgen, Wiederholungen sowie Benutzername und Domain. Die [Liste](../app/weakpw.txt) liegt bei, es wird kein Dienst im Internet
  gefragt. Das ist kein Abgleich mit allen bekannten Datenlecks. Bestehende Passwörter bleiben gültig.
- OIDC mit PKCE, state, nonce, Browser-Bindung und Bestätigung des Geräts. Kein `none`/HS256.
- Tokens nur als SHA-256 gespeichert, Passwörter mit scrypt, Adressbuch mit `secrets/data_key` verschlüsselt.
- Geräte-IDs sind an die uuid des ersten Kontakts gebunden und brauchen eine Freigabe, durch einen Admin oder unter `/konto` durch den Besitzer.
  Besitzer ist, wer sich auf dem Gerät als Erster in RustDesk anmeldet. Wird eine ID doppelt verwendet, entscheidet nur der Admin.
  Besitzer können ihre Geräte auch entfernen, Sitzungen trennen und Geräte den Gruppen zuweisen, in denen sie Mitglied sind.

## Bekannte Grenzen

- RustDesk sendet Geräte- und Protokolldaten ohne Anmeldung, nur mit ID und uuid. Wer die uuid eines Geräts
  kennt, kann dessen Daten fälschen. Wer eine ID zuerst meldet, belegt sie bis zum "Entfernen" in `/admin`.
- Ein in authentik gesperrter Benutzer bleibt bis zu `TOKEN_DAYS` angemeldet. Sofort: "Überall abmelden".
- Intern sind Verbindungen ohne Anmeldung möglich, solange «Rechte erzwingen» aus ist. Dort entscheiden hbbs-Key und Gerätepasswort.
- Updates laufen als root und kommen vom Zweig `main` dieses Repositorys. Du vertraust damit dem Repository und seinem Besitzer. Wer das
  nicht möchte, benutzt einen eigenen Fork und trägt ihn in `/opt/rustdesk-control-panel` mit `git remote set-url origin` ein.
- «Überall abmelden» beendet alle Anmeldungen und trennt laufende Sitzungen; das Konto bleibt aktiv (nur auf freigegebenen Geräten, die diesen
  API-Server eingetragen haben). RustDesk zeigt den Namen aber noch, bis es neu startet oder das Adressbuch aktualisiert.
- Wiederherstellungscodes gelten nur im Browser, RustDesk nimmt beim zweiten Faktor nur sechs Ziffern an.
- Admins haben Zugriff auf alle gemeinsamen Adressbücher, aber nicht auf persönliche.
- Protokoll, Geräteliste und Benutzer liegen unverschlüsselt im Volume `data`.
- Noch nicht enthalten: Strategien, Aufzeichnungs-Upload, Verbindungsnotizen.
- OIDC (authentik) ist eingebaut und mit Tests abgedeckt, aber noch nicht mit einem echten authentik erprobt.
