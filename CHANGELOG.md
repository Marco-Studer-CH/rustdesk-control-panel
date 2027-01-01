# Änderungen

## 1.0.7 (01.01.2027)

Sicherheitskorrektur. Ein Update ist empfohlen.

- Sehr viele offene Verbindungen eines Geräts aus einem erlaubten internen Netz konnten das Control Panel vorübergehend unerreichbar machen.
  Daten waren nicht betroffen. Im Test liess sich das von aussen über einen Reverse Proxy nicht auslösen. Neu sind Verbindungen schon während des
  TLS-Aufbaus begrenzt, und ein einzelnes Gerät verdrängt nur noch seine eigenen.
- Läuft ein hochgeladenes Zertifikat ab, gilt ab der nächsten Verbindung wieder die interne CA, nicht erst nach bis zu einer Stunde.
- Warnungen zu Zertifikaten nennen das Ablaufdatum statt der Anzahl Tage.
- Das englische README beschreibt neu abgelaufene Zertifikate, HSTS und die Passwortregeln.

## 1.0.6 (01.01.2027)

- Passwortprüfung: Statt weniger Beispiele werden jetzt die 10000 häufigsten Passwörter ab 12 Zeichen abgelehnt, dazu häufige Wörter mit
  angehängten Ziffern. Bestehende Passwörter bleiben gültig.
- Die Prüfung gilt neu auch für das erste Admin-Konto in `install.sh`, das gleich bei der Eingabe neu fragt, und für das Notfallkonto.
- Die Zahl der wartenden Verbindungen von aussen ist begrenzt, damit die Verwaltung im internen Netz immer Platz hat.
- Ein abgelaufenes Zertifikat sperrt den Browser nicht mehr aus: HSTS gilt höchstens 7 Tage und endet vor dem Zertifikat. Der Jahreswert aus
  1.0.4 und 1.0.5 wird beim nächsten Besuch ersetzt.
- Warnungen zu ablaufenden Zertifikaten stehen neu auch auf der Übersicht, nicht nur in der E-Mail, und gelten auch für das Zertifikat der
  internen CA. Die Prüfung des Reverse Proxys meldet, wenn er selbst HSTS setzt.
- Neue Anleitung: [Zertifikat abgelaufen](docs/betrieb.md#zertifikat-abgelaufen).

## 1.0.5 (01.01.2027)

- README und Sicherheitsdoku nennen neu kurz, was intern nach OWASP ASVS 5.0 geprüft wurde.
- Das Projekt wird als eigenständiges Projekt für RustDesk-Server beschrieben.
- Der Zusatz in der Fusszeile der Oberfläche wurde entfernt.

## 1.0.4 (01.01.2027)

Härtung aus einem internen Sicherheitsaudit nach OWASP ASVS 5.0. Ein Update ist empfohlen.

- Verbindungen von aussen über WebSocket, die angenommen, aber nicht angemeldet werden, trennt das
  Control Panel nun nach kurzer Zeit. Damit bleiben die Verbindungsplätze für echte Clients frei und
  die Verwaltung erreichbar.
- Neue und geänderte Passwörter werden zusätzlich gegen häufige, wiederholte und projektbezogene
  Passwörter geprüft, nicht mehr nur auf die Länge.
- Die Antworten enthalten neu den Header `Strict-Transport-Security` (HSTS) für die eigene Domain.
- Ein Einmalcode der Zwei-Faktor-Anmeldung gilt auch bei gleichzeitigen Anmeldungen nur noch einmal.

## 1.0.3 (01.01.2027)

- Hinweise der Code-Prüfung von GitHub (CodeQL) umgesetzt: Vorlagen werden ohne aufwendigen regulären Ausdruck zerlegt, TLS 1.2 ist überall
  ausdrücklich das Minimum. Keiner der Hinweise war im Betrieb ausnutzbar.

## 1.0.2 (31.12.2026)

- Domain wechseln: Auf Servern, die `install.sh` eingerichtet hat, entfällt der Schritt mit der Compose-Datei. Er war dort unnötig, und das
  Control Panel hätte die Änderung bei einem Update überschrieben.
- Anleitungen: Menüpfade korrigiert, `websocket-port` gibt es ab RustDesk 1.5.1 (nicht erst ab 1.5.3), `git clone` für die Einrichtung von
  Hand ergänzt

## 1.0.1 (31.12.2026)

Sicherheitskorrekturen, ein Update ist empfohlen.

- «Rechte erzwingen» und die Anmeldepflicht liessen sich mit einem manipulierten RustDesk-Client umgehen. RustDesk-Schlüssel und
  Gerätepasswort brauchte es trotzdem. Mehrdeutige Nachrichten werden jetzt abgewiesen.
- Schickt der eingetragene Reverse Proxy die Client-Adresse nicht mit (X-Forwarded-For), lehnt das Control Panel seine Anfragen ab. Bisher
  galten Zugriffe aus dem Internet dann als interne.
- `install.sh` nennt einen Netzwerkfehler jetzt beim Namen, statt nach einem Schlüssel für GitHub zu fragen.
- Anleitung und Sicherheitshinweise für ein öffentliches Repository ergänzt

## 1.0 (31.12.2026)

Erste stabile Version.

- Webverwaltung und API-Server für den freien RustDesk-Server, alle Verbindungen über einen Port mit TLS
- Konten mit 2FA, Geräte mit Freigabe, Gruppen und Rechte, persönliche und gemeinsame Adressbücher
- Mein Konto: eigene Geräte und Sitzungen selbst verwalten
- Zugriff ausserhalb des lokalen Netzwerks, einzeln schaltbar für App-Verbindung, Konto-Seite und Admin-Seite
- Verschlüsselte Backups, auch vor jedem Update, Wiederherstellen samt damaliger Versionen
- Updates für Control Panel, RustDesk-Server und Linux über die Verwaltung
- `install.sh` für Debian 13, Ubuntu 24.04 LTS und Ubuntu 26.04 LTS: installieren, sichern, wiederherstellen, entfernen
- Deutsch und Englisch
