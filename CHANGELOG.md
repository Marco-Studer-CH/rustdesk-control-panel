# Änderungen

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
