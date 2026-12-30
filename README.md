# Lean Security

[![Release](https://img.shields.io/github/v/release/blokkfreak/lean-security?style=flat&label=Version&color=0B5A34&labelColor=1F2937)](https://github.com/blokkfreak/lean-security/releases/latest)
![WordPress](https://img.shields.io/badge/WordPress-6.0%2B-334155?style=flat&labelColor=1F2937)
![PHP](https://img.shields.io/badge/PHP-8.0%2B-334155?style=flat&labelColor=1F2937)
[![Lizenz](https://img.shields.io/badge/Lizenz-GPL--2.0-334155?style=flat&labelColor=1F2937)](LICENSE)

Minimalistisches, ressourcenschonendes Sicherheits- und Härtungsplugin für WordPress, ohne Ballast. Entwickelt von [CaroMate.](https://caromate.de/)

## Funktionsumfang

- Alle Module sind standardmäßig deaktiviert und werden einzeln im Backend zugeschaltet
- Limit Login Attempts vor der Passwortprüfung (Priorität 5) mit begrenztem Transient-Tracker (max. 500 Einträge, gesalzener `wp_hash()`-Schlüssel)
- Einschränkung der Anmeldekennung auf Benutzername oder E-Mail-Adresse (Priorität 10, neutrale Fehlermeldung)
- Systemhärtung: `DISALLOW_FILE_EDIT`, Deaktivierung von Application Passwords sowie Entfernen von Generator-, RSD-/WLW-Headern und `?ver=`-Parametern (deaktiviert automatisches Cache-Busting)
- Globale Kommentar-Abschaltung inklusive Sperrung von `wp-comments-post.php`, REST-API (`/wp/v2/comments`) und Kommentar-Methoden in XML-RPC
- Eingeschränkte Mediensichtbarkeit für Nicht-Administratoren in Liste, Modal, REST-Liste, REST-Einzelabruf (`/wp/v2/media/{id}`) sowie `edit_post`/`delete_post`
- Vollständige Deaktivierung von Gravatar und textknoten-sichere E-Mail-Verschleierung per `antispambot()` (ohne Veränderung von HTML-Attributen, `<script>`, `<style>`, `<code>`, `<pre>` oder `@2x.*`-Dateinamen)
- Optisches Ausblenden von Admin-Menüeinträgen (keine Zugriffskontrolle für direkte URL-Aufrufe; eigene Einstellungsseite bleibt stets sichtbar)

## Installation

1. Neuestes [Release-ZIP](https://github.com/blokkfreak/lean-security/releases/latest) herunterladen oder dieses Repository in `wp-content/plugins/lean-security/` ablegen
2. Plugin im WordPress-Backend unter **Plugins** aktivieren
3. Gewünschte Schutzfunktionen unter **Lean Security** einschalten

Das Plugin benötigt im Betrieb weder Composer noch npm/Node.js (Composer und `phpcs` in `composer.json` dienen ausschließlich Entwicklung und CI).

## Entwickler-Hooks

- `lean_security_client_ip` (Filter) erlaubt das Übergeben einer vertrauenswürdigen Client-IP hinter Reverse Proxys oder CDNs (Standard ist `REMOTE_ADDR`)

## Datenschutz & externe Dienste

- Für die Update-Prüfung ruft das Plugin im WordPress-Backend (sowie per WP-Cron oder WP-CLI) regelmäßig die statische Datei `https://github.com/blokkfreak/lean-security/releases/latest/download/update.json` über GitHub Releases ab (12 Stunden Transient-Cache, ohne GitHub-API-Aufruf, ohne Token, mit Download-Host-Allowlist, ohne Übermittlung von Besucher- oder Website-Daten)
- Im Frontend werden standardmäßig keine externen Verbindungen aufgebaut; alle Schriften (`Geist`, `Kode Mono`) werden lokal ausgeliefert

## Lizenz

- Plugin-Code: [GPL-2.0-or-later](LICENSE)
