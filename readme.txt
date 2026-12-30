=== Lean Security ===
Contributors: blokkfreak
Tags: security, hardening, login-limit, privacy, gdpr
Requires at least: 6.0
Tested up to: 6.9
Requires PHP: 8.0
Stable tag: 1.4.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Minimalistische, ressourcenschonende WordPress-Sicherheits- und Härtungsfunktionen ohne Ballast.

== Description ==

Lean Security bündelt grundlegende Härtungs- und Datenschutzfunktionen für WordPress. Alle Module sind standardmäßig deaktiviert und werden gezielt im Backend zugeschaltet.

**Funktionen im Überblick:**

* **Limit Login Attempts:** Sperrt IP-Adressen vor der Passwortprüfung über einen begrenzten Transient-Tracker (max. 500 Einträge, gesalzener `wp_hash()`-Schlüssel). Standard ist `REMOTE_ADDR`; hinter Proxys/CDNs kann der Filter `lean_security_client_ip` genutzt werden.
* **Anmeldekennung einschränken:** Login optional vor dem Passwort-Check auf Benutzername oder E-Mail-Adresse begrenzen (neutrale Fehlermeldung).
* **Systemhärtung:** `DISALLOW_FILE_EDIT` setzen, Application Passwords abschalten sowie Generator-, RSD-/WLW-Header und `?ver=`-Parameter entfernen (Hinweis: das Entfernen von `?ver=` deaktiviert automatisches Cache-Busting bei Updates).
* **Kommentare global deaktivieren:** Schließt Kommentare und Pings, entfernt Menüs und blockiert `wp-comments-post.php`, Kommentar-Endpunkte der REST-API (`/wp/v2/comments`) sowie Kommentar-Methoden über XML-RPC.
* **Mediensichtbarkeit beschränken:** Nicht-Administratoren sehen in der Mediathek (Liste, Modal und REST-Liste) nur eigene Uploads; Einzelabrufe über `/wp/v2/media/{id}` sowie `edit_post`/`delete_post` fremder Dateien werden ebenfalls gesperrt.
* **Datenschutz & E-Mail-Verschleierung:** Gravatar vollständig abschalten und E-Mail-Adressen ausschließlich in Textknoten sowie `mailto:`-`href`-Werten per `antispambot()` kodieren (HTML-Attribute, `<script>`, `<style>`, `<code>`, `<pre>` und `@2x.*`-Dateinamen bleiben unangetastet).
* **Admin-Menü anpassen:** Nicht benötigte Menüpunkte rein optisch in der Seitenleiste ausblenden (keine Zugriffskontrolle für direkte URL-Aufrufe; eigene Einstellungsseite bleibt stets sichtbar).

= External services =

Im Frontend stellt dieses Plugin standardmäßig **keine** Verbindungen zu externen Servern her. Alle verwendeten Schriften werden lokal aus dem Plugin-Verzeichnis geladen.

Für automatische Updates direkt im WordPress-Backend führt das Plugin regelmäßig einen Versionsabgleich gegen GitHub Releases durch:

* **Dienst:** GitHub Releases (`https://github.com/blokkfreak/lean-security/releases/latest/download/update.json`)
* **Zweck:** Prüfung auf neue Plugin-Versionen sowie Anzeige von Versionsdetails und Changelog im WordPress-Backend (12 Stunden per Transient gecacht, ohne GitHub-API-Aufrufe, ohne API-Token und mit Download-Host-Allowlist).
* **Übermittelte Daten:** Nur die technisch notwendige HTTPS-Abfrage durch den Webserver (ohne Besucherdaten, ohne Plugin-Telemetrie und ohne Website-Daten).
* **Datenschutzhinweise (GitHub):** https://docs.github.com/de/site-policy/privacy-policies/github-general-privacy-statement

== Installation ==

1. Plugin-Ordner `lean-security` in `/wp-content/plugins/` hochladen oder über **Plugins -> Installieren** als ZIP installieren.
2. Plugin im WordPress-Backend aktivieren.
3. Gewünschte Schutzfunktionen unter **Lean Security** aktivieren.

== Changelog ==

= 1.4.0 =
* Grundversion mit Limit Login Attempts, Systemhärtung, Kommentar-Abschaltung, Mediensichtbarkeit, Gravatar-Block, E-Mail-Verschleierung und Admin-Menü-Anpassung
* Selbstgehosteter Plugin-Updater über statische `update.json` von GitHub Releases ergänzt
* Sicherheits- und WPCS-Überarbeitung: CSS-Injection-Schutz in der Admin-Icon-Vorschau, `manage_options`-Prüfung im Menü-Capture, früher Lockout (Priorität 5) mit begrenztem Tracker, REST-/XML-RPC-Kommentarsperre, Schutz für `/wp/v2/media/{id}` und `map_meta_cap`, textknoten-sichere E-Mail-Verschleierung, `uninstall.php` und CI-Workflows
