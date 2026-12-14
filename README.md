# Rundenlauf Tracker (08:01 – 16:16 Uhr · 7,96 km/Runde)

Web-App für das Live-Tracking des Rundenlaufs von Sonnenaufgang (08:01 Uhr) bis Sonnenuntergang (16:16 Uhr).

## Schnellstart auf Render.com

1. Entpacke dieses ZIP-Archiv.
2. Erstelle auf GitHub ein neues Repository und lade **alle entpackten Dateien** (`package.json`, `render.yaml`, `server.js`, `.gitignore`, `README.md` sowie den Ordner `public/`) direkt in das Hauptverzeichnis des Repositories hoch.
3. Klicke auf **Render.com** oben rechts auf **New +** -> **Blueprint** und wähle dein GitHub-Repository aus.
4. Render legt automatisch den Webservice und die PostgreSQL-Datenbank an.

## Veranstalter-Menü & Testmodus

- Unten in der App befindet sich der Button **Veranstalter-Menü**.
- Standard-PIN: `0801` (kann in Render über die Umgebungsvariable `ADMIN_PIN` geändert werden).
- Über den **Testmodus** können Anmeldung, Start und Runden-Logging auch außerhalb des Zeitfensters (08:01–16:16 Uhr) vorab getestet werden.

## Lokal starten (optional)

```bash
npm install
npm start
```
Danach im Browser `http://localhost:3000` öffnen.
