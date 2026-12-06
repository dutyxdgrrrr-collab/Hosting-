# Nachtwache — Discord-Bot- und Website-Hosting-Website

Die Seite enthält eine responsive Hosting-Landingpage und einen Discord-OAuth2-Login (Scope `identify`). OAuth läuft serverseitig in Express; Client Secret und signierte Login-Cookies werden nicht im Browser-Code abgelegt. GitHub Pages kann kein Node-Backend ausführen, daher muss der Dienst als Web Service deployed werden.

## Discord OAuth einrichten

1. Erstelle eine Application im [Discord Developer Portal](https://discord.com/developers/applications).
2. Öffne **OAuth2 → General** und kopiere **Client ID** sowie **Client Secret**. Behandle das Secret wie ein Passwort und committe es niemals.
3. Deploye dieses Repository als Web Service auf Render (Blueprint mit `render.yaml` oder manuell: Runtime Node, Build `npm install`, Start `npm start`).
4. Füge bei der Discord-Application die Redirect URL exakt hinzu: `https://DEIN-DIENST.onrender.com/auth/callback`.
5. Setze beim Web Service diese Environment Variables:
   - `DISCORD_CLIENT_ID`: Client ID aus Discord
   - `DISCORD_CLIENT_SECRET`: Client Secret aus Discord
   - `DISCORD_REDIRECT_URI`: exakt `https://DEIN-DIENST.onrender.com/auth/callback`
   - `SESSION_SECRET`: mindestens 32 zufällige Bytes. Render kann den Wert über `generateValue` erstellen.
   - `NODE_ENV=production` (wird vom Blueprint gesetzt)
6. Öffne die Render-Service-URL. „Mit Discord anmelden“ startet den echten OAuth-Ablauf. Ein Klick auf Ablehnen/Abbrechen gibt keinen Zugriff.

Redirect URI muss in Discord und `DISCORD_REDIRECT_URI` bytegenau übereinstimmen. Wenn du eine eigene Domain nutzt, ändere beide Werte auf die HTTPS-URL deiner Domain.

## Lokal testen

```sh
npm install
cp .env.example .env
# .env mit den Discord-Werten und einer sicheren SESSION_SECRET ausfüllen
npm start
```

Für lokales OAuth registriere `http://localhost:3000/auth/callback` als Discord Redirect URL und setze dieselbe URI in `.env`. Öffne `http://localhost:3000`.

## Wichtige Grenzen

- GitHub Pages hostet nur die statische Vorschau. Echter Login funktioniert auf dem Node-Service (oder einer entsprechend konfigurierten Backend-Domain), nicht allein über die `github.io`-URL.
- OAuth gibt nur die Identität frei (`identify`); es werden weder Server-Zugriff noch Bot-Berechtigungen angefordert.
- Bot starten, Datei veröffentlichen und echtes 24/7 Hosting erfordern zusätzlich eine Hosting-Infrastruktur/Worker-Integration. Die entsprechenden Panels auf der Landingpage sind UI-Demos, keine echte Ausführung.
- Schütze Client Secret und Session Secret über die Hosting-Plattform als Environment Variables. Nie in `index.html`, GitHub oder Screenshots einfügen.
