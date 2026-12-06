# Nachtwache — Benutzerkonten und 7-Tage-Testphase

Die Node/Express-App ermöglicht Registrierung und Anmeldung per Benutzername/Passwort. Passwörter werden mit Node.js `scrypt` und zufälligem Salt gehasht (nie im Klartext gespeichert). Konten und der einmalige sieben Tage lange Testzugang liegen in PostgreSQL.

## Deployment

GitHub Pages kann kein Node-Backend oder PostgreSQL ausführen. Deploye das Repository als Node-Webservice mit einer persistenten PostgreSQL-Datenbank. Benötigte Umgebungsvariablen:

- `DATABASE_URL`: PostgreSQL-Connection-String
- `SESSION_SECRET`: mindestens 32 zufällige Zeichen, nur serverseitig setzen
- `NODE_ENV=production`
- `PGSSL=true` nur, wenn der Datenbankanbieter TLS benötigt

Build: `npm install`; Start: `npm start`. Bei vorhandenem Datenbankschema aus der früheren Google-Version führt der Server eine additive Migration aus. Alte Google-Konten werden beibehalten, aber können sich nicht über den neuen Benutzernamen-Login anmelden, solange sie kein Passwort haben.

## Lokal testen

```sh
npm install
cp .env.example .env
# DATABASE_URL und SESSION_SECRET in .env konfigurieren
npm start
```

Dann `http://localhost:3000` öffnen. Benutzername: 3–24 Zeichen aus Buchstaben, Zahlen und `_`. Passwort: mindestens 12 Zeichen, höchstens 128 Bytes. `Zebra` ist lediglich ein ungeeignetes Beispiel und wird als Passwort abgelehnt; verwende ein eigenes einzigartiges Passwort.

## Konten und Testzugang

Die Testphase startet genau einmal bei Registrierung und wird beim Login nicht zurückgesetzt. Nach sieben Tagen zeigt das Dashboard den Ablaufstatus. Automatische Sperrung, Zahlungen und echtes Bot-/Website-Hosting sind nicht enthalten und müssen separat implementiert werden. Login-Versuche sind pro IP rate-limited.

Das zuvor im Chat veröffentlichte Discord-Client-Secret muss widerrufen/rotiert werden, falls noch nicht geschehen. Diese Version verwendet weder Discord- noch Google-OAuth.
