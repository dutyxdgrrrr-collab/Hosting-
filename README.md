# Nachtwache — Google Login und 7-Tage-Testphase

Die Node/Express-App bietet Google OAuth2 (OpenID Connect `openid email profile`) und speichert Konten sowie einen einmalig startenden 7-Tage-Testzeitraum in PostgreSQL. Das Google-Client-Secret bleibt als Server-Environment-Variable; es wird nicht in den Browser ausgegeben.

## Vor dem Deployment konfigurieren

1. Erstelle ein OAuth-Client vom Typ **Web application** unter [Google Cloud Console → APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials). Konfiguriere den Consent Screen. Für den öffentlichen Login wähle den passenden Veröffentlichungsstatus und richte gegebenenfalls die von Google verlangte Verifizierung ein.
2. Deploye die App auf einem Node-Hostingdienst mit PostgreSQL. GitHub Pages kann kein Node-Backend oder Datenbank ausführen.
3. Setze diese Environment Variables auf dem Backend:
   - `GOOGLE_CLIENT_ID`: OAuth Client ID
   - `GOOGLE_CLIENT_SECRET`: OAuth Client Secret — nur als geheimen Serverwert eintragen, niemals committen
   - `GOOGLE_REDIRECT_URI`: exakt `https://DEINE-BACKEND-DOMAIN/auth/google/callback`
   - `DATABASE_URL`: Connection string einer persistenten PostgreSQL-Datenbank
   - `SESSION_SECRET`: mindestens 32 zufällige Zeichen
   - `NODE_ENV=production`
   - `PGSSL=true` nur, wenn dein Datenbankanbieter TLS mit der hier vorgesehenen SSL-Verbindung verlangt
4. Füge in Google OAuth Client → **Authorized redirect URIs** exakt denselben Wert aus `GOOGLE_REDIRECT_URI` ein. Die URI muss bytegenau passen.
5. Setze deine Domain als Authorized JavaScript origin nur, falls dein Google-Konfigurationstyp danach fragt; der OAuth-Code-Flow läuft serverseitig.
6. Öffne deine Backend-Domain. „Mit Google starten“ führt zum Google-Consent und legt beim ersten erfolgreichen Login das Konto plus 7-Tage-Test an.

## Lokal entwickeln

```sh
npm install
cp .env.example .env
# .env mit OAuth-Werten, PostgreSQL-URL und zufälligem SESSION_SECRET füllen
npm start
```

Für lokales OAuth registriere `http://localhost:3000/auth/google/callback` als Authorized redirect URI und verwende denselben Wert in `.env`.

## Was implementiert ist / noch fehlt

- Google-OAuth-Login, signierte HttpOnly-Cookie-Session, Logout und `/api/me`.
- Serverseitiger, einmaliger 7-Tage-Zeitraum pro Google-Konto; erneutes Anmelden setzt ihn nicht zurück.
- Die UI zeigt verbleibende Tage und Ablaufdatum.
- Nach Ablauf wird der Status angezeigt, aber noch keine Dienste gesperrt oder Zahlung ausgelöst. Für echte Einschränkung müssen Bot-/Website-Hosting-Endpoints den Trial-Status prüfen; für spätere Abos braucht es einen Payment-Anbieter.
- Die Bot-/Website-Panel-Aktionen sind weiterhin Frontend-Demo und starten keine echte Hosting-Infrastruktur.

## Sicherheit

Das zuvor im Chat veröffentlichte Discord-Client-Secret muss im Discord Developer Portal rotiert werden, falls es noch aktiv ist. Dieses Projekt verwendet jetzt Google OAuth; es benötigt keine Discord-OAuth-Secret-Werte.
