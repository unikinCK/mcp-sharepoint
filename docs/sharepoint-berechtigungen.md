# Optional: App-only-Zugriff auf Unternehmens-Sites (`Sites.Selected`)

Standardmäßig arbeitet der MCP **ausschließlich delegiert**: Jeder Zugriff
läuft mit den SharePoint-Rechten der angemeldeten Person
(`Sites.Read.All`/`Files.Read.All` delegiert, Schnittmenge mit den
Nutzerrechten). Für die Unternehmens-Sites reicht das, weil sie in SharePoint
für „Alle Mitarbeitenden“ lesbar sind. Die delegierten Rechte erklärt der
[Einrichtungsleitfaden](einrichtung.md#2-berechtigungen-im-detail).

Diese Anleitung gilt nur, wenn ein App-only-Zugriff **zwingend** nötig ist,
etwa weil die Sites nicht für alle Mitarbeitenden freigegeben werden können.
Dann gilt:

- App-only nur mit `Sites.Selected` (Anwendungsberechtigung), nie mit
  `Sites.Read.All`/`Files.Read.All` als Anwendungsberechtigung,
- Leserecht nur auf genau die Sites aus `COMPANY_SITE_IDS`,
- `ENABLE_APP_ONLY_COMPANY=true` setzen.

## Was der MCP im App-only-Modus macht

- Direkte Lesezugriffe auf Unternehmens-Sites (`list_items`,
  `get_file_content`, `get_file_metadata`, `get_list_items`) verwenden das
  App-Token.
- Jeder App-only-Request wird vor dem Senden geprüft: nur Pfade unter
  `/sites/{erlaubte Site}` oder `/drives/{Bibliothek einer erlaubten Site}`.
  `/me`, `/users`, `/search` und fremde Sites werden abgelehnt.
- **Die Suche bleibt delegiert.** Die Search API verlangt app-only
  tenantweite Rechte, und die Drive-Suche unterstützt `Sites.Selected` laut
  Microsoft nicht
  ([Search for DriveItems](https://learn.microsoft.com/en-us/graph/api/driveitem-search?view=graph-rest-1.0)).
- Persönliche Inhalte laufen immer delegiert.
- Als Unternehmens-Bibliotheken zählen nur sichtbare Dokumentbibliotheken.
  Versteckte Bibliotheken (z. B. die Preservation Hold Library) und
  versteckte Listen werden nie mit dem App-Token gelesen. Im App-only-Modus
  sind außerdem nur diese Listenvorlagen lesbar: `genericList`,
  `documentLibrary`, `webPageLibrary`, `pictureLibrary`, `announcements`,
  `contacts`, `events`, `tasks`, `links`, `issueTracking`, `customGridList`,
  `discussionBoard`, `survey`. Systemlisten (Zugriffsanfragen,
  Freigabelinks …) bleiben gesperrt.

**Risiko:** App-only umgeht abweichende Berechtigungen *innerhalb* der Sites,
etwa einen Ordner mit unterbrochener Vererbung. Solche Inhalte werden dann für
alle Nutzer des Dienstes lesbar. Deshalb ist der Modus standardmäßig aus.

**Eigene App-Registrierung für App-only.** Bekommt die App „SharePoint
MCP“ selbst `Sites.Selected`, kann jeder mit ihrem Zertifikat die
Unternehmens-Sites lesen, von überall und ohne Nutzer. Deshalb für App-only
eine **zweite App-Registrierung** (z. B. „SharePoint MCP App-only“)
mit eigenem Zertifikat anlegen und nur ihr `Sites.Selected` geben:

```dotenv
APP_ONLY_CLIENT_ID=<Client-ID der App-only-Registrierung>
APP_ONLY_CERT_PATH=/run/secrets/mcp-app-only-cert.pem
# optional, bei verschlüsseltem Schlüssel:
# APP_ONLY_CERT_PASSWORD_FILE=/run/secrets/mcp-app-only-cert-password
```

Das Zertifikat wird wie das Hauptzertifikat als Secret gemountet (in
`compose.yaml` ist der Eintrag `mcp-app-only-cert.pem` vorbereitet und
auskommentiert). Federated Credentials werden für die App-only-Registrierung
derzeit nicht unterstützt.

Ohne diese Werte nutzt der Dienst die delegierte App auch für App-only und
warnt beim Start. Zusätzlich empfehlenswert: Conditional Access für Workload
Identities (z. B. Bindung an die IP-Adressen des Betriebs) und die Überwachung
der Dienstprinzipal-Anmeldungen.

## Einrichtung

### 1. Anwendungsberechtigung

In der App-only-Registrierung (siehe oben, sonst in „SharePoint
MCP“) unter **API permissions**:
`Microsoft Graph` → `Application permissions` → `Sites.Selected` → Admin
Consent.

Keine weiteren Anwendungsberechtigungen (`Sites.Read.All`, `Files.Read.All`,
`Sites.ReadWrite.All` …), denn sie würden die Einschränkung aufheben.

### 2. Leserecht pro Unternehmens-Site vergeben

Mit einem administrativen Graph-Token, nicht mit der MCP-App selbst, für jede
Site aus `COMPANY_SITE_IDS`:

```http
POST https://graph.microsoft.com/v1.0/sites/{SITE_ID}/permissions
Content-Type: application/json
Authorization: Bearer {ADMIN_TOKEN}

{
  "roles": ["read"],
  "grantedToIdentities": [
    {"application": {"id": "{APP_ONLY_CLIENT_ID}", "displayName": "SharePoint MCP App-only"}}
  ]
}
```

Die Rolle `read` genügt. `write`, `owner` oder `fullcontrol` werden nicht
benötigt.

### 3. Prüfen

1. `GET /sites/{SITE_ID}/permissions` listet die MCP-App mit `read`.
2. Das App-Token (`roles`) enthält nur `Sites.Selected`.
3. Ein App-Token-Zugriff auf eine andere Site liefert `403`.
4. Im MCP-Audit-Log stehen App-only-Zugriffe mit `scope: "company"`.

Nach Berechtigungsänderungen holt der MCP spätestens nach Ablauf des
App-Tokens (≤ 1 h) ein neues; sofort wirksam wird es mit
`docker compose restart mcp-sharepoint`.
