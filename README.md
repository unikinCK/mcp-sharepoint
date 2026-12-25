# mcp-sharepoint

MCP-Server (Streamable HTTP) für SharePoint und OneDrive, nur lesend und
**immer mit genau den SharePoint-Rechten der angemeldeten Person**.

> **In English:** Read-only MCP server for SharePoint and OneDrive. Every
> request runs with the permissions of the signed-in user (Entra ID
> On-Behalf-Of), never with tenant-wide app permissions. The documentation, the
> tool descriptions and the messages are in German.

- **Unternehmenswissen:** kuratierte Sites aus `COMPANY_SITE_IDS`, die alle
  Mitarbeitenden lesen dürfen
- **Persönliche Inhalte:** OneDrive, gefolgte Sites, freigegebene Dateien und
  Teams-Dateien
- **Dateien als Text:** Word, Excel, PowerPoint, PDF, Markdown, CSV und Text

Keine Client Secrets, keine Tokens mit Graph-Audience, kein Token-Passthrough.

```
Client-App ──────▶ Token des Nutzers (aud=api://<MCP>, scp=Mcp.Tools.Read)
   │
   ▼  Authorization: Bearer …
mcp-sharepoint ── prüft JWT (JWKS, iss/tid, aud, exp/nbf, scp, azp)
   │            ── OBO (MSAL, Zertifikat) ──▶ Graph-Token des Nutzers
   │               └─ verschlüsselt in Redis (tid+oid+scopes, TTL < exp)
   ▼
graph.microsoft.com (delegiert: Sites.Read.All, Files.Read.All)
```

**Voraussetzungen:** ein Microsoft-365-Tenant mit Rechten zur
App-Registrierung, Docker mit Compose und eine Client-App, die Nutzer-Tokens
für diesen Dienst mitschickt ([Client anbinden](#4-client-anbinden)).

**Stand:** Alle Tests laufen gegen nachgebildete Dienste (Graph, Entra ID,
Redis). Ein Test gegen einen echten Tenant ist noch nicht dokumentiert. Vor dem
Einsatz bitte die [Abnahme mit zwei Testnutzern](#abnahme-mit-zwei-testnutzern)
durchführen.

Weitere Dokumente:

- **[Einrichtungsleitfaden: Berechtigungen, App-Registrierung, Sites einbinden](docs/einrichtung.md)**
- [Sicherheitsbewertung: offene Risiken und Annahmen](docs/sicherheitsbewertung.md)
- [Lasttest: 100 parallele Nutzer](docs/lasttest.md)
- [Optional: App-only mit `Sites.Selected`](docs/sharepoint-berechtigungen.md)
- [Sicherheitslücken melden](SECURITY.md)

## 1. Einrichtung durch die IT

App-Registrierung, Berechtigungen (`Sites.Read.All`/`Files.Read.All`
**delegiert**) und die Einbindung bestehender Sites beschreibt der
**[Einrichtungsleitfaden](docs/einrichtung.md)**. Die IT übergibt danach die Werte
aus dessen Abschnitt 6.

## 2. Konfiguration

Ausschließlich über Umgebungsvariablen, Vorlage: [`.env.example`](.env.example).
Secrets kommen als Datei aus dem Secret Store (`CERT_PATH`,
`*_FILE`-Variablen).

| Variable | Pflicht | Bedeutung |
|---|---|---|
| `TENANT_ID` | ja | Tenant-GUID; Issuer- und JWKS-Quelle |
| `CLIENT_ID` | ja | Client-ID der MCP-App |
| `CERT_PATH` | ja¹ | PEM (Schlüssel + Zertifikat) oder `.pfx`; `CERT_PASSWORD_FILE` optional |
| `FEDERATED_TOKEN_FILE` | ja¹ | Alternative zum Zertifikat |
| `ALLOWED_AUDIENCE` | | Standard `api://<CLIENT_ID>,<CLIENT_ID>` |
| `ALLOWED_TENANT_IDS` | | Standard `TENANT_ID` |
| `REQUIRED_SCOPE` | | Standard `Mcp.Tools.Read` |
| `ALLOWED_CLIENT_APP_IDS` | empfohlen | Client-ID der Client-App (`azp`/`appid`) |
| `REQUIRED_APP_ROLE`, `REQUIRED_GROUP_IDS` | | zusätzliche Bedingung |
| `ACCEPT_V1_TOKENS` | | Standard `true` |
| `COMPANY_SITE_IDS` | | Unternehmens-Sites, `;`-getrennt |
| `SHAREPOINT_HOSTNAME` | ² | z. B. `contoso.sharepoint.com` |
| `REDIS_URL` | ja | `rediss://` bei externem Redis |
| `TOKEN_CACHE_ENCRYPTION_KEY(_FILE)` | ja | 32 Byte base64, mehrere kommagetrennt zur Rotation |
| `MAX_CONTENT_CHARS` | | Zeichen pro Antwort, Standard 100 000 |
| `MAX_FILE_BYTES`, `MAX_PDF_PAGES`, `MAX_SHEET_ROWS`, `MAX_SHEET_COLS`, `MAX_SHEETS` | | harte Limits (20 MiB, 300, 5000, 100, 50) |
| `MAX_EXTRACTED_CHARS` | | Zeichenbudget pro Konvertierung, Standard 2 000 000 |
| `CONVERSION_TIMEOUT_SECONDS`, `CONVERSION_MEMORY_MB` | | Limits des Konvertierungs-Kindprozesses (20 s, 512 MiB) |
| `MAX_CONCURRENT_CONVERSIONS`, `MAX_CONVERSIONS_PER_USER` | | parallele Konvertierungen pro Instanz (3) und Dateilesevorgänge pro Nutzer (1) |
| `MAX_CONCURRENT_DOWNLOADS` | | Dateien gleichzeitig im Speicher pro Instanz (8, je bis `MAX_FILE_BYTES`) |
| `BLOCKED_SENSITIVITY_LABELS` | | Label-**GUIDs** inkl. aller Unterlabels, kommagetrennt (Namen nur hilfsweise) |
| `ENABLE_APP_ONLY_COMPANY` | | Standard `false` |
| `APP_ONLY_CLIENT_ID`, `APP_ONLY_CERT_PATH` | bei App-only empfohlen | eigene App-Registrierung für App-only ([Details](docs/sharepoint-berechtigungen.md)) |
| `ENABLE_WRITE_TOOLS` | | Standard `false`; `true` wird abgelehnt, es gibt noch keine Schreib-Tools |
| `RATE_LIMIT_PER_MINUTE` | | Tool-Aufrufe pro Nutzer und Minute, Standard 60 |
| `GRAPH_MAX_CONCURRENCY`, `MAX_CONCURRENT_TOOL_CALLS` | | Limits pro Instanz (64, 128) |
| `GRAPH_TIMEOUT_SECONDS`, `GRAPH_MAX_RETRIES` | | 30 s, 3 Wiederholungen |
| `MCP_ALLOWED_HOSTS` | | erlaubte `Host`-Header (DNS-Rebinding-Schutz) |
| `PUBLIC_BASE_URL` | | Basis-URL für RFC-9728-Metadaten |
| `AUDIT_HASH_KEY(_FILE)` | ja | HMAC-Schlüssel für Query-Hashes, mind. 32 Zeichen; ohne Schlüssel startet der Dienst nicht |
| `TOKEN_CACHE_MAX_TTL_SECONDS` | | Obergrenze für gecachte Graph-Tokens, Standard 900 |
| `REQUEST_BODY_TIMEOUT_SECONDS` | | Frist für den vollständigen Request-Body, Standard 10 |
| `MAX_UNAUTHENTICATED_BODY_BYTES` | | Body-Limit ohne Token, Standard 64 KiB |
| `MCP_LIMIT_CONCURRENCY` | | optionales uvicorn-`limit_concurrency`, Standard 0 = aus (leere Verbindungen würden sonst alle Requests mit 503 blockieren) |
| `METRICS_PORT`, `METRICS_HOST` | | Prometheus, Standard 9464 auf `0.0.0.0`; `0` = aus; Host auf das interne Interface setzen, wenn der Container mehrere Netze hat |
| `AUDIT_UPN_MODE` | | `upn` im Audit-Log: `plain` (Standard), `hash` (HMAC mit dem Audit-Schlüssel, weiter korrelierbar) oder `omit` |
| `AUDIT_OID_MODE` | | `oid` im Audit-Log: `plain` (Standard) oder `hash` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | | aktiviert OpenTelemetry-Traces |

¹ genau eines von beiden. ² nur nötig, wenn `COMPANY_SITE_IDS` leer ist.

## 3. Betrieb

```bash
cp .env.example .env                       # Werte eintragen
openssl rand -base64 32 > secrets/token-cache-key
openssl rand -hex 32 > secrets/audit-hash-key
# secrets/mcp-cert.pem: Zertifikat von der IT (Einrichtungsleitfaden 3.5)
sudo chown 65532:65532 secrets/* && chmod 400 secrets/*
docker compose up -d --build
docker compose ps
```

Der MCP ist danach unter `http://127.0.0.1:8000/mcp` erreichbar, aber nur von
diesem Rechner aus. Redis hängt nur im internen Netz. Der Container läuft
distroless, als UID 65532, mit read-only Root-FS und ohne Capabilities.

- **Zugriff von außen:** Der Dienst spricht selbst kein TLS. Für Clients auf
  anderen Rechnern gehört ein Reverse-Proxy mit TLS und
  Header-/Body-Timeouts davor. Dessen Hostnamen in `MCP_ALLOWED_HOSTS` und
  `PUBLIC_BASE_URL` eintragen.
- **Skalierung:** Der Dienst ist zustandslos, gemeinsamer Zustand liegt nur in
  Redis. Mehrere Replikas brauchen keine Sticky Sessions, aber einen Proxy oder
  ein gemeinsames Netz statt des festen Ports.
- **Dateikonvertierung:** Jede Konvertierung läuft in einem eigenen
  Kindprozess mit Speicher- (`CONVERSION_MEMORY_MB`) und Zeitlimit
  (`CONVERSION_TIMEOUT_SECONDS`). Eine präparierte Datei scheitert dort, statt
  den Container zu beenden. Das Speicherlimit des Containers muss etwa
  300 MiB + `MAX_CONCURRENT_CONVERSIONS` × `CONVERSION_MEMORY_MB` +
  `MAX_CONCURRENT_DOWNLOADS` × `MAX_FILE_BYTES` abdecken (Standard: rund
  2 GiB, siehe `compose.yaml`).

| Endpunkt | Zweck |
|---|---|
| `POST /mcp` | MCP Streamable HTTP (stateless, JSON-Antworten) |
| `GET /healthz` | Liveness |
| `GET /readyz` | Readiness: Redis erreichbar, JWKS geladen **und** die eigene Anmeldung bei Entra in den letzten 5 min nicht abgelehnt (`credential`, getrennt nach `credential_obo` und `credential_app_only`; App-only wird aktiv nachgeprüft) |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 Protected Resource Metadata |
| `:9464/metrics` | Prometheus (nur intern) |

### Authentifizierung am Endpunkt

- `initialize`, `tools/list` und `ping` funktionieren ohne Token. Sie liefern
  nur die statische Tool-Liste und keinerlei Daten.
- Jeder `tools/call` braucht ein gültiges Nutzer-Token.
- Nur `POST` ist erlaubt; `GET` (SSE-Stream) und `DELETE` ergeben `405`.
- Der Request-Body muss innerhalb von `REQUEST_BODY_TIMEOUT_SECONDS`
  vollständig ankommen, sonst `408`; ohne Token höchstens 64 KiB.
- Ein mitgesendetes, aber ungültiges Token ergibt immer `401` mit
  `WWW-Authenticate: Bearer resource_metadata="…", error="invalid_token"`,
  ohne Angabe des Grundes. Der Grund steht nur im Audit-Log
  (`event: auth_rejected`).
- `interaction_required`, `invalid_grant` sowie MFA- und
  Conditional-Access-Challenges werden zur Tool-Meldung „Bitte neu
  anmelden …“. Der Cache-Eintrag wird dabei verworfen.

## 4. Client anbinden

Der Client muss bei jedem Aufruf ein Entra-ID-Token der angemeldeten Person
mitschicken, das für diesen Dienst ausgestellt ist:

- `aud` = `api://<CLIENT_ID>` oder `<CLIENT_ID>`
- `scp` enthält `Mcp.Tools.Read`
- `azp`/`appid` steht in `ALLOWED_CLIENT_APP_IDS`, falls gesetzt

Zwei Wege führen dahin:

- Die Client-App tauscht das Token aus ihrem eigenen SSO per On-Behalf-Of gegen
  ein solches Token. So arbeitet LibreChat.
- Ein MCP-Client mit OAuth meldet die Person selbst bei Entra ID an. Der Dienst
  nennt ihm Anmeldeserver und Scope (RFC 9728). Entra ID kennt keine
  automatische Client-Registrierung, der Client braucht deshalb eine feste
  Client-ID mit passender Redirect-URI. Dieser Weg ist nicht getestet.

### Beispiel: LibreChat

`compose.librechat.yaml` hängt den Dienst mit zwei Replikas in das Docker-Netz
von LibreChat (`LIBRECHAT_NETWORK`) und veröffentlicht keinen Port:

```bash
docker compose -f compose.yaml -f compose.librechat.yaml up -d --build
```

`LIBRECHAT_NETWORK` sollte ein eigenes Netz sein, in dem nur der
LibreChat-API-Container und dieser Dienst hängen. Im Standardnetz von LibreChat
könnten alle dortigen Container (MongoDB, Meilisearch …) den Dienst erreichen
und Verbindungen offen halten.

In `librechat.yaml` ([Vorlage](librechat.example.yaml)) `<MCP_CLIENT_ID>` durch
die Client-ID der App „SharePoint MCP“ ersetzen (Einrichtungsleitfaden 3.1):

```yaml
mcpSettings:
  allowedAddresses:
    - 'mcp-sharepoint:8000'

mcpServers:
  sharepoint:
    type: streamable-http
    url: http://mcp-sharepoint:8000/mcp
    title: 'SharePoint'
    description: 'Unternehmenswissen und persönliche SharePoint/OneDrive-Inhalte (nur lesend)'
    obo:
      scopes: 'api://<MCP_CLIENT_ID>/Mcp.Tools.Read'
    serverInstructions: true
    initTimeout: 15000
    timeout: 90000
```

Existieren `mcpSettings` oder `mcpServers` bereits, nur die Einträge
ergänzen. `mcp-sharepoint` ist der Service-Name aus `compose.yaml`, und
LibreChat muss ihn über das gemeinsame Docker-Netz auflösen können.

## 5. Tools

Alle Tools tragen `readOnlyHint: true`, `destructiveHint: false`. Jede Antwort
enthält `source` mit `title`, `webUrl`, `driveId`, `itemId`, `siteId`,
`lastModified`, `author` und `lastModifiedBy`.

| Tool | Parameter | Zweck |
|---|---|---|
| `search` | `query`, `scope` (`personal\|company\|all`), `site_id?`, `file_type?`, `modified_after?`, `top` ≤ 25, `include_list_items?` | Microsoft Search (`/search/query`), delegiert und security-trimmed; Zone per KQL-`path:` **und** Nachfilter auf `siteId` |
| `list_sites` | `scope`, `query?` | Unternehmens-Sites, gefolgte Sites, eigenes OneDrive (`driveId: "me"`) |
| `list_items` | `site_id` oder `drive_id`, `folder_id?`, `cursor?`, `top` ≤ 100 | Ordnerinhalt, Cursor-Paging |
| `get_file_content` | `drive_id`, `item_id`, `offset`, `max_chars?` | docx/xlsx/pptx/pdf/txt/md/csv → Markdown in `<document … trust="untrusted">`, Paging über `next_offset` |
| `get_file_metadata` | `drive_id`, `item_id` | Metadaten inkl. Sensitivity Label |
| `get_list_items` | `site_id`, `list_id?`, `fields?`, `cursor?`, `top` | SharePoint-Listen (ohne `list_id`: Listen der Site) |

Dateien mit einem Label aus `BLOCKED_SENSITIVITY_LABELS` liefern nur
Metadaten und einen Hinweis. Lässt sich das Label nicht prüfen, wird der
Inhalt ebenfalls zurückgehalten. Das gilt auch für die Textauszüge
(`snippet`) in `search`: Ist eine Sperrliste gesetzt, wird das Label jedes
Treffers geprüft. Bei gesperrtem oder nicht prüfbarem Label bleibt `snippet`
leer und `contentBlocked` ist `true`. Treffer ohne prüfbares Label
(Listeneinträge) oder nach Ablauf des Prüfbudgets erhalten
`snippetWithheld: true`.

Schreib-Tools (`upload_file`, `update_item`) folgen später mit eigenem Scope
`Mcp.Tools.Write`, Graph `Files.ReadWrite`, `destructiveHint: true`,
`ENABLE_WRITE_TOOLS=false` als Standard und Tool-Freigabe durch den Nutzer in
der Client-App.

## 6. Observability

- **Audit-Log** (stdout, eine JSON-Zeile pro Tool-Aufruf, auch für vom SDK
  abgewiesene Aufrufe mit `status` `unknown_tool`/`invalid_input`, Logger
  `sharepoint_mcp.audit`): `ts`, `tool`, `status`, `duration_ms`, `tid`,
  `oid`, `upn`, `scope`, `item_ids` (max. 50), `drive_id`, `site_id`,
  `list_id`, `app_only`, `result_count`,
  `result_bytes`, `query_hash`, `query_length`, `correlation_id`. Keine
  Inhalte, keine Tokens, keine Klartext-Queries.
- **Metriken:** `mcp_tool_duration_seconds{tool,status}`,
  `graph_requests_total{status}`, `graph_throttled_total{status}`,
  `obo_token_cache_requests_total{result}` (Cache-Hit-Rate),
  `mcp_auth_failures_total{reason}`, `mcp_rate_limited_total`.
- **Traces:** OpenTelemetry-Spans `tool.<name>`, `entra.obo`,
  `graph.request`; Export per OTLP, sobald `OTEL_EXPORTER_OTLP_ENDPOINT`
  gesetzt ist.

## 7. Abhängigkeiten und Image

- `requirements.txt` ist der Lockfile: exakte Versionen mit SHA-256-Hashes,
  erzeugt aus `pyproject.toml`. Das Image installiert ausschließlich daraus
  (`pip install --require-hashes --only-binary=:all:`).
- Die Basis-Images in `Dockerfile` und `compose.yaml` sind per Digest gepinnt.
- Dependabot (`.github/dependabot.yml`) schlägt Updates für Lockfile und Images
  wöchentlich als Pull Request vor.
- Lockfile nach einer Änderung in `pyproject.toml` neu erzeugen:

```bash
docker run --rm -v "$PWD":/src -w /src python:3.11-slim-bookworm sh -c \
  'pip install -q pip-tools && pip-compile --generate-hashes --allow-unsafe --strip-extras -o requirements.txt pyproject.toml'
```

## 8. Tests

Die Tests laufen unter derselben Python-Version und mit exakt denselben
Paketversionen wie das Image (Lockfile):

```bash
docker run --rm -v "$PWD":/src -w /src python:3.11-slim-bookworm sh -c \
  'pip install -q --require-hashes --no-deps -r requirements.txt \
   && pip install -q fakeredis pytest pytest-asyncio respx && pip install -q --no-deps -e . \
   && pytest -q'
```

Graph, Entra und Redis sind gemockt (`respx`, `fakeredis`), Test-JWTs werden
mit eigenem RSA-Schlüssel signiert. Abgedeckt:

| Pflichttest | Datei |
|---|---|
| Falsche `aud`, abgelaufen, fremder Tenant, fehlender Scope, Graph-Token → 401 | `tests/test_auth.py` |
| Nutzer A sieht keine Dateien von B, beide sehen die Unternehmens-Sites | `tests/test_permissions.py` |
| Cache-Isolation zwischen Nutzern, Verschlüsselung, TTL | `tests/test_token_cache.py` |
| 429/503 mit `Retry-After`, Backoff | `tests/test_graph.py` |
| Große Dateien, Paging, gesperrtes Label, Formate, Zip-Bomb | `tests/test_content.py` |
| SSRF, ID-Regex, Audit-Log, Rate-Limit, App-only-Wächter | `tests/test_security.py` |
| 100 parallele Nutzer, p95 | `loadtest/run_loadtest.py`, [Bericht](docs/lasttest.md) |

### Abnahme mit zwei Testnutzern

Vor dem Go-Live im echten Tenant mit zwei Testkonten A und B:

1. A legt `nur-a.docx` in sein OneDrive, B legt `nur-b.docx` in seins.
2. In der Client-App als A: `search` nach „nur-b“ → kein Treffer;
   `get_file_content` mit `driveId`/`itemId` von B → „nicht gefunden oder
   keine Berechtigung“.
3. Dasselbe spiegelbildlich als B.
4. A und B finden ein Dokument der Unternehmens-Sites mit
   `scope=company`.
5. Eine Datei mit blockiertem Label → nur Metadaten und Hinweis.
6. Im Audit-Log stehen beide `oid`s mit passenden `item_ids` und ohne Inhalte.
7. Rechteentzug: B gibt A eine Datei frei, A findet sie. B entzieht die
   Freigabe wieder → `get_file_content` schlägt für A sofort fehl. In
   `search` kann der Treffer bis zur Aktualisierung des Suchindex noch kurz
   erscheinen.

Neue Testdateien erscheinen erst nach der Indexierung (Minuten bis Stunden)
in `search`; `list_items` und `get_file_content` sehen sie sofort.

## 9. Fehlerdiagnose

| Symptom | Ursache / Prüfung |
|---|---|
| `401` auf `tools/call` | Token fehlt oder ist ungültig: `event: auth_rejected` im Log, Feld `reason` (`audience`, `scope`, `client_app`, `tenant`, `expired` …) |
| `reason: audience` | `requestedAccessTokenVersion` (Einrichtungsleitfaden 3.1) bzw. `ALLOWED_AUDIENCE` prüfen; der Client muss den Scope `api://<MCP_CLIENT_ID>/Mcp.Tools.Read` anfordern (LibreChat: `obo.scopes`) |
| `reason: client_app` | `ALLOWED_CLIENT_APP_IDS` = Client-ID der Client-App? |
| „Admin-Consent fehlt“ | Admin Consent für `Sites.Read.All`/`Files.Read.All` (Einrichtungsleitfaden 3.3) |
| „Bitte neu anmelden“ | MFA/Conditional Access verlangt Interaktion: in der Client-App ab- und wieder anmelden |
| `/readyz` → `jwks: fail` | ausgehender Zugriff auf `login.microsoftonline.com` oder `TENANT_ID` |
| `/readyz` → `redis: fail` | `REDIS_URL`, Passwort, Netz `internal`. Bis Redis zurück ist, laufen Token-Cache und Rate-Limit pro Instanz weiter |
| `/readyz` → `credential: fail` | Entra lehnt das Zertifikat des Dienstes ab (`invalid_client`, abgelaufen, nicht in der App hinterlegt) oder MSAL kann den Schlüssel nicht lesen |
| Start bricht mit „CERT_PATH …“ ab | Zertifikatsdatei fehlt oder ist kein PEM mit Schlüssel und Zertifikat (z. B. Secret nicht gemountet) |
| LibreChat blockiert die URL | `mcp-sharepoint:8000` in `mcpSettings.allowedAddresses` |
| `421`/`400` am MCP-Endpunkt | `Host`-Header nicht in `MCP_ALLOWED_HOSTS` |

## 10. Lizenz

[MIT](LICENSE)
