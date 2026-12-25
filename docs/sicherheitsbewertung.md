# Sicherheitsbewertung

Grundlage sind Code-Reviews, die automatisierten Tests mit gemocktem Graph und
ein Container-Smoke-Test. Ein dokumentierter Test gegen einen echten Tenant und
eine echte Client-App steht noch aus (siehe „Vor dem Go-Live“).

## Umgesetzte Schutzmaßnahmen

| Bedrohung | Maßnahme | Nachweis |
|---|---|---|
| Fremde oder gefälschte Tokens | Signatur (JWKS, RS256 fest), `iss`/`tid`-Allowlist, `aud`, `exp`/`nbf`, `scp`, optional App-Rolle/Gruppe, `azp` = Client-App | `tests/test_auth.py` (15 Fehlerfälle → 401) |
| Token-Passthrough / Confused Deputy | Graph-Tokens (Audience oder `nonce`-Header) werden abgelehnt; das MCP-Token dient nur als OBO-Assertion | `test_incoming_token_is_never_sent_to_graph` |
| Rechteausweitung | ausschließlich delegierte Graph-Rechte (Erklärung im [Einrichtungsleitfaden](einrichtung.md#2-berechtigungen-im-detail)); SharePoint trimmt nach den Rechten des Nutzers | `tests/test_permissions.py` (Nutzer A/B) |
| Token-Diebstahl aus dem Cache | AES-256-GCM, Cache-Schlüssel als AAD, Schlüssel gehasht (kein `oid` im Klartext), TTL < Ablauf | `tests/test_token_cache.py` |
| Cache-Verwechslung zwischen Nutzern | Schlüssel `tid+oid+scopes`; umkopierte Einträge lassen sich nicht entschlüsseln | `test_copied_ciphertext_does_not_decrypt_under_other_key` |
| SSRF | Graph-Pfade nur relativ; Hosts per Allowlist auch bei Redirects; Cursor sind nur `$skiptoken`, nie URLs | `tests/test_graph.py`, `tests/test_security.py` |
| Injection über IDs | Regex für Site-, Drive-, Item- und List-IDs, Feldnamen, Cursor; Schema-Validierung vor jedem Graph-Aufruf | `test_schema_rejects_bad_ids_before_any_graph_call` |
| Prompt-Injection aus Dokumenten | `<document … trust="untrusted">`, unmaskierbares Endtag, Hinweise in Instructions, Antworten und Tool-Beschreibungen; nur lesende Tools | `test_document_wrapper_cannot_be_closed_from_inside` |
| Vertrauliche Dokumente | Blockliste für Sensitivity Labels (GUIDs inkl. Unterlabels, Namen hilfsweise mit Hierarchie); gilt für Inhalt **und** Such-Snippets; Label nicht prüfbar → kein Inhalt, kein Snippet (fail closed) | `test_blocked_sensitivity_label_returns_metadata_only`, `test_search_snippet_of_blocked_file_is_removed`, `test_sub_labels_of_blocked_parent_are_blocked` |
| Ressourcenerschöpfung durch Dateien | Konvertierung in einem Kindprozess mit Speicher- (`RLIMIT_AS`), CPU- und Wanduhr-Limit; echte Entpackgröße jedes Zip-Eintrags wird gemessen (gefälschte Header); Spalten-, Blatt- und Zeichenbudget; Konvertierungs-Slots pro Instanz und Nutzer mit Warte-Timeout | `tests/test_hardening.py` (Zip-Bomben, xlsx/docx-Verstärkung, Sandbox) |
| Ressourcenerschöpfung über HTTP | nur `POST` (sonst 405), Body-Timeout mit und ohne Token (408), Body-Limit (64 KiB ohne Token), frühe Fehlerantworten schließen die Verbindung, Rate-Limit pro Nutzer auch für abgewiesene Aufrufe; gegen halb offene Verbindungen nur Netztrennung bzw. Reverse-Proxy | `test_non_post_is_405_with_and_without_token`, `test_slow_unauthenticated_body_times_out`, `test_early_error_responses_close_the_connection` |
| Graph-Throttling | `Retry-After`, exponentielles Backoff mit Jitter, Obergrenze | `tests/test_graph.py` |
| Informationsabfluss über Fehler | nur feste deutsche Meldungen; Stacktraces und Graph-Payloads nur im Serverlog, nicht in Traces; Startfehler ohne Eingabewerte | `test_unexpected_errors_are_opaque`, `test_tool_spans_carry_no_exception_details`, `test_settings_errors_do_not_echo_secrets` |
| Nachvollziehbarkeit | JSON-Audit-Log ohne Inhalte und Tokens, auch für abgewiesene Aufrufe und mit IDs vor dem Graph-Aufruf; Query nur als HMAC-Hash (Schlüssel Pflicht); Steuerzeichen in Logs maskiert | `test_audit_log_has_metadata_but_no_content_or_tokens`, `test_rejected_tool_calls_are_audited_and_rate_limited`, `test_safe_log_filter_escapes_and_suppresses` |
| Container | distroless, UID 65532, read-only Root-FS, `cap_drop: ALL`, `no-new-privileges`, Redis nur im internen Netz | Smoke-Test mit `docker compose` |
| Client-Credential | nur Zertifikat oder Federated Credential, Client Secrets werden nicht unterstützt; Zertifikat wird beim Start geprüft; abgelehnte Anmeldung des Dienstes → `/readyz` nicht bereit | `credentials.py`, `test_missing_certificate_fails_at_startup`, `test_credential_errors_are_reported_and_fail_readiness` |
| Lieferkette | Lockfile mit SHA-256-Hashes, nur Wheels, Basis-Images per Digest, Dependabot für Updates | `requirements.txt`, `Dockerfile`, `.github/dependabot.yml` |
| Verfügbarkeit bei Störungen | JWKS: schneller Wiederanlauf beim Kaltstart (1, 2, 4 … 30 s), bekannte Schlüssel bleiben während eines Ausfalls bis zu 24 h über die TTL hinaus gültig; Site-Cache: Teilergebnisse nur kurz, Negativ-Cache nur bei Störungen (nie durch Nutzer ohne Rechte); Redis: Circuit-Breaker, Token-Cache und Rate-Limit pro Instanz | `tests/test_robustness.py` |

## Offene Risiken

Nach Priorität sortiert.

1. **Graph-Rechte versehentlich als Anwendungsberechtigung (kritisch bei
   Eintritt).** `Sites.Read.All` und `Files.Read.All` sind nur als
   *delegierte* Rechte unbedenklich: Es gilt die Schnittmenge mit den Rechten
   der Person. Als *Anwendungsberechtigung* mit Admin-Consent könnte jeder mit
   dem Zertifikat den gesamten Tenant lesen. Kontrolle nach jeder Änderung an
   der App: [Einrichtungsleitfaden 3.4](einrichtung.md#34-kontrolle-der-rechte).
2. **Erkennung der Sensitivity Labels ist nicht gegen einen echten Tenant
   verifiziert (hoch).** Gelesen werden die SharePoint-Felder `_DisplayName`
   und `_IpLabelId` über `…/listItem?$expand=fields(…)`. Schlägt der Abruf
   fehl, wird blockiert. Liefert Graph die Felder dagegen einfach nicht mit,
   gilt die Datei als „ohne Label“ und wird ausgeliefert. Dateien tragen
   immer ein **Unterlabel**: Verlässlich ist die Sperre nur, wenn die GUIDs
   aller Unterlabels eingetragen sind ([Einrichtungsleitfaden 5](einrichtung.md#5-vertraulichkeitslabels-sperren));
   Namen werden nur hilfsweise erkannt. Vor dem Go-Live mit einer Testdatei
   je gesperrtem **Unterlabel** prüfen, im Inhalt und im Such-Snippet. Bei
   Lücken ist eine Abfrage über `extractSensitivityLabels` bzw. die
   Information-Protection-API mit Label-ID-Allowlist nötig.
3. **Prompt-Injection lässt sich nur eindämmen, nicht ausschließen (hoch).**
   Die Kennzeichnung als `untrusted` hilft, ein Modell kann eingeschleusten
   Anweisungen trotzdem folgen. Dieser MCP kann nichts schreiben oder senden.
   Gefährlich wird es mit anderen Tools derselben Unterhaltung (Websuche,
   E-Mail, andere MCPs), die Daten nach außen tragen. Empfehlung: SharePoint
   nicht mit exfiltrationsfähigen Tools in einem Agenten kombinieren, oder
   diese nur mit Nutzerfreigabe zulassen.
4. **Klartext-HTTP zwischen Client und MCP (mittel).** Der Dienst selbst
   spricht kein TLS, die Bearer-Tokens gehen unverschlüsselt durch das Netz. Sie sind kurzlebig und nur für
   diesen MCP gültig. Trotzdem: Netz isolieren, den Port höchstens an
   `127.0.0.1` veröffentlichen (Standard in `compose.yaml`), bei Betrieb über Hosts hinweg TLS (Reverse Proxy oder
   Service Mesh mit mTLS) einsetzen.
5. **Kompromittierung des Dienstes: Zertifikat plus Nutzer-Token (mittel).**
   Im Standardbetrieb liefert das Zertifikat allein keine Daten, weil es keine
   Anwendungsrechte gibt. **Ausnahme App-only-Modus:** Hat dieselbe App
   `Sites.Selected`, liest das Zertifikat allein die Unternehmens-Sites, von
   überall und ohne Nutzer; dann eine eigene App-Registrierung mit eigenem
   Credential für App-only verwenden. Hat ein Angreifer aber das Zertifikat und ein gültiges Nutzer-Token
   oder kontrolliert er den laufenden Dienst, kann er per OBO beliebige
   Graph-Leseaufrufe mit den Rechten dieser Person machen, nicht nur über die
   sechs Tools. Begrenzt auf die Rechte der Person. Gegenmaßnahmen:
   Zertifikat im Key Vault und rotieren, internes Netz, Überwachung der
   Entra-Anmeldeprotokolle, Notfall-Widerruf
   ([Einrichtungsleitfaden 2.6 und 7](einrichtung.md#26-restrisiko-kompromittierung-des-dienstes)).
6. **Oversharing wird durch den Assistenten leichter auffindbar (mittel).**
   Die Suche ist security-trimmed: Jeder findet nur, was er öffnen darf. Ist
   eine Datei aber per „Personen in der Organisation“-Link oder für „Jeder
   außer externen Benutzern“ freigegeben, darf das tatsächlich jeder. Über
   einen KI-Assistenten werden solche Freigaben viel leichter gefunden als
   über die SharePoint-Oberfläche. Empfehlung: Vor dem Go-Live breit
   freigegebene Inhalte prüfen, z. B. mit den Berichten zur
   Datenzugriffs-Governance im SharePoint Admin Center, und sensible
   Bibliotheken bereinigen oder per Label sperren.
7. **Der App-only-Modus umgeht Berechtigungen innerhalb der Unternehmens-Sites
   (mittel, nur bei `ENABLE_APP_ONLY_COMPANY=true`).** Einzelne Ordner oder
   Dateien mit unterbrochener Vererbung werden dann allen Nutzern des Dienstes
   lesbar. Den Modus nur einschalten, wenn die Sites nachweislich vollständig
   „Alle Mitarbeitenden“ gehören. Standard bleibt aus.
8. **Parser für nicht vertrauenswürdige Dateien (niedrig).** pypdf, openpyxl,
   python-docx/-pptx und lxml verarbeiten Fremddaten. Jede Konvertierung läuft
   in einem Kindprozess mit Speicher-, CPU- und Zeitlimit; Ausgaben des
   Kindes werden verworfen, das Ergebnis kommt als JSON zurück, nicht als
   Pickle. Speicher- und CPU-Angriffe treffen damit nur den Kindprozess. Ein
   Nutzer kann höchstens eine Datei gleichzeitig lesen lassen; eine
   präparierte Datei bindet einen von `MAX_CONCURRENT_CONVERSIONS` Slots für
   bis zu `CONVERSION_TIMEOUT_SECONDS`.
   **Restrisiko:** Ein Codeausführungs-Fehler in einem Parser liefe im
   Kindprozess unter derselben UID und könnte die gemounteten Secrets
   (Zertifikat, Cache-Schlüssel) sowie die ursprünglichen Umgebungsvariablen
   über `/proc/self/environ` lesen (darin `REDIS_URL` samt Passwort) und über
   das Netz senden. Das Leeren von `os.environ` im Kind ist nur Hygiene.
   Empfehlung: Abhängigkeits-Scanning (Dependabot/Trivy), regelmäßige
   Image-Rebuilds.
9. **Zonenzuordnung der Suche hängt von `parentReference.siteId` ab
   (niedrig).** Fehlt das Feld in echten Suchtreffern, liefert
   `scope=company` nichts (fail closed), und `scope=personal` kann
   Unternehmensdokumente enthalten. Das bleibt security-trimmed, es gibt also
   kein Rechteproblem, nur eine unscharfe Zone.
10. **Gecachte Graph-Tokens überleben eine Kontosperrung bis zu 15 min
   (niedrig).** Die Graph-Tokens sind nicht CAE-fähig (keine
   `cp1`-Capability), Graph sendet bei Sperrung also keine Claims-Challenge.
   Ein Cache-Eintrag gilt deshalb höchstens `TOKEN_CACHE_MAX_TTL_SECONDS`
   (Standard 900 s). Jeder Aufruf braucht zusätzlich ein gültiges MCP-Token der
   Client-App; ohne Cache würde der OBO-Tausch nach einer Sperrung sofort
   scheitern.
11. **Suchindex folgt Rechteänderungen mit Verzögerung (niedrig).** Nach
   einem Rechteentzug kann ein Treffer mit Titel und Snippet noch kurz in
   `search` erscheinen, bis der Index aktualisiert ist. Den Inhalt liefert
   der MCP dann nicht mehr: `get_file_content` und `get_file_metadata` prüfen
   die Rechte live bei Graph.
12. **Kompromittierung von Redis und Cache-Schlüssel (niedrig).** Ein Angreifer
   mit beidem erhält Graph-Tokens mit höchstens etwa 15 min Cache-Restlaufzeit
   (die Tokens selbst gelten bis zu etwa 1 h). Der
   Schlüssel liegt getrennt als Secret und lässt sich rotieren
   (`TOKEN_CACHE_ENCRYPTION_KEY` mit mehreren Werten).
13. **Redis-Ausfall (niedrig).** Nach einem Fehler wird Redis 5 s lang
   übersprungen (Circuit-Breaker, Timeouts 0,5 s). Rate-Limit und
   Graph-Token-Cache laufen dann pro Instanz weiter (bei zwei Replikas also bis
   zum doppelten Limit); die Tokens liegen in dieser Zeit unverschlüsselt im
   Prozessspeicher, höchstens `TOKEN_CACHE_MAX_TTL_SECONDS` lang. `/readyz`
   meldet den Ausfall.
14. **Audit-Log enthält `oid` und `upn` (DSGVO).** Speicherdauer,
    Zugriffsrechte im SIEM und den Zweck im Verarbeitungsverzeichnis
    festlegen; mit `AUDIT_UPN_MODE=hash` oder `omit` lässt sich der `upn`
    pseudonymisieren bzw. weglassen, mit `AUDIT_OID_MODE=hash` die `oid`
    (Hashes je Feld getrennt, mit dem Audit-Schlüssel). `AUDIT_HASH_KEY` ist Pflicht (mind. 32
    Zeichen); ohne Schlüssel startet der Dienst nicht. Das SIEM übernimmt das Audit nur aus
    stdout; Steuerzeichen in anderen Logzeilen werden maskiert.
15. **Inhalte gelangen an den LLM-Anbieter der Client-App.** Dokumente, die
    ein Nutzer lesen darf, landen im Modellkontext. Das ist ein Thema des
    Betriebs der Client-App (Auftragsverarbeitung, Datenregion), nicht dieses
    Servers. Für besonders schutzbedürftige Inhalte ist die Label-Blockliste
    das Steuerungsinstrument.
16. **Listeneinträge werden nicht auf Labels geprüft.** `get_list_items`
    liefert alle Felder, die der Nutzer lesen darf, auch die Spaltenwerte von
    Dokumentbibliotheken für Dateien mit gesperrtem Label (nicht deren
    Inhalt). Snippets von Listeneinträgen werden bei gesetzter Sperrliste
    zurückgehalten.
17. **`/metrics` (Port 9464) ist nicht authentifiziert.** Nur intern scrapen,
    nicht veröffentlichen; bei mehreren Netzen `METRICS_HOST` auf das interne
    Interface setzen.
18. **KQL-Pfadfilter ist ein Präfix (niedrig).** `path:"…/sites/hr"` trifft
    auch `/sites/hr-intern`. Die Suche ist delegiert und der Nachfilter auf
    `siteId` exakt; betroffen ist nur, welche Treffer Microsoft Search vor dem
    Filtern liefert (weniger Treffer bei `top`).
19. **Widerrufene Signaturschlüssel bleiben begrenzt gültig (niedrig).**
    Die JWKS werden alle 12 h und bei unbekannter `kid` neu geladen. Ist Entra
    nicht erreichbar, gelten die zuletzt geladenen Schlüssel noch bis zu 24 h
    weiter; danach wird jedes Token abgelehnt.

## Annahmen

- Die Client-App sendet bei jedem Request ein Nutzer-Token mit `aud` = dieser
  MCP und `scp` = `Mcp.Tools.Read`. Für LibreChat (ab v0.8.8) ist das per OBO
  vorgesehen, aber nicht gegen eine echte Installation getestet.
- Die App fordert v2-Tokens an (`requestedAccessTokenVersion: 2`). v1 wird
  zusätzlich akzeptiert und lässt sich per `ACCEPT_V1_TOKENS=false`
  abschalten.
- Die App nutzt keine eigenen Signaturschlüssel (Claims Mapping mit
  `appid`-JWKS). Andernfalls muss `jwks_url` angepasst werden.
- Gruppenprüfung nur ohne Gruppen-Overage. Bei vielen Gruppen eine App-Rolle
  (`REQUIRED_APP_ROLE`) verwenden.
- Die Unternehmens-Sites sind in SharePoint für alle Mitarbeitenden lesbar.
  Der MCP schränkt nur den Suchraum ein, er vergibt keine Rechte.
- Es gibt keinen Suchindex und keine Embeddings. Persönliche Inhalte werden
  weder gecacht noch indexiert, und Paging lädt die Datei neu.
- Schreib-Tools gibt es nicht. `ENABLE_WRITE_TOOLS=true` verhindert den Start.

## Vor dem Go-Live

1. Abnahme mit zwei echten Testnutzern im Tenant (Checkliste im README,
   Abschnitt „Abnahme mit zwei Testnutzern“), einschließlich einer Datei je
   blockiertem Sensitivity Label.
2. Ein Token der echten Client-App dekodieren (nie in Tickets kopieren) und `aud`, `scp`, `azp`, `ver` mit der
   Konfiguration abgleichen.
3. Lasttest gegen Staging mit echten Tokens (`loadtest/run_loadtest.py --target`).
4. Image-Scan (z. B. `trivy image`) und Aufnahme in den Patch-Zyklus.
5. Aufbewahrung und Zugriff für das Audit-Log im SIEM festlegen.
