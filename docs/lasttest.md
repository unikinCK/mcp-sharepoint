# Lasttest: 100 parallele Nutzer

Stand: Oktober 2026.

## Aufbau

- `loadtest/run_loadtest.py` startet den echten HTTP-Server (uvicorn, **ein**
  Worker-Prozess) in einem eigenen Prozess. Microsoft Graph und Entra ID sind
  gemockt, Redis ist `fakeredis` im Serverprozess.
- 100 virtuelle Nutzer mit **je eigenem Token** (eigene `oid`), parallel.
  Jeder Nutzer ruft pro Runde `search`, `get_file_content` (Markdown-Datei auf
  einer Unternehmens-Site) und `list_items` (eigenes OneDrive) auf.
- Simulierte Latenz: 80 ms pro Graph-Aufruf, 150 ms pro OBO-Tausch.
  `get_file_content` braucht 4 Graph-Aufrufe (Metadaten, Label, Download mit
  Redirect), die Untergrenze liegt also bei etwa 320 ms.
- Docker auf Apple M5, Container mit 2 CPUs, Python 3.12.
- Rohdaten: `loadtest/results/*.json`.

Gemessen wird der Overhead dieses Servers (JWT-Prüfung, OBO-Cache,
Rate-Limit, JSON-RPC, Konvertierung) unter Parallelität, nicht SharePoint
selbst. Echte Graph-Latenzen schwanken stärker, vor allem bei der Suche.

## Ergebnisse

### Realistisch: 2 s Denkzeit zwischen Aufrufen (`--think-ms 2000`)

| Tool | p50 | p95 |
|---|---:|---:|
| `search` | 88 ms | 746 ms |
| `get_file_content` | 334 ms | 347 ms |
| `list_items` | 88 ms | 97 ms |
| **gesamt** (1500 Requests, 0 Fehler) | **91 ms** | **594 ms** |

Die p95 von `search` stammt fast vollständig aus dem Kaltstart: Alle 100
Nutzer brauchen gleichzeitig ihren ersten OBO-Tausch (150 ms, höchstens 32
parallel pro Instanz), und die Site-Daten der Unternehmens-Sites werden einmal
aufgelöst. Danach kommen die Graph-Tokens aus dem Redis-Cache (100 OBO-Aufrufe
bei 1500 Requests).

### Stress: keine Denkzeit, 3 × 3000 Requests (`--think-ms 0`)

| Lauf | Durchsatz | p50 | p95 | p99 | Fehler |
|---|---:|---:|---:|---:|---:|
| 1 | 171 req/s | 343 ms | 1912 ms | 3729 ms | 0 |
| 2 | 144 req/s | 364 ms | 2385 ms | 3953 ms | 0 |
| 3 | 161 req/s | 358 ms | 1999 ms | 3383 ms | 0 |
| 4 CPUs | 146 req/s | 361 ms | 2424 ms | 3938 ms | 0 |

Ein einzelner Python-Worker ist hier bei etwa 150–170 Tool-Aufrufen pro
Sekunde ausgelastet, und mehr CPUs ändern daran nichts. Die p95 von etwa 2 s
ist Wartezeit in der Warteschlange bei Sättigung. Ein Teil der Server-CPU
entfällt im Test auf die Graph-Mocks, die im selben Prozess laufen.

### Mit Kindprozess und Label-Prüfung (realistisch, `--think-ms 2000`)

Die Werte oben stammen von einem älteren Stand. Inzwischen läuft jede
Dateikonvertierung in einem eigenen Kindprozess, und bei gesetzter
Label-Sperrliste wird für jeden Suchtreffer das Label geprüft (im Test ist
`BLOCKED_SENSITIVITY_LABELS` gesetzt).

| Tool | p50 vorher → nachher | p95 vorher → nachher |
|---|---:|---:|
| `search` | 88 → 168 ms | 746 → 910 ms |
| `get_file_content` | 334 → 356 ms | 347 → 383 ms |
| `list_items` | 88 → 85 ms | 97 → 92 ms |
| **gesamt** (1500 Requests, 0 Fehler) | 91 → 168 ms | 594 → 672 ms |

- `get_file_content`: rund 20–35 ms für Kindprozess-Start und Rückweg.
- `search`: ein zusätzlicher, parallelisierter Graph-Aufruf je Treffer für
  die Label-Prüfung (hier 80 ms simulierte Latenz). Ohne Sperrliste entfällt
  er. Unter echter Graph-Last kann diese Prüfung zusätzliches Throttling
  auslösen; die Treffer bekommen dann vorsorglich kein Snippet.

Der Stresstest wurde nicht wiederholt. Die Konvertierung belastet die CPU des
Serverprozesses nicht mehr, dafür kommen pro Konvertierung ein Prozess-Fork
und bis zu `CONVERSION_MEMORY_MB` Speicher hinzu.

## Einordnung und Empfehlung

- 1000 Chat-Nutzer erzeugen typischerweise einstellige Tool-Aufrufe pro
  Sekunde. Das entspricht eher dem realistischen Szenario als dem Stresstest.
- Der Server ist zustandslos. Skaliert wird über Replikas hinter einem
  Reverse-Proxy oder in einem gemeinsamen Netz (`deploy.replicas`), Faustregel: eine Replika je etwa 100 req/s
  Spitzenlast, mindestens 2 für Ausfallsicherheit.
- Pro Instanz begrenzen `GRAPH_MAX_CONCURRENCY` (64) und
  `MAX_CONCURRENT_TOOL_CALLS` (128). Bei Überlast antwortet der Server nach
  `TOOL_QUEUE_TIMEOUT_SECONDS` mit einer verständlichen Fehlermeldung, statt
  unbegrenzt zu puffern.

## Befund während des Tests

Die ersten Stressläufe zeigten vereinzelte Verbindungsabbrüche
(`ReadError`, 1–2 von 3000). Ursache: uvicorn schließt Keep-Alive-Verbindungen
standardmäßig nach 5 s, der Client nutzte zeitgleich genau diese Verbindung.
Behoben über `MCP_KEEPALIVE_SECONDS=75` (länger als übliche Client-Idle-Timeouts).
Danach traten in 9000 Requests keine Fehler mehr auf.

## Wiederholen

```bash
docker run --rm --cpus=2 -v "$PWD":/src -w /src python:3.12-slim sh -c \
  'pip install -q -e ".[test]" && python loadtest/run_loadtest.py --users 100 --iterations 5 --think-ms 2000'
```

Gegen eine Staging-Instanz mit echten Tokens (eine Zeile pro Testnutzer):

```bash
python loadtest/run_loadtest.py --target https://mcp-staging.example/mcp \
  --tokens tokens.txt --drive-id 'b!…' --item-id '01…' --think-ms 2000
```
