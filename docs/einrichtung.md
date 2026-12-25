# Einrichtungsleitfaden: Berechtigungen, App-Registrierung, Sites

Dieses Dokument richtet sich an die IT (Entra ID und SharePoint). Es erklärt,
welche Rechte der SharePoint-Dienst bekommt und was sie
bedeuten, wie die App registriert wird und wie bestehende SharePoint-Sites
als Unternehmenswissen eingebunden werden.

**Client-App** steht hier für die Anwendung, die den Dienst aufruft, zum
Beispiel eine Chat-Oberfläche wie LibreChat.

**Kurzfassung**

- Der Dienst liest SharePoint und OneDrive **ausschließlich im Namen der
  angemeldeten Person** und sieht nie mehr als diese Person selbst.
- Er erhält dafür die **delegierten** Graph-Rechte `Sites.Read.All` und
  `Files.Read.All`. Er erhält **keine** Anwendungsrechte, die ohne Nutzer
  funktionieren würden.
- Um bestehende Sites einzubinden, werden **keine Rechte an den Sites
  geändert**. Die IT nennt nur die Site-IDs, der Dienst beschränkt damit
  seinen Suchbereich.
- Der Dienst kann nichts schreiben, löschen oder freigeben.

## Inhalt

1. [Was der Dienst tut](#1-was-der-dienst-tut)
2. [Berechtigungen im Detail](#2-berechtigungen-im-detail)
3. [App-Registrierung in Entra ID](#3-app-registrierung-in-entra-id)
4. [Bestehende Sites als Unternehmenswissen einbinden](#4-bestehende-sites-als-unternehmenswissen-einbinden)
5. [Vertraulichkeitslabels sperren](#5-vertraulichkeitslabels-sperren)
6. [Übergabe an den Betrieb](#6-übergabe-an-den-betrieb)
7. [Laufender Betrieb](#7-laufender-betrieb)

---

## 1. Was der Dienst tut

Nutzer der Client-App können SharePoint-Inhalte suchen und lesen lassen.
Der Dienst unterscheidet zwei Bereiche:

| Bereich | Inhalt | Festgelegt durch |
|---|---|---|
| **Unternehmenswissen** (`company`) | von der IT ausgewählte Sites, z. B. Handbücher, Richtlinien, Intranet | Liste der Site-IDs (Abschnitt 4) |
| **Persönlich** (`personal`) | eigenes OneDrive, gefolgte Sites, mit der Person geteilte Dateien, Dateien aus Teams, in denen die Person Mitglied ist | die bestehenden SharePoint-Rechte der Person; keine Konfiguration |

In beiden Bereichen gilt dasselbe Prinzip: Gelesen wird mit dem Konto der
Person. Was die Person in SharePoint nicht öffnen darf, liefert der Dienst
auch nicht.

### Ablauf einer Anfrage

```
1. Person meldet sich per SSO an der Client-App an.
2. Die Client-App holt bei Entra ID ein Token "für den SharePoint-Dienst, im Namen
   dieser Person" (On-Behalf-Of) und schickt es mit.
3. Der Dienst prüft das Token (Tenant, Empfänger, Gültigkeit, Berechtigung
   Mcp.Tools.Read, aufrufende App = Client-App).
4. Der Dienst tauscht es bei Entra ID gegen ein Graph-Token für dieselbe
   Person (On-Behalf-Of). Dafür weist er sich mit seinem Zertifikat aus.
5. Mit diesem Token fragt er Microsoft Graph. SharePoint prüft bei jedem
   Zugriff die Rechte der Person (Security-Trimming).
```

Ohne angemeldete Person bekommt der Dienst kein Graph-Token und kann nichts
lesen.

## 2. Berechtigungen im Detail

### 2.1 Delegiert und Anwendung: der entscheidende Unterschied

Microsoft Graph kennt zwei Arten von Berechtigungen mit teils gleichem Namen.
Für `Sites.Read.All` gilt:

| | **Delegiert** (so wird es eingerichtet) | Anwendung (wird **nicht** vergeben) |
|---|---|---|
| Wer greift zu? | die App **im Namen einer angemeldeten Person** | die App selbst, ohne Person |
| Was ist lesbar? | **Schnittmenge**: nur, was die App lesen darf **und** die Person lesen darf | alle Sites und Dateien des Tenants |
| Funktioniert ohne Nutzer-Token? | nein | ja |
| Im Portal sichtbar als | Type: **Delegated** | Type: **Application** |

Das `.All` im Namen bedeutet bei delegierten Rechten **nicht** „alle Daten
des Tenants“. Es bedeutet „nicht nur die eigenen Dateien der Person, sondern
alles, worauf die Person Zugriff hat“. Die schmalere Variante `Files.Read`
würde nur das eigene OneDrive abdecken, also keine geteilten Dateien, keine
Teams-Dateien und keine Unternehmens-Sites.

> **Wichtig für die Einrichtung:** Beide Rechte müssen im Portal als
> **Delegated** eingetragen sein. Würden sie versehentlich als
> **Application** eingetragen und mit Admin-Consent versehen, könnte jeder,
> der das Zertifikat der App besitzt, den gesamten Tenant lesen. Siehe
> Kontrolle in Abschnitt 3.4.

### 2.2 `Sites.Read.All` (delegiert)

Microsoft-Beschreibung: *Read items in all site collections on behalf of the
signed-in user.*

**Erlaubt** dem Dienst, im Namen der Person zu lesen:

- Site-Informationen (Name, Adresse) aller Sites, auf die die Person
  Zugriff hat,
- Dokumentbibliotheken und Dateien dieser Sites,
- SharePoint-Listen und Listeneinträge,
- die Liste der Sites, denen die Person folgt.

**Erlaubt nicht:**

- Sites oder Dateien, auf die die Person keinen Zugriff hat; auch nicht über
  die Suche,
- Schreiben, Löschen, Freigeben oder das Ändern von Berechtigungen,
- Zugriff ohne angemeldete Person,
- Exchange (E-Mail, Kalender), Teams-Chatnachrichten oder andere Dienste
  außerhalb von SharePoint/OneDrive.

**Wofür der Dienst sie braucht:** Unternehmens-Sites auflösen und
durchsuchen, gefolgte Sites anzeigen, SharePoint-Listen lesen, Listeneinträge
in der Suche finden.

### 2.3 `Files.Read.All` (delegiert)

Microsoft-Beschreibung: *Read all files that the signed-in user can access.*

**Erlaubt** dem Dienst, im Namen der Person zu lesen:

- das eigene OneDrive der Person,
- Dateien, die andere mit der Person geteilt haben, auch aus deren OneDrive,
- Dateien in SharePoint-Bibliotheken und Teams, auf die die Person Zugriff
  hat.

**Erlaubt nicht:** dasselbe wie bei 2.2, also keine fremden Dateien, kein
Schreiben, keinen Zugriff ohne Person.

**Wofür der Dienst sie braucht:** persönliche Inhalte (OneDrive, geteilte
Dateien, Teams-Dateien) suchen und lesen.

**Hinweis zur Minimierung:** Für viele Graph-Aufrufe akzeptiert Microsoft
wahlweise `Sites.Read.All` oder `Files.Read.All`. Möglicherweise reicht
`Sites.Read.All` allein für alle Funktionen. Das wird im Test geprüft. Ist
das der Fall, kann `Files.Read.All` wieder entfernt werden.

### 2.4 Was Admin-Consent hier bedeutet

Admin-Consent für delegierte Rechte heißt: Die IT stimmt **einmal für alle
Nutzer** zu, dass die App diese Rechte **im Namen einer Person** nutzen darf.
Nötig ist das, weil beim On-Behalf-Of-Ablauf kein Zustimmungsdialog
angezeigt werden kann.

Admin-Consent erweitert **nicht** die Rechte einzelner Personen. Er
ermöglicht der App keinen Zugriff ohne Person.

Den Kreis der Personen, für die der Dienst überhaupt arbeitet, kann die IT
zusätzlich einschränken (Abschnitt 3.6).

### 2.5 Welche Rechte die App insgesamt hat

| Recht | Art | Zweck |
|---|---|---|
| `Sites.Read.All` | Microsoft Graph, delegiert | siehe 2.2 |
| `Files.Read.All` | Microsoft Graph, delegiert | siehe 2.3 |
| `Mcp.Tools.Read` | eigene API, wird von der App **angeboten** | die Client-App darf den Dienst im Namen einer Person aufrufen |
| `Sites.Selected` | Microsoft Graph, Anwendung | **optional, standardmäßig nicht vergeben**, nur im Sonderfall, siehe [sharepoint-berechtigungen.md](sharepoint-berechtigungen.md) |

Keine weiteren Rechte, insbesondere keine Schreibrechte und keine
Anwendungsrechte mit `.All`.

### 2.6 Restrisiko: Kompromittierung des Dienstes

| Angreifer besitzt | Ergebnis |
|---|---|
| nur das Zertifikat der App (Standardbetrieb, nur delegierte Rechte) | **kein Datenzugriff**: Ohne Nutzer-Token gibt es kein Graph-Token, und es gibt keine Anwendungsrechte. |
| nur das Zertifikat der App, **App-only-Modus aktiv** (`Sites.Selected`) | **Lesezugriff auf die freigegebenen Unternehmens-Sites**, auch auf Bereiche mit eigenen Berechtigungen, von überall und ohne Nutzer. Deshalb für App-only eine **eigene App-Registrierung** mit eigenem Credential verwenden (siehe [sharepoint-berechtigungen.md](sharepoint-berechtigungen.md)). |
| nur ein abgefangenes Nutzer-Token für den Dienst | kein direkter Graph-Zugriff; der Tausch gegen ein Graph-Token braucht das Zertifikat. Über den Dienst selbst nur die Lese-Tools mit den Rechten dieser Person, solange das Token gilt (ca. 1 h). |
| Zertifikat **und** Nutzer-Token, oder Kontrolle über den laufenden Dienst | Lesezugriff auf alles, was **diese Person** in SharePoint/OneDrive lesen darf, über beliebige Graph-Leseaufrufe, nicht nur über die Tools. Ein Zugriff über die Rechte der Person hinaus ist nicht möglich. |

Gegenmaßnahmen:
- Zertifikat nur im Secret Store (z. B. Key Vault) halten und regelmäßig
  rotieren.
- Den Dienst nur im internen Netz betreiben, am besten in einem eigenen
  Docker-Netz nur mit der Client-App.
- Die Anmeldungen der App in den Entra-Anmeldeprotokollen überwachen (nicht
  interaktive Anmeldungen und Dienstprinzipal-Anmeldungen).

## 3. App-Registrierung in Entra ID

Benötigt werden zwei App-Registrierungen:
- die **bestehende Client-App**, über die das SSO läuft,
- die **neue App „SharePoint MCP“**.

### Benötigte Rollen

| Schritt | Rolle |
|---|---|
| App registrieren, API freigeben, Zertifikat hochladen | Application Administrator oder Cloud Application Administrator |
| Admin-Consent für die delegierten Graph-Rechte | Cloud Application Administrator, Application Administrator oder Global Administrator |
| Admin-Consent für die optionale Anwendungsberechtigung `Sites.Selected` | Privileged Role Administrator oder Global Administrator |
| Site-IDs ermitteln, Site-Rechte prüfen | SharePoint-Administrator oder Site-Besitzer |

### 3.1 App anlegen

1. Entra Admin Center → *App registrations* → *New registration*.
2. Name: `SharePoint MCP`.
3. Supported account types: *Accounts in this organizational directory
   only*.
4. Keine Redirect-URI.
5. Notieren: *Application (client) ID* und *Directory (tenant) ID*.
6. *Manifest* → `"requestedAccessTokenVersion": 2` setzen.

### 3.2 API freigeben („Expose an API“)

1. *Application ID URI* → *Add* → Vorschlag `api://<Client-ID>` übernehmen.
2. *Add a scope*:

   | Feld | Wert |
   |---|---|
   | Scope name | `Mcp.Tools.Read` |
   | Who can consent | Admins only |
   | Admin consent display name | SharePoint-Inhalte im Namen der Person lesen |
   | Admin consent description | Erlaubt der Client-App, SharePoint- und OneDrive-Inhalte im Namen der angemeldeten Person zu lesen. |
   | State | Enabled |

3. *Authorized client applications* → *Add a client application* →
   Client-ID der **Client-App** eintragen und den Scope
   `Mcp.Tools.Read` anhaken.

### 3.3 Graph-Rechte eintragen

1. *API permissions* → *Add a permission* → *Microsoft Graph* →
   **Delegated permissions**.
2. `Sites.Read.All` und `Files.Read.All` auswählen.
3. *Grant admin consent for <Tenant>*.
4. Die standardmäßig eingetragene Berechtigung `User.Read` kann entfernt
   werden.

### 3.4 Kontrolle der Rechte

Unter *API permissions* muss die Tabelle genau so aussehen:

| API / Permission name | Type | Status |
|---|---|---|
| Microsoft Graph / Files.Read.All | **Delegated** | Granted |
| Microsoft Graph / Sites.Read.All | **Delegated** | Granted |

Steht bei einem der beiden **Application**, muss der Eintrag sofort entfernt
werden (siehe 2.1).

### 3.5 Zertifikat hinterlegen

Der Dienst weist sich gegenüber Entra ID mit einem Zertifikat aus. Ein
Client Secret wird nicht unterstützt.

1. Zertifikat erzeugen, bevorzugt im Key Vault. Alternativ lokal:

   ```bash
   openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes \
     -keyout mcp.key -out mcp.crt -subj "/CN=SharePoint MCP"
   ```

2. *Certificates & secrets* → *Certificates* → *Upload certificate* → nur
   den öffentlichen Teil (`mcp.crt`) hochladen.
3. Privaten Schlüssel und Zertifikat zusammen (PEM) dem Betrieb über den
   Secret Store übergeben, nicht per E-Mail oder Ticket.

Wird der Dienst in Kubernetes mit Workload Identity betrieben, kann statt
des Zertifikats eine *Federated credential* eingerichtet werden.

### 3.6 Optional: Nutzerkreis einschränken

Standardmäßig kann jede Person, die die Client-App nutzt, auch den
SharePoint-Dienst nutzen. Zur Einschränkung:

1. *Enterprise applications* → `SharePoint MCP` → *Properties* →
   *Assignment required* = **Yes**.
2. *Users and groups* → die berechtigten Gruppen zuweisen.

Entra ID stellt dann nur für zugewiesene Personen ein Token für den Dienst
aus.

### 3.7 Client-App berechtigen

In der **Client-App**:
1. *API permissions* → *Add a permission* → *My APIs* →
   `SharePoint MCP` → *Delegated* → `Mcp.Tools.Read`.
2. Admin-Consent erteilen.

## 4. Bestehende Sites als Unternehmenswissen einbinden

### 4.1 Was beim Einbinden passiert und was nicht

- Die Site wird in die Liste `COMPANY_SITE_IDS` des Dienstes aufgenommen.
- **An der Site ändert sich nichts.** Keine neuen Berechtigungen, keine
  Gruppen, kein Konto des Dienstes in der Site.
- Der Dienst liest die Site weiterhin mit den Rechten der jeweiligen Person.
  Die Liste legt nur fest, was bei einer Suche im Bereich
  „Unternehmenswissen“ berücksichtigt wird.
- Eine Site in die Liste aufzunehmen, gibt **niemandem** Zugriff, der ihn
  nicht schon hat.

Die Liste ist also ein **Suchfilter**, kein Berechtigungsinstrument.

### 4.2 Eignung der Site prüfen

Für jede Site, die als Unternehmenswissen eingebunden werden soll:

1. **Lesbar für alle Mitarbeitenden?**
   - Site → *Einstellungen* (Zahnrad) → *Websiteberechtigungen*.
   - Bei den Besuchern (oder Mitgliedern) muss „**Jeder außer externen
     Benutzern**“ oder eine Gruppe mit allen Mitarbeitenden stehen.
   - Fehlt das, sehen nur die bisher Berechtigten die Inhalte, auch über
     den Dienst. Das ist sicher, aber für Unternehmenswissen meist nicht
     gewollt.
2. **Abweichende Berechtigungen innerhalb der Site?**
   - Einzelne Bibliotheken, Ordner oder Dateien können eigene Rechte haben
     (unterbrochene Vererbung). Solche Inhalte bleiben auch über den Dienst
     geschützt; nur Berechtigte finden sie.
   - Prüfen über *Websiteberechtigungen* → *Erweiterte
     Berechtigungseinstellungen*, Hinweis auf „eindeutige Berechtigungen“.
3. **Breite Freigabelinks?**
   - Dateien mit Links „Personen in Ihrer Organisation“ sind für alle
     Mitarbeitenden lesbar.
   - Über einen Chat-Assistenten werden solche Dateien deutlich leichter
     gefunden als bisher. Vertrauliche Inhalte vor der Einbindung bereinigen
     oder per Label sperren (Abschnitt 5).
4. **Unter-Websites?**
   - Eine Unter-Website (z. B. `/sites/intranet/personal`) hat eine eigene
     Site-ID.
   - Ihre Inhalte zählen nur dann zum Unternehmenswissen, wenn ihre ID
     ebenfalls eingetragen ist. Sonst erscheinen sie für Berechtigte im
     persönlichen Bereich.
   - Hub-Sites binden ihre zugeordneten Sites nicht automatisch ein; jede
     Site einzeln eintragen.

### 4.3 Site-ID ermitteln

Die Site-ID hat die Form:

```
<tenant>.sharepoint.com,<Websitesammlungs-GUID>,<Website-GUID>
```

Sie ändert sich nicht, wenn eine Site umbenannt oder ihre Adresse geändert
wird.

**Variante A: im Browser.** Mit einem Konto mit Lesezugriff auf die Site
nacheinander öffnen:

```
https://contoso.sharepoint.com/sites/handbuch/_api/site/id
https://contoso.sharepoint.com/sites/handbuch/_api/web/id
```

Die erste Adresse liefert die Websitesammlungs-GUID, die zweite die
Website-GUID. Zusammengesetzt:

```
contoso.sharepoint.com,<GUID aus /_api/site/id>,<GUID aus /_api/web/id>
```

**Variante B: Graph Explorer** (<https://developer.microsoft.com/graph/graph-explorer>):

```http
GET https://graph.microsoft.com/v1.0/sites/contoso.sharepoint.com:/sites/handbuch?$select=id,displayName,webUrl
```

Das Feld `id` ist die Site-ID.

### 4.4 Liste an den Betrieb übergeben

Die IDs aller freigegebenen Sites als Liste übergeben, getrennt mit `;`.
Die IDs enthalten selbst Kommas, deshalb kein Komma als Trennzeichen.

```dotenv
COMPANY_SITE_IDS=contoso.sharepoint.com,1111…,2222…;contoso.sharepoint.com,3333…,4444…
```

Für die Dokumentation zusätzlich je Site Name, Adresse und verantwortliche
Person festhalten, z. B.:

| Site | Adresse | Site-ID | Verantwortlich | Eignung geprüft am |
|---|---|---|---|---|
| Handbuch | https://contoso.sharepoint.com/sites/handbuch | `contoso.sharepoint.com,…,…` | … | … |

Alle Sites müssen zum selben SharePoint-Tenant gehören
(`<tenant>.sharepoint.com`). OneDrive-Adressen (`<tenant>-my.sharepoint.com`)
können nicht als Unternehmenswissen eingetragen werden.

### 4.5 Sites ergänzen oder entfernen

- Liste anpassen und den Dienst neu starten.
- Die Site-Daten werden pro Instanz bis zu einer Stunde
  zwischengespeichert; ein Neustart wirkt sofort.
- Wird eine Site entfernt, ist sie für Berechtigte weiter im persönlichen
  Bereich auffindbar, denn ihre Rechte ändern sich nicht. Soll eine Site gar
  nicht mehr erreichbar sein, sind ihre Berechtigungen in SharePoint
  anzupassen.

## 5. Vertraulichkeitslabels sperren

Dateien mit bestimmten Vertraulichkeitslabels (Microsoft Purview) gibt der
Dienst nicht aus, auch nicht an Berechtigte. Er liefert dann nur Name,
Adresse und einen Hinweis. In Suchergebnissen entfällt für solche Dateien
der Textauszug.

> **Wichtig: Unterlabels.** Ein übergeordnetes Label mit Unterlabels (z. B.
> „Streng vertraulich“ mit „Alle Mitarbeitenden“ und „Nur Vorstand“) wird nie
> selbst auf Dateien angewendet. Dateien tragen immer ein **Unterlabel**.
> Wer nur das übergeordnete Label einträgt, sperrt damit unter Umständen
> **keine einzige Datei**. Deshalb die **GUIDs aller Unterlabels** eintragen,
> nicht den Namen.

1. Label-GUIDs ermitteln (Security & Compliance PowerShell):

   ```powershell
   Connect-IPPSSession
   Get-Label | Format-Table DisplayName, Guid, ParentId
   ```

   Zu sperren sind das übergeordnete Label (`Guid`) und alle Labels, deren
   `ParentId` diese GUID ist.
2. Für SharePoint und OneDrive muss die Label-Integration aktiv sein
   (SharePoint Online Management Shell):

   ```powershell
   Set-SPOTenant -EnableAIPIntegration $true
   ```

3. Die GUIDs kommagetrennt an den Betrieb übergeben:

   ```dotenv
   BLOCKED_SENSITIVITY_LABELS=<GUID Parent>,<GUID Unterlabel 1>,<GUID Unterlabel 2>
   ```

4. Bei jedem neuen Unterlabel die Liste ergänzen.

Label-Namen werden zusätzlich hilfsweise erkannt (auch als
„Parent\Unterlabel“), sind aber nicht eindeutig und nicht verlässlich. Der
Dienst warnt beim Start, wenn Namen statt GUIDs eingetragen sind.

Kann der Dienst das Label einer Datei nicht ermitteln, gibt er weder Inhalt
noch Textauszug aus. SharePoint-Listeneinträge werden nicht auf Labels
geprüft.

## 6. Übergabe an den Betrieb

| Wert | Woher | Variable |
|---|---|---|
| Tenant-ID | 3.1 | `TENANT_ID` |
| Client-ID der App „SharePoint MCP“ | 3.1 | `CLIENT_ID` |
| Client-ID der Client-App | bestehende App | `ALLOWED_CLIENT_APP_IDS` |
| Zertifikat (privater Schlüssel + Zertifikat, PEM) | 3.5, über Secret Store | Datei unter `CERT_PATH` |
| Site-IDs Unternehmenswissen | 4.4 | `COMPANY_SITE_IDS` |
| gesperrte Labels: GUIDs inkl. aller Unterlabels | 5 | `BLOCKED_SENSITIVITY_LABELS` |
| optional: App-Rolle | 3.6 | `REQUIRED_APP_ROLE` |

In der Client-App wird der Dienst mit dem Scope
`api://<Client-ID>/Mcp.Tools.Read` eingebunden (siehe README, Abschnitt
„Client anbinden“).

## 7. Laufender Betrieb

- **Zertifikat:** vor Ablauf ein neues hochladen, den Betrieb umstellen,
  danach das alte in der App löschen. Gilt ebenso für das Zertifikat einer
  eigenen App-only-Registrierung, falls verwendet.
- **Rechte:** Ändern sich Berechtigungen in SharePoint, wirken sie sofort auf
  das Lesen von Dateien. In der Suche können Treffer nach einem Rechteentzug
  noch kurze Zeit erscheinen, bis der Suchindex aktualisiert ist. Den Inhalt
  liefert der Dienst dann nicht mehr.
- **Zertifikat abgelaufen oder entfernt:** Der Dienst meldet sich über
  `/readyz` als nicht bereit (`credential: fail`), Nutzer erhalten „Der
  SharePoint-Dienst ist fehlerhaft konfiguriert“.
- **Protokolle:**
  - Jeder Zugriff wird im Audit-Log des Dienstes protokolliert: Person,
    Tool, betroffene Element-IDs, Zeit und Status, ohne Inhalte.
  - Die Anmeldungen der App erscheinen zusätzlich in den
    Entra-Anmeldeprotokollen.
- **Widerruf im Notfall:**
  - *Enterprise applications* → `SharePoint MCP` (und, falls
    vorhanden, die App-only-Registrierung) → *Properties* → *Enabled for
    users to sign-in* = **No**.
  - Bei App-only zusätzlich die `Sites.Selected`-Freigaben auf den
    Unternehmens-Sites entfernen (`DELETE /sites/{id}/permissions/{id}`) und
    das Zertifikat der App-only-Registrierung löschen.
  - Damit stellt Entra ID keine Tokens mehr für den Dienst aus. Bereits
    ausgestellte Graph-Tokens laufen spätestens nach etwa einer Stunde ab.
