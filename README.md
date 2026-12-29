# Find-SensitiveData

`Find-SensitiveData.ps1` läuft unter Windows mit Windows PowerShell 5.1 oder
PowerShell 7. Textdateien, moderne Office-Dateien und ZIP benötigen keine
Zusatzprogramme. Andere Formate werden mit vorhandenen lokalen Programmen
ausgewertet. Es werden keine Programme installiert und keine Inhalte an einen
Onlinedienst gesendet.

Im Verzeichnis dieses Skripts ausführen:

```powershell
.\Find-SensitiveData.ps1 -Path 'C:\Daten'
```

**Ohne `Format-Table` aufrufen:** Jeder Fund erscheint sofort als lesbarer
Block mit vollständigem Pfad, Zeilennummer, Fundtyp und Ausschnitt.
Anschließend folgen Zusammenfassung und Berichtspfade. Beispiel:

```text
[Fund 1] Moegliche sensible Daten
Fundstelle: C:\Daten\Anmeldung\Script.mts
Zeile:      352
Typ:        Credential-Zuweisung
Ausschnitt: ... PWD = "[MASKIERT]" ...
```

Werte bleiben standardmäßig maskiert. Der maskierte Ausschnitt zeigt nur
den erkannten Ausdruck, keine unbekannten Nachbarwerte oder XML-Attribute.
Mit `-ShowSecrets` wird zusätzlich ein begrenzter Ausschnitt der tatsächlichen
Zeile einschließlich umgebender Inhalte angezeigt. Ausschnitte sind auf
maximal 212 Zeichen begrenzt; längere Werte stehen im Klartextmodus weiterhin
vollständig in der CSV-Spalte `Value`.

## Zusammenfassung und Berichte

Die Abschlussübersicht enthält:

- Status, Suchverzeichnis, Beginn, Ende und Laufzeit.
- Ermittelte Dateien sowie getrennte Zahlen für ausgewertete, teilweise
  ausgewertete, nicht ausgewertete und fehlerhafte Dateien. Nach Abbruch
  werden noch nicht bearbeitete Dateien separat gezählt.
- Dateien mit Fundstellen, Gesamtzahl der Verdachtsstellen und Aufteilung
  nach Fundtyp.
- Ignorierte Fundstellen und Anzahl konfigurierter Ignore-Regeln.
- Ausgewertete Texteinheiten einschließlich Dokument-/Archivteilen.
- Erfolgreich gelesene, leere Excel-Arbeitsmappen, auch innerhalb von Archiven.
- Ausgeschlossene Verzeichnisse und eine Liste nicht geprüfter bzw.
  ausgeschlossener Inhalte mit vollständigem Pfad und Grund.

Die Dateizähler beziehen sich auf die äußeren Dateien: Ein ZIP mit vielen
Treffern zählt einmal als Datei mit Fundstellen. Sind Teile nicht auswertbar,
zählt die äußere Datei als teilweise ausgewertet. Binäre Inhalte, etwa Bilder
in Office-Dateien, werden dabei ausdrücklich als nicht geprüft erfasst.
„Ausgewertet“ bedeutet nur, dass die unterstützten Textinhalte mit den
konfigurierten Mustern geprüft wurden, nicht dass die Datei garantiert
keine Geheimnisse enthält.

Erfolgreich über Excel gelesene Arbeitsmappen ohne Zellwerte oder Formeln
erscheinen nicht einzeln als Prüfproblem, sondern zählen als ausgewertet und
zusätzlich unter „Leere Excel-Arbeitsmappen“. Kommentare, Zeichnungsobjekte
oder andere Blatttypen verhindern diese Einstufung. Fehlgeschlagene oder
nicht mögliche Prüfungen bleiben mit Pfad und Grund sichtbar; dasselbe gilt
für PDFs ohne extrahierbare Textebene. Bestehende Berichte werden nicht
nachträglich verändert.

Pro Lauf entstehen automatisch zwei Dateien in einem eigenen, mit Zeitstempel
und zufälliger Kennung benannten Unterverzeichnis:

- `scan.txt`: Alle konkreten Fundstellen und geheimnisfreie Nachweise
  ignorierter Treffer; Zusammenfassung und Prüfprobleme stehen am Ende.
- `findings.csv`: Fundstellen für Excel und Weiterverarbeitung; mit
  Spaltenüberschriften auch bei null Treffern.

Standardziel ist `<Dokumente>\Find-SensitiveData-Reports`. Liegt dieses Ziel
im Suchbaum, wird stattdessen `%LOCALAPPDATA%\Find-SensitiveData\Reports`
verwendet. Auch dieses Ziel muss außerhalb des Suchbaums liegen. Andernfalls
ist ein explizites Ziel oder `-NoReport` erforderlich. Ein eigener Zielordner
wird bei Bedarf erstellt:

```powershell
.\Find-SensitiveData.ps1 -Path 'C:\Daten' -ReportDirectory 'D:\Scan-Berichte'
```

**Der Berichtsordner muss außerhalb des Suchverzeichnisses liegen.**
Jedes Lauf-Unterverzeichnis erhält explizite Zugriffsrechte für das aktuelle
Benutzerkonto. Die Rechte eines bestehenden Basisordners werden nicht verändert.
TXT und CSV verwenden UTF-8 mit BOM; das CSV-Trennzeichen folgt der aktuellen
Windows-Kultureinstellung. Formelartige CSV-Felder werden mit einem Apostroph
entschärft, damit Excel sie nicht als Formel ausführt. Objektwerte und
TXT-Klartext bleiben unverändert.

Die Berichte werden bereits beim Start angelegt und während des Scans
fortgeschrieben. TXT beginnt mit einem Hinweis auf den noch unvollständigen
Lauf; maßgeblich ist der Abschlussstatus in der Zusammenfassung am Ende.
CSV-Daten werden in Gruppen von höchstens 128 Fundstellen konvertiert.
Spätestens bei der nächsten Schreib-/Fortschrittsprüfung nach einer Sekunde
werden ausstehende Daten an das Dateisystem übergeben. Lang laufende
Konverteraufrufe und einzelne sehr lange Zeilen können diese Prüfung verzögern.

`-NoReport` deaktiviert die Dateierstellung. Es darf nicht mit
`-ReportDirectory` kombiniert werden. Befunde werden im Skript nicht mehr
für den gesamten Lauf gesammelt: Ohne Berichte bleiben nur Zähler, mit
Berichten höchstens ein begrenzter Befundpuffer. Die Dateiliste und die
Liste der Prüfprobleme liegen weiterhin im Speicher; auch eine aufrufende
Pipeline kann Objekte selbst sammeln.
Bei einem regulär abgefangenen Fehler oder vorzeitigem Pipeline-Ende werden
nach Möglichkeit Restpuffer und Abschlussstatus gespeichert. Bei erzwungenem
Prozessende können die zuletzt gepufferten Funde und die Zusammenfassung
fehlen; bereits geschriebene Teilberichte bleiben erhalten. Stromausfall oder
Speicherfehler können weitere Datenverluste verursachen. Fehler beim Speichern
werden ausdrücklich gemeldet und brechen den Scan ab; unvollständige
Berichtsdateien können verbleiben.

## Fortschritt und Objektmodus

Die Fortschrittsanzeige erscheint automatisch: Zunächst werden die Dateien
ermittelt, anschließend zeigt sie den prozentualen Fortschritt, die Anzahl
bearbeiteter Dateien, die aktuelle Datei bzw. den Archiveintrag und die Zahl
der bisherigen Fundstellen. Die Dateiliste wird dafür vorab im Speicher
gesammelt. Archivteile zählen zur jeweiligen äußeren Datei. 100 % bedeutet,
dass die ermittelten Dateien abgearbeitet wurden; Warnungen und Lesefehler
bleiben zu beachten. Die Anzeige wird auch bei vorzeitigem Ende geschlossen
und verändert die Fundstellen in der Pipeline bzw. im CSV-Export nicht.
Mit der PowerShell-Einstellung `$ProgressPreference = 'SilentlyContinue'`
lässt sie sich deaktivieren.

Die Suche umfasst auch versteckte Dateien und Unterverzeichnisse.
Mit **`-AsObject`** steht die bisherige Pipeline-Ausgabe weiterhin zur
Verfügung, ohne die lesbaren Konsolenblöcke und die Konsolenzusammenfassung:

```powershell
.\Find-SensitiveData.ps1 -Path 'C:\Daten' -AsObject -NoReport |
    Select-Object Path, Line, Type, Value, Context, LineKind, Sheet, Cell
```

Objekte und automatische CSV-Berichte enthalten `Path`, `Line`, `Type`,
`Value`, `Context`, `LineKind` (`Text`, `Extracted` oder `Cell`) sowie
`Sheet` und `Cell`. Nicht verfügbare Blatt-/Zellangaben bleiben leer.
Auch im Objektmodus werden Berichte gespeichert, sofern `-NoReport` fehlt;
deren Pfade sind dann mit `-Verbose` sichtbar.
Werte sind standardmäßig vollständig maskiert. Erkannt werden typische
Zuweisungen von Passwörtern, Benutzernamen, Secrets und API-Keys, einzeilige
XML-Credentials, Basic-/Bearer-Header, private Schlüsselmarkierungen,
ausgewählte AWS-/GitHub-/Slack-Tokenformate, JWTs und Zugangsdaten in URLs.
Mit `-IncludeEmailAddresses` werden zusätzlich E-Mail-Adressen gemeldet.
Basic/Bearer wird nur im Kontext von `Authorization:` bzw.
`Proxy-Authorization:` erkannt, auch mit `=` oder als JSON-Feld.
Bezeichnungen wie „Visual Basic“ und alleinstehendes `Basic`/`Bearer`
erzeugen keinen Header-Treffer.

## Überprüfte Fundstellen ignorieren

Standardmäßig gilt ausschließlich diese UFT-Ausnahme: In einer Datei namens
`default.cfg` wird der Schlüssel `Password` im INI-Abschnitt `[RtsUserInfo]`
nicht als Verdachtsstelle ausgegeben. Dateiname, Abschnitt und Schlüssel
werden ohne Beachtung der Groß-/Kleinschreibung verglichen. Die INI-Zuweisung
mit `=` muss am Zeilenanfang stehen; Einrückung ist erlaubt. Andere Schlüssel,
andere Abschnitte und andere Dateinamen bleiben prüfbar. Die Regel gilt
auch für entsprechende Archivmitglieder. Sie ist eine bewusst konfigurierte
Ausnahme, keine automatische Bewertung eines Werts als ungefährlich.

Mit `-IgnoreRules` lässt sich die Liste ersetzen:

```powershell
$ignoreRules = @(
    @{
        Id = 'uft-rts-userinfo-password'
        FileName = 'default.cfg'
        Type = 'Credential-Zuweisung'
        Section = 'RtsUserInfo'
        Key = 'Password'
        Reason = 'Geprueftes UFT-Laufzeitmetadatum'
    }
)
.\Find-SensitiveData.ps1 -Path 'C:\Daten' -IgnoreRules $ignoreRules
```

Jede Regel benötigt `Id` (eindeutig), `FileName` (literaler Dateiname ohne
Pfad oder Wildcards), `Type` (exakter aktivierter Fundtyp) und `Reason`.
Zusätzlich ist mindestens eine Eingrenzung erforderlich:

| Feld | Bedeutung |
|---|---|
| `Section` | Exakter INI-Abschnitt, nur bei Zuweisungen am Zeilenanfang in lesbarem Originaltext |
| `Key` | Exakter Credential-Schlüssel, z. B. `Password`; keine Wildcards |
| `Line` | Positive Originalzeile; bei `Extracted` Extraktionszeile, bei `Cell` Excel-Zeilennummer |
| `Path` | PowerShell-Wildcard-Muster für den vollständigen Fundpfad, einschließlich `!`-Containerteilen |

Alle angegebenen Bedingungen müssen zutreffen. Bei Containerteilen bezeichnet
`FileName` deren letzten Namen, beispielsweise `default.cfg` oder
`sheet1.xml`. `Key` gilt für Credential-Zuweisungen und Excel-Schlüssel-/Wertpaare.
Ungültige Regeln brechen vor dem Scan mit einer ausdrücklichen Fehlermeldung ab.
Eigene Listen ersetzen die Standardregel vollständig; bei Bedarf diese
übernehmen und weitere Hashtables ergänzen. Alle Ausnahmen deaktivieren:

```powershell
.\Find-SensitiveData.ps1 -Path 'C:\Daten' -IgnoreRules @()
```

Ignorierte Fundstellen stehen in `scan.txt` mit Pfad, Zeile bzw. Zelladresse,
Fundtyp, Regel-ID und Grund, **ohne Wert oder Ausschnitt, auch mit
`-ShowSecrets`**. Sie zählen separat und erscheinen nicht in `findings.csv`
oder der Objektpipeline. Überlappende Detektoren desselben ignorierten Werts
werden ebenfalls unterdrückt; bei benachbarten echten Treffern wird der
ignorierte Wert im Klartextkontext geschwärzt. Regel-IDs und Gründe dürfen
selbst keine Geheimnisse enthalten. Die Konsole zeigt die Anzahl in der
Zusammenfassung; `-Verbose` zusätzlich die betroffenen Pfade und Regel-IDs.
Mit `-NoReport` entfällt der dauerhafte Nachweis.

## Lesbare Inhalte und Kodierungen

Alle Dateien werden zunächst unabhängig von ihrer Endung auf lesbaren
Textinhalt geprüft. Das gilt beispielsweise für `.mts`, unbekannte Endungen
und Dateien ohne Endung, ebenso für reine Textdateien mit einer irreführenden
Endung wie `.pdf`, `.docx` oder `.rar`. Es gibt keine Textdatei-Endungsliste.
Diese Prüfung gilt auch für Dateien innerhalb von Archiven; bestehende
Größenlimits, Verzeichnisausschlüsse und Kodierungsgrenzen bleiben erhalten.

Für die Leserwahl werden zunächst höchstens 4096 Bytes geprüft. Erkennbare
Binärdateien müssen dadurch nicht mehr vollständig eingelesen werden.
Textdateien werden zeilenweise gelesen, äußere ZIP-/Office-XML-Dateien direkt
aus dem Dateistream. Archivteile und Konverterausgaben können weiterhin
begrenzt im Speicher liegen; das Größenlimit ist kein RAM-Gesamtlimit.

UTF-8 sowie UTF-16/UTF-32 mit BOM werden ohne stilles Ersetzen ungültiger
Zeichen gelesen. Bei Text ohne BOM wird UTF-8 zunächst blockweise validiert
und der Stream anschließend für die zeilenweise Suche zurückgesetzt.
Das benötigt einen zusätzlichen Lesedurchlauf, verhindert aber doppelte oder
widersprüchliche Funde bei einem erst spät erkannten Kodierungswechsel.
Ist der Inhalt kein gültiges UTF-8, wird Windows-1252 **als Annahme** verwendet:
Eine Warnung und ein `Notice` im Bericht machen dies ausdrücklich sichtbar.
Diese Annahme ist keine zuverlässige Erkennung aller historischen Kodierungen.
Der Lauf endet dann mit Einschränkungen; allein der Kodierungshinweis zählt
jedoch nicht als Lesefehler oder als teilweise ausgewertete Datei.
Ungültige Inhalte mit UTF-BOM und ungültige UTF-8-Konverterausgaben erzeugen
einen Lesefehler statt verfälschter Klartextwerte.

## Dokumente und Archive

| Format | Voraussetzung und Umfang |
|---|---|
| Textdateien, unabhängig von der Endung | PowerShell/.NET; bisherige Mustererkennung |
| DOCX/DOCM/DOTX/DOTM | .NET-ZIP/XML; zusammengefügte Textläufe, einschließlich Kopf-/Fußzeilen und Kommentaren |
| XLSX/XLSM/XLTX/XLTM | .NET-ZIP/XML; Arbeitsblätter einschließlich versteckter Blätter, Shared Strings und Formeln |
| PPTX/PPTM/PPSX/PPSM/POTX/POTM | .NET-ZIP/XML; Folientexte und Notizen |
| ZIP | .NET-ZIP; auch Dokumente und weitere Archive darin |
| DOC/DOT/RTF | Lokal registriertes Microsoft Word |
| XLS/XLT/XLSB | Lokal registriertes Microsoft Excel; Zellwerte/Formeln, maximal eine Million Zellen pro Blatt |
| PPT/PPS/POT | Lokal registriertes Microsoft PowerPoint; Textfelder, Tabellen und Notizen |
| PDF | Poppler- oder Xpdf-kompatibles `pdftotext.exe` im `PATH`; nur vorhandene Textebene, kein OCR |
| 7z, RAR, TAR, GZ/GZIP, BZ2/BZIP2, XZ, TGZ, TBZ/TBZ2, TXZ, CAB, ARJ, LZMA, Z, ISO | `7z.exe`, `7zz.exe` oder `7za.exe`; das konkrete Format muss vom gefundenen Programm unterstützt werden |

Erkannte Binärsignaturen und tatsächliche PDF-/RTF-Dateien mit passender
Endung werden nicht als Klartext behandelt. Für die anschließende
Dokument-/Archivauswertung wird der Leser weiterhin anhand der Endung gewählt.
7-Zip wird zuerst unter `Program Files\7-Zip` und anschließend im `PATH`
gesucht. `7za.exe` unterstützt weniger Formate als das vollständige 7-Zip.
Fehlende Programme, Konverterfehler und verschlüsselte oder anderweitig nicht
prüfbare Inhalte erzeugen Warnungen bzw. Fehler, keine Entwarnung.
Das Skript nimmt keine Dateipasswörter entgegen und entschlüsselt keine Dateien.
Passwortdialoge der Office-Anwendungen können das Zeitlimit auslösen.

Archivnamen werden nicht als Zielpfade zum Entpacken verwendet. ZIP-Dateien
werden im Speicher gelesen, 7-Zip liefert einzelne Inhalte über die
Standardausgabe. Benötigt ein verschachteltes Dokument einen lokalen
Konverter, wird es unter einem zufälligen Namen in einem zugriffsbeschränkten
temporären Verzeichnis abgelegt und anschließend gelöscht. Ein erzwungener
Abbruch kann temporäre Dateien zurücklassen; Löschfehler werden gemeldet.
Sicheres Überschreiben gelöschter Daten wird nicht zugesichert.

Die Fundstelle hat innerhalb eines Containers beispielsweise den Pfad
`C:\Daten\backup.zip!bericht.docx!word/document.xml`.
`Line` bezieht sich bei `LineKind = Extracted` auf die erzeugte Textebene,
nicht auf eine PDF-Seite oder sichtbare Office-Zeilennummer.

Excel-Funde erhalten `LineKind = Cell`, die tatsächliche Excel-Zeilennummer
in `Line` und eine Adresse wie `D20` oder `AA7:AB7` in `Cell`.
Bei über Excel gelesenen XLS/XLT/XLSB-Dateien steht außerdem der Blattname
in `Sheet`. Bei Office-XML bleibt dieser derzeit leer; stattdessen nennt
der Fundpfad den konkreten Arbeitsblatt-XML-Teil.

Nichtleere Zellen werden einzeln geprüft. Zusätzlich werden nur direkt
benachbarte, nichtleere Schlüssel-/Wertzellen ausgewertet, wenn die linke
Zelle ausschließlich einen bekannten Credential-Schlüssel enthält
(optional mit Anführungszeichen und `:`/`=`). Der vollständige rechte Zellwert
bleibt erhalten. Leere Zwischenzellen werden nicht mit künstlichen `=`
überbrückt. Mehrfachmeldungen aus verschiedenen Detektoren bzw. Shared
Strings und Arbeitsblättern bleiben möglich. Nicht lesbare Excel-Dateien
oder ungültige Extraktionsmetadaten bleiben ausdrücklich ungeprüft bzw.
fehlerhaft; nicht ausgewertete Kommentare, Zeichnungsobjekte oder andere
Blatttypen werden als Einschränkung ausgewiesen.

### Hinweise zu älteren Office-Dateien

`Read-LegacyOffice.ps1` ist ein interner Hilfsprozess und muss neben dem
Hauptskript liegen. Er verwendet Windows PowerShell im STA-Modus und öffnet
Dateien schreibgeschützt. VBA-Makros werden über `AutomationSecurity`
deaktiviert; Word-Linkaktualisierung und Excel-Ereignisse/Linkaktualisierung
werden abgeschaltet. Eine bereits laufende Instanz der jeweiligen
Office-Anwendung führt zum Überspringen der Datei, damit bestehende
Benutzersitzungen nicht verwendet oder geschlossen werden.

**Office-Automatisierung ist keine Sandbox.** Add-ins, alte Excel-4-Makros,
eingebettete Objekte und externe Ressourcen können zusätzliche Risiken oder
Rückfragen verursachen. Nur vertrauenswürdige Altdateien auf diese Weise
prüfen. Bei einem Zeitlimit wird der Hilfsprozess beendet; eine blockierte
Office-Anwendung kann zurückbleiben und muss gegebenenfalls manuell geschlossen
werden. Nicht registrierte, nicht lizenzierte oder nicht betriebsbereite
Office-Installationen können nicht zur Extraktion verwendet werden.
VBA-Code wird nicht ausgewertet. Eingebettete OLE-Objekte, Bilder, Diagramme und
SmartArt werden nicht vollständig inhaltlich erschlossen. Office-XML wird ohne Office-Aufruf und ohne
Makroausführung gelesen; XML-DTDs und externe XML-Entitäten sind deaktiviert.

## Klartext und Export

Klartextausgabe nur bei Bedarf aktivieren; sie betrifft Konsole **und**
automatische Berichte:

```powershell
.\Find-SensitiveData.ps1 -Path 'C:\Daten' -ShowSecrets
```

Für einen eigenen Pipeline-Export explizit den Objektmodus verwenden:

```powershell
.\Find-SensitiveData.ps1 -Path 'C:\Daten' -AsObject -NoReport |
    Export-Csv -LiteralPath 'C:\Berichte\fundstellen.csv' -NoTypeInformation -Encoding UTF8
```

Bei diesem eigenen Export muss das Zielverzeichnis bereits existieren.
Klartextberichte, Konsolenausgaben und Transkripte
enthalten möglicherweise Zugangsdaten: Zugriff beschränken, nicht in Git
aufnehmen und nicht ungeschützt weitergeben. Auch Pfade können sensibel sein.

Grenzen und Filter:

- Standardmäßig sind `.git`, `.venv`, `venv` und `node_modules` ausgeschlossen.
  `-ExcludeDirectory @()` hebt diese Ausschlüsse auf; eigene Namen ersetzen
  die Standardliste, beispielsweise `-ExcludeDirectory @('.git', 'Archiv')`.
- Symbolische Links und Junctions werden nicht verfolgt.
- Dateien über 20 MB werden mit Warnung übersprungen; anpassbar über
  `-MaxFileSizeMB`. Das Limit gilt auch je entpacktem Eintrag und für
  Konverterausgaben. Lesefehler werden als PowerShell-Fehler gemeldet.
- Pro äußerer Datei sind standardmäßig maximal drei Containerebenen
  (`-MaxArchiveDepth`, einschließlich Office-ZIP), 2000 Archiveinträge
  (`-MaxArchiveEntries`) und insgesamt 100 MB entpackte Daten
  (`-MaxExpandedSizeMB`) erlaubt. Verschachtelte Archive teilen sich das
  Budget; mehrfaches Entpacken wird mehrfach gezählt.
- Pro externem Programmaufruf gelten maximal 60 Sekunden
  (`-ToolTimeoutSeconds`). Das ist kein Zeitlimit für den gesamten Suchlauf.
- Binärdateien mit Nullbytes in der Anfangsprobe werden übersprungen.
  UTF-8 sowie UTF-16/UTF-32 mit BOM werden unterstützt; bei ungültigem UTF-8
  ohne BOM wird Windows-1252 mit Warnung angenommen. Andere Kodierungen
  können falsch interpretiert werden, UTF-16 ohne BOM wird häufig als binär
  gewertet.
- Verschlüsselte Inhalte, Bildtexte und über mehrere Zeilen verteilte
  Zuweisungen werden nicht erkannt. Defekte oder nicht unterstützte Formate
  werden nicht repariert.
- `-Verbose` zeigt ausgeschlossene Einträge und eine Zusammenfassung.
  Die Suche basiert auf Mustern, nicht auf einer vollständigen Geheimnis-
  oder personenbezogenen Datenerkennung. Fehlalarme sind möglich, auch bei
  Beispielen, Variablenreferenzen oder Kommentaren. Keine Treffer bedeuten
  nicht, dass keine sensiblen Daten vorhanden sind.

Die isolierten Tests verwenden ausschließlich künstliche Daten:

```powershell
.\tests\Test-FindSensitiveData.ps1
```

Optional zusätzlich mit installierten, derzeit nicht laufenden
Office-Anwendungen echte DOC-/XLS-/PPT-Testdateien erzeugen und prüfen:

```powershell
powershell.exe -NoProfile -STA -File .\tests\Test-FindSensitiveData.ps1 -IncludeOfficeIntegration
```
