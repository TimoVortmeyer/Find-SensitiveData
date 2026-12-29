# Find-SensitiveData

`Find-SensitiveData.ps1` läuft unter Windows mit Windows PowerShell 5.1 oder
PowerShell 7. Textdateien, moderne Office-Dateien und ZIP benötigen keine
Zusatzprogramme. Andere Formate werden mit vorhandenen lokalen Programmen
ausgewertet. Es werden keine Programme installiert und keine Inhalte an einen
Onlinedienst gesendet.

Im Verzeichnis dieses Skripts ausführen:

```powershell
.\Find-SensitiveData.ps1 -Path 'C:\Daten' -Verbose |
    Format-Table -AutoSize
```

Die Suche umfasst auch versteckte Dateien und Unterverzeichnisse. Fundstellen
werden als Objekte mit `Path`, `Line`, `Type` und `Value` ausgegeben.
Werte sind standardmäßig vollständig maskiert. Erkannt werden typische
Zuweisungen von Passwörtern, Benutzernamen, Secrets und API-Keys, einzeilige
XML-Credentials, Basic-/Bearer-Header, private Schlüsselmarkierungen,
ausgewählte AWS-/GitHub-/Slack-Tokenformate, JWTs und Zugangsdaten in URLs.
Mit `-IncludeEmailAddresses` werden zusätzlich E-Mail-Adressen gemeldet.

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

Die Auswahl der Dokument-/Archivleser erfolgt anhand der Dateiendung.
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
`Line` bezieht sich bei extrahierten Dokumenten auf die erzeugte Textebene,
nicht auf eine PDF-Seite, Excel-Zelladresse oder sichtbare Office-Zeilennummer.
Excel-Zellen einer Zeile werden mit ` = ` verbunden, damit benachbarte
Schlüssel-/Wertzellen wie `password` und `geheim` erkannt werden können.
Das kann zusätzliche Fehlalarme erzeugen. Mehrfach gemeldete Werte, etwa aus
Shared Strings und Arbeitsblättern, sind möglich.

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

Klartextausgabe und CSV-Export nur bei Bedarf aktivieren:

```powershell
.\Find-SensitiveData.ps1 -Path 'C:\Daten' -ShowSecrets |
    Export-Csv -LiteralPath 'C:\Berichte\fundstellen.csv' -NoTypeInformation -Encoding UTF8
```

Das Berichtsverzeichnis muss bereits existieren und sollte außerhalb des
Suchverzeichnisses liegen. Klartextberichte, Konsolenausgaben und Transkripte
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
  UTF-8 sowie UTF-16/UTF-32 mit BOM werden unterstützt; andere Kodierungen
  werden nur eingeschränkt erkannt, UTF-16 ohne BOM häufig als binär gewertet.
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
