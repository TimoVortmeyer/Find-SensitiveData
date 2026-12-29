<#
.SYNOPSIS
Searches a directory tree for potentially sensitive data.
.DESCRIPTION
Displays findings and a summary; saves TXT/CSV reports outside the search tree.
AsObject returns finding objects instead. Values are masked unless ShowSecrets is supplied.
Reads text, Office XML and ZIP using .NET. Other formats use installed local tools.
Encrypted files are not decrypted. No programs are downloaded or installed.
Requires Windows PowerShell 5.1 or PowerShell 7.
.EXAMPLE
.\Find-SensitiveData.ps1 -Path 'C:\Data'
.EXAMPLE
.\Find-SensitiveData.ps1 -Path 'C:\Data' -AsObject -NoReport -ShowSecrets |
    Export-Csv -LiteralPath 'C:\Reports\findings.csv' -NoTypeInformation -Encoding UTF8
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Path,

    [switch]$ShowSecrets,

    [switch]$AsObject,

    [switch]$NoReport,

    [ValidateNotNullOrEmpty()]
    [string]$ReportDirectory,

    [switch]$IncludeEmailAddresses,

    [ValidateRange(1, 2048)]
    [int]$MaxFileSizeMB = 20,

    [string[]]$ExcludeDirectory = @('.git', '.venv', 'venv', 'node_modules'),

    [ValidateRange(1, 10)]
    [int]$MaxArchiveDepth = 3,

    [ValidateRange(1, 100000)]
    [int]$MaxArchiveEntries = 2000,

    [ValidateRange(1, 2048)]
    [int]$MaxExpandedSizeMB = 100,

    [ValidateRange(1, 600)]
    [int]$ToolTimeoutSeconds = 60
)

Set-StrictMode -Version Latest

$root = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
if ($root.PSProvider.Name -ne 'FileSystem' -or -not $root.PSIsContainer) {
    throw 'Path muss ein Dateisystem-Verzeichnis sein.'
}
if ($root.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw 'Das Startverzeichnis darf kein symbolischer Link oder Junction sein.'
}

$assignmentPattern = @'
(?ix)
(?<![\w-])
["']?(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|username|user[_-]?id)["']?
\s*[:=]\s*
(?:"(?<value>[^"\r\n]+)"|'(?<value>[^'\r\n]+)'|(?<value>[^\s;,\#<>"'`]+))
'@
$xmlPattern = @'
(?ix)
<(?<tag>(?:[\w.-]+:)?(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token|username))
\b[^>]*>\s*(?<value>[^<\r\n]*\S[^<\r\n]*?)\s*</\k<tag>\s*>
'@
$rules = @(
    @{ Type = 'Credential-Zuweisung'; Pattern = $assignmentPattern },
    @{ Type = 'XML-Credential'; Pattern = $xmlPattern },
    @{
        Type = 'Authorization-Header'
        Pattern = '(?i)\b(?:Bearer|Basic)\s+(?<value>[A-Za-z0-9._~+/\x2d]+=*)'
    },
    @{
        Type = 'Privater Schluessel'
        Pattern = '(?<value>-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)'
    },
    @{
        Type = 'Bekanntes Tokenformat'
        Pattern = '(?<![\w])(?<value>(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})(?![\w])'
    },
    @{
        Type = 'JWT'
        Pattern = '(?<![\w])(?<value>eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)(?![\w])'
    },
    @{
        Type = 'URL-Zugangsdaten'
        Pattern = '(?i)\b[a-z][a-z0-9+.-]*://(?<value>[^/\s:@]+:[^/\s@]+)@'
    }
)
if ($IncludeEmailAddresses) {
    $rules += @{
        Type = 'E-Mail-Adresse'
        Pattern = '(?i)(?<value>[a-z0-9.!#$%&''*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,})'
    }
}
foreach ($rule in $rules) {
    $rule.Regex = [regex]::new(
        $rule.Pattern,
        [System.Text.RegularExpressions.RegexOptions]::CultureInvariant,
        [TimeSpan]::FromSeconds(2)
    )
}

Add-Type -AssemblyName System.IO.Compression
$maxBytes = [long]$MaxFileSizeMB * 1MB
$stats = @{ Scanned = 0; Skipped = 0; Findings = 0 }
$files = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
$progressClock = [System.Diagnostics.Stopwatch]::StartNew()
$progress = @{ Collecting = $true; Processed = 0; LastUpdate = -200L }
$startedAt = [DateTimeOffset]::Now
$endedAt = $null
$scanFinished = $false
$currentFile = $null
$fileCounts = @{ Evaluated = 0; Partial = 0; Skipped = 0; Errors = 0; ExcludedDirectories = 0 }
$findingCounts = @{}
$issues = [System.Collections.Generic.List[object]]::new()
$filesWithFindings = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$reportPaths = $null
$reportFailed = $false
$reportWriters = @{ Text = $null; Csv = $null }
$reportBuffer = [System.Collections.Generic.List[object]]::new()
$reportLastFlush = 0L
$csvOptions = @{ UseCulture = $true }
if ($PSVersionTable.PSVersion.Major -lt 6) { $csvOptions.NoTypeInformation = $true }
$strictUtf8 = [System.Text.UTF8Encoding]::new($true, $true)
$officeExtensions = @('.docx', '.docm', '.dotx', '.dotm', '.xlsx', '.xlsm',
    '.xltx', '.xltm', '.pptx', '.pptm', '.ppsx', '.ppsm', '.potx', '.potm')
$archiveExtensions = @('.7z', '.rar', '.tar', '.gz', '.gzip', '.bz2', '.bzip2',
    '.xz', '.tgz', '.tbz', '.tbz2', '.txz', '.cab', '.arj', '.lzma', '.z', '.iso')
$legacyKinds = @{
    '.doc' = 'Word'; '.dot' = 'Word'; '.rtf' = 'Word'
    '.xls' = 'Excel'; '.xlt' = 'Excel'; '.xlsb' = 'Excel'
    '.ppt' = 'PowerPoint'; '.pps' = 'PowerPoint'; '.pot' = 'PowerPoint'
}
$officePrograms = @{ Word = 'WINWORD'; Excel = 'EXCEL'; PowerPoint = 'POWERPNT' }
$officeAvailable = @{}
$scratch = $null

function Find-LocalTool {
    param([string[]]$Names, [string[]]$Candidates = @())
    foreach ($candidate in $Candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    foreach ($name in $Names) {
        $command = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($null -ne $command) {
            return $command.Source
        }
    }
    return $null
}

$sevenZipCandidates = @()
foreach ($programFiles in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
    if ($programFiles) {
        $sevenZipCandidates += Join-Path $programFiles '7-Zip\7z.exe'
    }
}
$sevenZip = Find-LocalTool -Names @('7z.exe', '7zz.exe', '7za.exe') -Candidates $sevenZipCandidates
$pdfToText = Find-LocalTool -Names @('pdftotext.exe')
Write-Verbose "7-Zip: $sevenZip; pdftotext: $pdfToText"

function Write-Skipped {
    param([string]$Source, [string]$Reason)
    $stats.Skipped++
    Add-ScanIssue -Source $Source -Reason $Reason -Category 'Skipped'
    Write-Warning "${Reason}: $Source"
}

function Add-ScanIssue {
    param([string]$Source, [string]$Reason, [ValidateSet('Skipped', 'Excluded', 'Error', 'Notice')][string]$Category)
    $issues.Add([pscustomobject]@{ Path = $Source; Reason = $Reason; Category = $Category })
    if ($null -ne $currentFile -and $Category -notin @('Excluded', 'Notice')) {
        $currentFile.Incomplete = $true
        if ($Category -eq 'Error') { $currentFile.Failed = $true }
    }
}

function New-PrivateDirectory {
    param([string]$Directory)
    $created = New-Item -ItemType Directory -Path $Directory -ErrorAction Stop
    $security = [System.Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true, $false)
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $identity, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'
    )
    $security.AddAccessRule($rule)
    Set-Acl -LiteralPath $created.FullName -AclObject $security -ErrorAction Stop
    return $created.FullName
}

function Test-InSearchTree {
    param([string]$Directory)
    $searchRoot = $root.FullName.TrimEnd('\') + '\'
    $candidate = [System.IO.Path]::GetFullPath($Directory).TrimEnd('\') + '\'
    return $candidate.StartsWith($searchRoot, [System.StringComparison]::OrdinalIgnoreCase)
}

function Initialize-Reports {
    if ($NoReport) {
        if ($ReportDirectory) {
            throw 'NoReport und ReportDirectory koennen nicht kombiniert werden.'
        }
        return
    }
    $base = $ReportDirectory
    if (-not $base) {
        $candidates = @(
            (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Find-SensitiveData-Reports'),
            (Join-Path $env:LOCALAPPDATA 'Find-SensitiveData\Reports')
        )
        foreach ($candidate in $candidates) {
            if (-not (Test-InSearchTree $candidate)) { $base = $candidate; break }
        }
        if (-not $base) {
            throw 'Kein Berichtsverzeichnis ausserhalb des Suchbaums gefunden. ReportDirectory oder NoReport angeben.'
        }
    }
    $base = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($base)
    if (Test-InSearchTree $base) {
        throw 'ReportDirectory muss ausserhalb des Suchverzeichnisses liegen.'
    }
    $null = [System.IO.Directory]::CreateDirectory($base)
    $runName = 'scan-' + $startedAt.ToString('yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $directory = New-PrivateDirectory (Join-Path $base $runName)
    $script:reportPaths = @{
        Text = Join-Path $directory 'scan.txt'
        Csv = Join-Path $directory 'findings.csv'
    }
    try {
        $encoding = [System.Text.UTF8Encoding]::new($true)
        $reportWriters.Text = [System.IO.StreamWriter]::new($reportPaths.Text, $false, $encoding)
        $reportWriters.Csv = [System.IO.StreamWriter]::new($reportPaths.Csv, $false, $encoding)
        $schema = [pscustomobject][ordered]@{
            Path = $null; Line = $null; Type = $null; Value = $null; Context = $null; LineKind = $null
        }
        $header = $schema | ConvertTo-Csv @csvOptions | Select-Object -First 1
        $reportWriters.Csv.WriteLine($header)
        $reportWriters.Text.WriteLine('Status: LAEUFT / UNVOLLSTAENDIG - Abschlussstatus siehe Zusammenfassung am Ende.')
        $reportWriters.Text.WriteLine("Suchverzeichnis: $($root.FullName)")
        $reportWriters.Text.WriteLine('================ KONKRETE FUNDSTELLEN ================')
        Write-ScanReport -Flush
    }
    catch [System.IO.IOException], [System.UnauthorizedAccessException] {
        Set-ReportFailure $_.Exception
        throw
    }
}

function Set-ReportFailure {
    param([System.Exception]$Failure)
    if (-not $script:reportFailed) {
        $script:reportFailed = $true
        Add-ScanIssue $reportPaths.Text "Berichte nicht vollstaendig gespeichert ($($Failure.GetType().Name))" 'Error'
    }
}

function Write-ScanReport {
    param($Finding, [switch]$Flush)
    if ($null -eq $reportPaths -or $reportFailed) { return }
    try {
        if ($null -ne $Finding) {
            $reportBuffer.Add($Finding)
            foreach ($line in (Get-FindingLines $Finding $stats.Findings)) {
                $reportWriters.Text.WriteLine($line)
            }
        }
        if ($Flush -or $reportBuffer.Count -ge 128 -or
            $progressClock.ElapsedMilliseconds - $reportLastFlush -ge 1000) {
            if ($reportBuffer.Count -gt 0) {
                & {
                    foreach ($record in $reportBuffer) {
                        $row = [ordered]@{}
                        foreach ($column in @('Path', 'Line', 'Type', 'Value', 'Context', 'LineKind')) {
                            $value = $record.$column
                            if ($value -is [string] -and $value -match '^\s*[=+@-]') { $value = "'" + $value }
                            $row[$column] = $value
                        }
                        [pscustomobject]$row
                    }
                } | ConvertTo-Csv @csvOptions | Select-Object -Skip 1 |
                    ForEach-Object { $reportWriters.Csv.WriteLine($_) }
                $reportBuffer.Clear()
            }
            $reportWriters.Csv.Flush()
            $reportWriters.Text.Flush()
            $script:reportLastFlush = $progressClock.ElapsedMilliseconds
        }
    }
    catch [System.IO.IOException], [System.UnauthorizedAccessException] {
        Set-ReportFailure $_.Exception
        throw
    }
}

function Get-FindingContext {
    param([string]$Line, [System.Text.RegularExpressions.Match]$Match, [string]$Type)
    if ($ShowSecrets) {
        $start = [Math]::Max(0, $Match.Index - 60)
        $text = $Line.Substring($start, [Math]::Min(200, $Line.Length - $start))
        if ($start -gt 0) { $text = '... ' + $text }
        if ($start + 200 -lt $Line.Length) { $text += ' ...' }
    }
    elseif ($Type -eq 'XML-Credential') {
        $tag = $Match.Groups['tag'].Value
        $text = "<$tag>[MASKIERT]</$tag>"
    }
    else {
        # Unrelated line content is only exposed when plaintext was explicitly requested.
        $value = $Match.Groups['value']
        $text = $Match.Value.Remove($value.Index - $Match.Index, $value.Length).Insert(
            $value.Index - $Match.Index, '[MASKIERT]'
        )
        if ($text.Length -gt 200) { $text = $text.Substring(0, 200) + ' ...' }
        $text = '... ' + $text + ' ...'
    }
    $text = [regex]::Replace($text, '[\x00-\x1F\x7F]', ' ')
    if ($text.Length -gt 212) { $text = $text.Substring(0, 208) + ' ...' }
    return $text
}

function Get-FindingLines {
    param($Finding, [int]$Number)
    ''
    "[Fund $Number] Moegliche sensible Daten"
    "Fundstelle: $($Finding.Path)"
    if ($Finding.LineKind -eq 'Extracted') {
        "Extraktionszeile: $($Finding.Line) (keine Originalseite oder Zelladresse)"
    }
    else { "Zeile:      $($Finding.Line)" }
    "Typ:        $($Finding.Type)"
    "Ausschnitt: $($Finding.Context)"
}

function Get-SummaryLines {
    ''
    '================ SCAN-ZUSAMMENFASSUNG ================'
    $state = 'Abgeschlossen'
    if (-not $scanFinished) { $state = 'ABGEBROCHEN / UNVOLLSTAENDIG' }
    elseif (@($issues | Where-Object Category -ne 'Excluded').Count -gt 0) {
        $state = 'Mit Einschraenkungen beendet'
    }
    "Status:                     $state"
    "Suchverzeichnis:            $($root.FullName)"
    "Beginn:                     $($startedAt.ToString('yyyy-MM-dd HH:mm:ss zzz'))"
    "Ende:                       $($endedAt.ToString('yyyy-MM-dd HH:mm:ss zzz'))"
    "Laufzeit:                   $($progressClock.Elapsed.ToString('g'))"
    ''
    "Dateien ermittelt:          $($files.Count)"
    "Dateien ausgewertet:        $($fileCounts.Evaluated)"
    "Teilweise ausgewertet:      $($fileCounts.Partial)"
    "Nicht ausgewertet:          $($fileCounts.Skipped)"
    "Dateien mit Lesefehlern:    $($fileCounts.Errors)"
    "Nicht mehr bearbeitet:      $($files.Count - $fileCounts.Evaluated - $fileCounts.Partial - $fileCounts.Skipped - $fileCounts.Errors)"
    "Ausgeschlossene Ordner:     $($fileCounts.ExcludedDirectories)"
    "Ausgewertete Texteinheiten: $($stats.Scanned) (inklusive Dokument-/Archivteilen)"
    ''
    "Dateien mit Fundstellen:    $($filesWithFindings.Count) (aeussere Dateien)"
    "Verdaechtige Fundstellen:   $($stats.Findings)"
    'Fundtypen:'
    if ($stats.Findings -eq 0) { '  Keine Fundstellen erkannt.' }
    foreach ($type in ($findingCounts.Keys | Sort-Object)) {
        "  ${type}: $($findingCounts[$type])"
    }
    ''
    "Pruefprobleme: $(@($issues | Where-Object Category -ne 'Excluded').Count); bewusste Ausschluesse: $(@($issues | Where-Object Category -eq 'Excluded').Count)"
    foreach ($issue in $issues) {
        "  [$($issue.Category)] $($issue.Path)"
        "    Grund: $($issue.Reason)"
    }
    ''
    'Treffer sind Verdachtsfaelle. Keine Treffer bedeuten keine vollstaendige Entwarnung.'
    if (-not $ShowSecrets) {
        'Werte sind maskiert; Ausschnitte enthalten nur den erkannten Ausdruck, nicht die ganze Zeile.'
    }
    if ($reportFailed) { "BERICHTSSPEICHERUNG FEHLGESCHLAGEN; unvollstaendige Dateien moeglich: $($reportPaths.Text)" }
    elseif ($NoReport) { 'Berichte: deaktiviert (-NoReport).' }
    elseif ($null -eq $reportPaths) { 'Berichte: nicht initialisiert.' }
    else {
        "TXT-Bericht: $($reportPaths.Text)"
        "CSV-Bericht: $($reportPaths.Csv)"
    }
}

function Complete-ScanReport {
    try {
        if ($null -ne $reportPaths -and -not $reportFailed) {
            Write-ScanReport -Flush
            foreach ($line in (Get-SummaryLines)) { $reportWriters.Text.WriteLine($line) }
            $reportWriters.Text.Flush()
        }
    }
    catch [System.IO.IOException], [System.UnauthorizedAccessException] {
        Set-ReportFailure $_.Exception
    }
    finally {
        foreach ($writer in $reportWriters.Values) {
            if ($null -ne $writer) {
                try { $writer.Dispose() }
                catch [System.IO.IOException], [System.UnauthorizedAccessException] {
                    Set-ReportFailure $_.Exception
                }
            }
        }
        $reportBuffer.Clear()
    }
    $summary = @(Get-SummaryLines)
    if (-not $AsObject) { Write-Host ($summary -join [Environment]::NewLine) }
    if ($reportFailed) {
        Write-Error -Message "Berichte konnten nicht vollstaendig gespeichert werden: $($reportPaths.Text)" -Category WriteError -ErrorAction Stop
    }
    elseif ($null -ne $reportPaths) {
        Write-Verbose "TXT-Bericht: $($reportPaths.Text); CSV-Bericht: $($reportPaths.Csv)"
    }
}

function Write-ScanProgress {
    param([string]$Source, [switch]$Force, [switch]$Completed)
    if (-not $progressClock.IsRunning -or
        $ProgressPreference -in @('SilentlyContinue', 'Ignore')) {
        return
    }
    if ($Completed) {
        Write-Progress -Id 1 -Activity 'Sensible Daten suchen' -Completed
        return
    }
    $elapsed = $progressClock.ElapsedMilliseconds
    if (-not $Force -and $elapsed - $progress.LastUpdate -lt 200) { return }
    $progress.LastUpdate = $elapsed
    if ($progress.Collecting) {
        Write-Progress -Id 1 -Activity 'Sensible Daten suchen' `
            -Status "Dateien ermitteln: $($files.Count) gefunden" `
            -CurrentOperation $Source -PercentComplete -1
    }
    else {
        $percent = 100
        if ($files.Count -gt 0) {
            $percent = [int][Math]::Floor(100.0 * $progress.Processed / $files.Count)
        }
        Write-Progress -Id 1 -Activity 'Sensible Daten suchen' `
            -Status "Dateien: $($progress.Processed)/$($files.Count) | Fundstellen: $($stats.Findings)" `
            -CurrentOperation $Source -PercentComplete $percent
    }
}

function Read-LimitedBytes {
    param([System.IO.Stream]$Stream, [long]$Limit)
    $output = [System.IO.MemoryStream]::new()
    try {
        $buffer = [byte[]]::new(65536)
        while (($count = $Stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            if ($output.Length + $count -gt $Limit) {
                throw [System.IO.InvalidDataException]::new('Datenlimit ueberschritten.')
            }
            $output.Write($buffer, 0, $count)
        }
        return ,$output.ToArray()
    }
    finally {
        $output.Dispose()
    }
}

function Invoke-LocalProgram {
    param([string]$Program, [string[]]$ArgumentList, [long]$Limit = $maxBytes)
    $quoted = foreach ($argument in $ArgumentList) {
        '"' + [regex]::Replace(
            [regex]::Replace($argument, '(\\*)"', '$1$1\"'), '(\\+)$', '$1$1'
        ) + '"'
    }
    $process = [System.Diagnostics.Process]::new()
    $output = [System.IO.MemoryStream]::new()
    $started = $false
    try {
        $process.StartInfo.FileName = $Program
        $process.StartInfo.Arguments = $quoted -join ' '
        $process.StartInfo.UseShellExecute = $false
        $process.StartInfo.CreateNoWindow = $true
        $process.StartInfo.RedirectStandardOutput = $true
        $process.StartInfo.RedirectStandardError = $true
        $process.StartInfo.RedirectStandardInput = $true
        [void]$process.Start()
        $started = $true
        $process.StandardInput.Close()
        # Drain diagnostics without disclosing possible document contents.
        $process.BeginErrorReadLine()
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $buffer = [byte[]]::new(65536)
        while ($true) {
            $remaining = [int][Math]::Max(0, $ToolTimeoutSeconds * 1000 - $clock.ElapsedMilliseconds)
            if ($remaining -le 0) {
                throw [System.TimeoutException]::new('Konverter-Zeitlimit ueberschritten.')
            }
            $read = $process.StandardOutput.BaseStream.ReadAsync($buffer, 0, $buffer.Length)
            if (-not $read.Wait($remaining)) {
                throw [System.TimeoutException]::new('Konverter-Zeitlimit ueberschritten.')
            }
            $count = $read.GetAwaiter().GetResult()
            if ($count -eq 0) { break }
            if ($output.Length + $count -gt $Limit) {
                throw [System.IO.InvalidDataException]::new('Konverter-Ausgabe zu gross.')
            }
            $output.Write($buffer, 0, $count)
        }
        $remaining = [int][Math]::Max(0, $ToolTimeoutSeconds * 1000 - $clock.ElapsedMilliseconds)
        if (-not $process.WaitForExit($remaining)) {
            throw [System.TimeoutException]::new('Konverter-Zeitlimit ueberschritten.')
        }
        if ($process.ExitCode -ne 0) {
            throw [System.IO.InvalidDataException]::new("Konverter-Exitcode: $($process.ExitCode)")
        }
        return ,$output.ToArray()
    }
    finally {
        if ($started -and -not $process.HasExited) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
        }
        $process.Dispose()
        $output.Dispose()
    }
}

function Get-ScratchFile {
    param([byte[]]$Bytes, [string]$Extension)
    if ($null -eq $script:scratch) {
        $script:scratch = Join-Path ([System.IO.Path]::GetTempPath()) (
            'Find-SensitiveData-' + [guid]::NewGuid().ToString('N')
        )
        $null = New-PrivateDirectory $script:scratch
    }
    $file = Join-Path $script:scratch ([guid]::NewGuid().ToString('N') + $Extension)
    [System.IO.File]::WriteAllBytes($file, $Bytes)
    return $file
}

function Find-InText {
    param([string]$Text, [string]$Source, [switch]$Extracted)
    $reader = [System.IO.StringReader]::new($Text)
    try { Find-InReader -Reader $reader -Source $Source -Extracted:$Extracted }
    finally { $reader.Dispose() }
}

function Find-InReader {
    param([System.IO.TextReader]$Reader, [string]$Source, [switch]$Extracted)
    Write-ScanProgress -Source $Source
    $line = $Reader.ReadLine()
    if ($null -ne $currentFile) { $currentFile.HadText = $true }
    $lineNumber = 0
    while ($null -ne $line) {
        $lineNumber++
        if ($lineNumber % 256 -eq 0) {
            Write-ScanProgress -Source $Source
            if ($null -ne $reportPaths) { Write-ScanReport }
        }
        foreach ($rule in $rules) {
            foreach ($match in $rule.Regex.Matches($line)) {
                $stats.Findings++
                if (-not $findingCounts.ContainsKey($rule.Type)) { $findingCounts[$rule.Type] = 0 }
                $findingCounts[$rule.Type]++
                $value = '[MASKIERT]'
                if ($ShowSecrets) { $value = $match.Groups['value'].Value }
                $finding = [pscustomobject][ordered]@{
                    Path = $Source
                    Line = $lineNumber
                    Type = $rule.Type
                    Value = $value
                    Context = Get-FindingContext -Line $line -Match $match -Type $rule.Type
                    LineKind = $(if ($Extracted) { 'Extracted' } else { 'Text' })
                }
                if ($null -ne $currentFile) { [void]$filesWithFindings.Add($currentFile.Path) }
                if ($null -ne $reportPaths) { Write-ScanReport -Finding $finding }
                if ($AsObject) { $finding }
                else { Write-Host ((Get-FindingLines $finding $stats.Findings) -join [Environment]::NewLine) }
            }
        }
        $line = $Reader.ReadLine()
    }
    $stats.Scanned++
}

function Get-TextEncoding {
    param([System.IO.Stream]$Stream, [string]$Extension, [string]$Source)
    if ($Stream.Length -gt $maxBytes) {
        throw [System.IO.InvalidDataException]::new('Datenlimit ueberschritten.')
    }
    $Stream.Position = 0
    try {
        $probe = [byte[]]::new(4096)
        $length = 0
        while ($length -lt $probe.Length) {
            $count = $Stream.Read($probe, $length, $probe.Length - $length)
            if ($count -eq 0) { break }
            $length += $count
        }
        $prefix = [System.BitConverter]::ToString($probe, 0, [Math]::Min(8, $length))
        if ($prefix -match '^(50-4B-(03-04|05-06|07-08)|37-7A-BC-AF-27-1C|52-61-72-21-1A-07|1F-(8B|9D|A0)|42-5A-68|FD-37-7A-58-5A-00|4D-53-43-46|60-EA|D0-CF-11-E0-A1-B1-1A-E1)') {
            return $null
        }
        $encoding = $strictUtf8
        $bomLength = 0
        if ($prefix.StartsWith('FF-FE-00-00')) {
            $encoding = [System.Text.UTF32Encoding]::new($false, $true, $true)
            $bomLength = 4
        }
        elseif ($prefix.StartsWith('00-00-FE-FF')) {
            $encoding = [System.Text.UTF32Encoding]::new($true, $true, $true)
            $bomLength = 4
        }
        elseif ($prefix.StartsWith('FF-FE')) {
            $encoding = [System.Text.UnicodeEncoding]::new($false, $true, $true)
            $bomLength = 2
        }
        elseif ($prefix.StartsWith('FE-FF')) {
            $encoding = [System.Text.UnicodeEncoding]::new($true, $true, $true)
            $bomLength = 2
        }
        elseif ($prefix.StartsWith('EF-BB-BF')) { $bomLength = 3 }
        if ($bomLength -eq 0) {
            for ($i = 0; $i -lt $length; $i++) {
                if ($probe[$i] -eq 0) { return $null }
            }
        }
        if ($Extension -in @('.pdf', '.rtf')) {
            $previewEncoding = [System.Text.Encoding]::GetEncoding($encoding.CodePage)
            $preview = $previewEncoding.GetString($probe, $bomLength, $length - $bomLength).TrimStart()
            if (($Extension -eq '.pdf' -and $preview.StartsWith('%PDF-')) -or
                ($Extension -eq '.rtf' -and $preview.StartsWith('{\rtf'))) {
                return $null
            }
        }
        if ($bomLength -eq 0) {
            # Validate before emitting findings: a late fallback must not duplicate earlier matches.
            try {
                if ($Stream.Length -le $probe.Length) {
                    [void]$strictUtf8.GetCharCount($probe, 0, $length)
                }
                else {
                    $Stream.Position = 0
                    $decoder = $strictUtf8.GetDecoder()
                    $buffer = [byte[]]::new(65536)
                    $characters = [char[]]::new($strictUtf8.GetMaxCharCount($buffer.Length))
                    while (($count = $Stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                        [void]$decoder.GetChars($buffer, 0, $count, $characters, 0, $false)
                    }
                    [void]$decoder.GetChars($buffer, 0, 0, $characters, 0, $true)
                }
            }
            catch [System.Text.DecoderFallbackException] {
                $encoding = [System.Text.Encoding]::GetEncoding(
                    1252, [System.Text.EncoderFallback]::ExceptionFallback,
                    [System.Text.DecoderFallback]::ExceptionFallback
                )
                $reason = 'Kein gueltiges UTF-8 ohne BOM; Windows-1252 angenommen'
                Add-ScanIssue $Source $reason 'Notice'
                Write-Warning "${reason}: $Source"
            }
        }
        return $encoding
    }
    finally { $Stream.Position = 0 }
}

function Read-SafeXml {
    param([byte[]]$Bytes)
    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = $maxBytes
    $stream = [System.IO.MemoryStream]::new($Bytes, $false)
    $reader = [System.Xml.XmlReader]::Create($stream, $settings)
    try {
        $xml = [System.Xml.XmlDocument]::new()
        $xml.XmlResolver = $null
        $xml.Load($reader)
        return ,$xml
    }
    finally {
        $reader.Dispose()
        $stream.Dispose()
    }
}

function Read-ZipEntry {
    param($Entry, [hashtable]$Budget)
    if ($Entry.Length -gt $maxBytes -or $Entry.Length -gt $Budget.Remaining) {
        throw [System.IO.InvalidDataException]::new('Entpacklimit ueberschritten.')
    }
    $stream = $Entry.Open()
    try {
        $bytes = Read-LimitedBytes -Stream $stream -Limit ([Math]::Min($maxBytes, $Budget.Remaining))
        $Budget.Remaining -= $bytes.Length
        return ,$bytes
    }
    finally { $stream.Dispose() }
}

function Test-ExcludedEntry {
    param([string]$Name)
    foreach ($part in ($Name -split '[\\/]')) {
        if ($part -in $ExcludeDirectory) { return $true }
    }
    return $false
}

function Find-InOfficeXml {
    param([byte[]]$Bytes, [string]$Source, [string[]]$SharedStrings)
    $xml = Read-SafeXml $Bytes
    $lines = [System.Collections.Generic.List[string]]::new()
    $rows = $xml.SelectNodes('//*[local-name()="sheetData"]/*[local-name()="row"]')
    if ($rows.Count -gt 0) {
        foreach ($row in $rows) {
            $cells = foreach ($cell in $row.SelectNodes('./*[local-name()="c"]')) {
                $value = $cell.SelectSingleNode('./*[local-name()="v"]')
                $formula = $cell.SelectSingleNode('./*[local-name()="f"]')
                if ($cell.GetAttribute('t') -eq 's' -and $null -ne $value) {
                    $index = 0
                    if (-not [int]::TryParse($value.InnerText, [ref]$index) -or
                        $index -lt 0 -or $index -ge $SharedStrings.Count) {
                        throw [System.IO.InvalidDataException]::new('Ungueltige Shared-String-Referenz.')
                    }
                    $SharedStrings[$index]
                }
                elseif ($null -ne $formula) { $formula.InnerText }
                else { $cell.InnerText }
            }
            $lines.Add(($cells -join ' = '))
        }
    }
    else {
        $paragraphs = $xml.SelectNodes('//*[local-name()="p"]')
        if ($paragraphs.Count -gt 0) {
            foreach ($paragraph in $paragraphs) {
                $texts = foreach ($node in $paragraph.SelectNodes('.//*[local-name()="t" or local-name()="tab" or local-name()="br"]')) {
                    if ($node.LocalName -eq 't') { $node.InnerText } else { ' ' }
                }
                $lines.Add(($texts -join ''))
            }
        }
        else {
            foreach ($node in $xml.SelectNodes('//*[not(*)]/text() | //@*')) {
                $lines.Add($node.Value)
            }
        }
    }
    Find-InText -Text ($lines -join "`n") -Source $Source -Extracted
}

function Find-InZip {
    param([System.IO.Stream]$Stream, [string]$Source, [int]$Depth, [hashtable]$Budget, [bool]$Office)
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipArchive]::new(
            $Stream, [System.IO.Compression.ZipArchiveMode]::Read, $true
        )
        if ($zip.Entries.Count -gt $MaxArchiveEntries - $Budget.Entries) {
            throw [System.IO.InvalidDataException]::new('Zu viele Archiv-Eintraege.')
        }
        $Budget.Entries += $zip.Entries.Count
        $sharedStrings = @()
        if ($Office) {
            $sharedEntry = $zip.GetEntry('xl/sharedStrings.xml')
            if ($null -ne $sharedEntry) {
                $xml = Read-SafeXml (Read-ZipEntry $sharedEntry $Budget)
                $sharedStrings = @(
                    foreach ($item in $xml.SelectNodes('//*[local-name()="si"]')) {
                        ($item.SelectNodes('.//*[local-name()="t"]') |
                            ForEach-Object { $_.InnerText }) -join ''
                    }
                )
                Find-InText -Text ($sharedStrings -join "`n") -Source "$Source!xl/sharedStrings.xml" -Extracted
            }
        }
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName.EndsWith('/') -or ($Office -and $entry.FullName -eq 'xl/sharedStrings.xml')) {
                continue
            }
            $entrySource = "$Source!$($entry.FullName)"
            if ((($entry.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) {
                Write-Skipped $entrySource 'Symbolischer Link im Archiv'
                continue
            }
            if (Test-ExcludedEntry $entry.FullName) {
                $stats.Skipped++
                Add-ScanIssue $entrySource 'Konfigurierter Verzeichnisausschluss im Archiv' 'Excluded'
                Write-Verbose "Archivpfad ausgeschlossen: $entrySource"
                continue
            }
            try {
                $content = Read-ZipEntry $entry $Budget
                if ($Office -and $entry.FullName -match '\.(xml|rels)$') {
                    Find-InOfficeXml -Bytes $content -Source $entrySource -SharedStrings $sharedStrings
                }
                else {
                    Invoke-ScanContent -Bytes $content -Name $entry.FullName -Source $entrySource `
                        -Depth ($Depth + 1) -Budget $Budget
                }
            }
            catch [System.IO.InvalidDataException], [System.Xml.XmlException],
                  [System.IO.IOException], [System.NotSupportedException],
                  [System.Text.DecoderFallbackException] {
                if ($reportFailed) { throw }
                Write-Skipped $entrySource "Archivteil nicht vollstaendig geprueft ($($_.Exception.GetType().Name))"
            }
        }
    }
    finally {
        if ($null -ne $zip) { $zip.Dispose() }
    }
}

function Find-InExternalArchive {
    param([string]$File, [string]$Source, [int]$Depth, [hashtable]$Budget)
    $password = '-p' + [guid]::NewGuid().ToString('N')
    $listing = [System.Text.Encoding]::UTF8.GetString(
        (Invoke-LocalProgram $sevenZip @('l', '-slt', '-ba', '-sccUTF-8', $password, '--', $File))
    )
    $entries = @($listing -split '(?:\r?\n){2,}' | Where-Object { $_.Trim().Length -gt 0 })
    if ($entries.Count -gt $MaxArchiveEntries - $Budget.Entries) {
        throw [System.IO.InvalidDataException]::new('Zu viele Archiv-Eintraege.')
    }
    $Budget.Entries += $entries.Count
    $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($block in $entries) {
        $metadata = @{}
        foreach ($line in ($block -split '\r?\n')) {
            if ($line -match '^([^=]+?) = (.*)$') {
                if ($metadata.ContainsKey($matches[1])) {
                    throw [System.IO.InvalidDataException]::new('Mehrdeutige Archivliste.')
                }
                $metadata[$matches[1]] = $matches[2]
            }
        }
        if (-not $metadata.ContainsKey('Path')) {
            throw [System.IO.InvalidDataException]::new('Unbekanntes Archivlistenformat.')
        }
        $name = $metadata['Path']
        $entrySource = "$Source!$name"
        if (-not $names.Add($name)) {
            Write-Skipped $entrySource 'Doppelter Archivname; nicht eindeutig extrahierbar'
            continue
        }
        if (($metadata.ContainsKey('Folder') -and $metadata['Folder'] -eq '+') -or
            ($metadata.ContainsKey('Attributes') -and $metadata['Attributes'] -match '^D')) { continue }
        if (($metadata.ContainsKey('Symbolic Link') -and $metadata['Symbolic Link']) -or
            ($metadata.ContainsKey('Hard Link') -and $metadata['Hard Link'])) {
            Write-Skipped $entrySource 'Link im Archiv'
            continue
        }
        if (Test-ExcludedEntry $name) {
            $stats.Skipped++
            Add-ScanIssue $entrySource 'Konfigurierter Verzeichnisausschluss im Archiv' 'Excluded'
            Write-Verbose "Archivpfad ausgeschlossen: $entrySource"
            continue
        }
        $size = [long]0
        if (-not $metadata.ContainsKey('Size') -or
            -not [long]::TryParse($metadata['Size'], [ref]$size) -or $size -lt 0) {
            Write-Skipped $entrySource 'Archivgroesse unbekannt'
            continue
        }
        if ($size -gt $maxBytes -or $size -gt $Budget.Remaining) {
            Write-Skipped $entrySource 'Entpacklimit ueberschritten'
            continue
        }
        if ($metadata.ContainsKey('Encrypted') -and $metadata['Encrypted'] -eq '+') {
            Write-Skipped $entrySource 'Verschluesselter Archiveintrag'
            continue
        }
        try {
            # Stdout extraction never uses archive names as filesystem paths.
            $content = Invoke-LocalProgram $sevenZip @(
                'x', '-so', '-spd', '-y', '-bd', '-bb0', $password, "-i!$name", '--', $File
            ) -Limit ([Math]::Min($maxBytes, $Budget.Remaining))
            if ($content.Length -ne $size) {
                throw [System.IO.InvalidDataException]::new('Archivgroesse stimmt nicht mit Ausgabe ueberein.')
            }
            $Budget.Remaining -= $content.Length
            Invoke-ScanContent -Bytes $content -Name $name -Source $entrySource `
                -Depth ($Depth + 1) -Budget $Budget
        }
        catch [System.IO.InvalidDataException], [System.TimeoutException], [System.IO.IOException],
              [System.Text.DecoderFallbackException] {
            if ($reportFailed) { throw }
            Write-Skipped $entrySource "Archiveintrag nicht geprueft ($($_.Exception.GetType().Name))"
        }
    }
}

function Invoke-ScanContent {
    param(
        [byte[]]$Bytes, [string]$Name, [string]$Source, [int]$Depth,
        [hashtable]$Budget, [string]$LocalFile, [System.IO.Stream]$Stream
    )
    Write-ScanProgress -Source $Source
    $extension = [regex]::Match($Name, '\.[^./\\]*$').Value.ToLowerInvariant()
    $ownsStream = $null -eq $Stream
    if ($ownsStream) { $Stream = [System.IO.MemoryStream]::new($Bytes, $false) }
    try {
        $encoding = Get-TextEncoding -Stream $Stream -Extension $extension -Source $Source
        if ($null -ne $encoding) {
            $bufferSize = [int][Math]::Min(65536, [Math]::Max(128, $Stream.Length))
            $reader = [System.IO.StreamReader]::new($Stream, $encoding, $false, $bufferSize, $true)
            try { Find-InReader -Reader $reader -Source $Source }
            finally { $reader.Dispose() }
            return
        }
        $isOffice = $extension -in $officeExtensions
        $isContainer = $isOffice -or $extension -eq '.zip' -or $extension -in $archiveExtensions
        if ($isContainer -and $Depth -ge $MaxArchiveDepth) {
            Write-Skipped $Source 'Maximale Archiv-Verschachtelung erreicht'
            return
        }
        if ($extension -eq '.zip' -or $isOffice) {
            Find-InZip -Stream $Stream -Source $Source -Depth $Depth -Budget $Budget -Office $isOffice
            return
        }
        $isLegacy = $legacyKinds.ContainsKey($extension)
        $isExternalArchive = $extension -in $archiveExtensions
        if ($isExternalArchive -or $extension -eq '.pdf' -or $isLegacy) {
            if ($isExternalArchive -and -not $sevenZip) {
                Write-Skipped $Source 'Kein 7-Zip gefunden'
                return
            }
            if ($extension -eq '.pdf' -and -not $pdfToText) {
                Write-Skipped $Source 'Kein pdftotext im PATH gefunden'
                return
            }
            if ($isLegacy) {
                $kind = $legacyKinds[$extension]
                if (-not $officeAvailable.ContainsKey($kind)) {
                    $officeAvailable[$kind] = $null -ne [type]::GetTypeFromProgID("$kind.Application", $false)
                }
                if (-not $officeAvailable[$kind]) {
                    Write-Skipped $Source "$kind ist nicht als COM-Anwendung registriert"
                    return
                }
                if (@(Get-Process -Name $officePrograms[$kind] -ErrorAction SilentlyContinue).Count -gt 0) {
                    Write-Skipped $Source "$kind ist bereits aktiv; bestehende Office-Sitzung wird nicht verwendet"
                    return
                }
            }
            $temporary = -not $LocalFile
            if ($temporary) { $LocalFile = Get-ScratchFile -Bytes $Bytes -Extension $extension }
            try {
                if ($isExternalArchive) {
                    Find-InExternalArchive -File $LocalFile -Source $Source -Depth $Depth -Budget $Budget
                }
                else {
                    if ($isLegacy) {
                        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
                        $worker = Join-Path $PSScriptRoot 'Read-LegacyOffice.ps1'
                        $text = Invoke-LocalProgram $powershell @(
                            '-NoProfile', '-NonInteractive', '-STA', '-File', $worker,
                            '-Path', $LocalFile, '-Kind', $kind, '-MaxCharacters', "$maxBytes"
                        )
                    }
                    else {
                        $password = [guid]::NewGuid().ToString('N')
                        $text = Invoke-LocalProgram $pdfToText @(
                            '-enc', 'UTF-8', '-nopgbrk', '-q', '-upw', $password, '-opw', $password, $LocalFile, '-'
                        )
                    }
                    $decoded = $strictUtf8.GetString($text)
                    if ([string]::IsNullOrWhiteSpace($decoded)) {
                        Write-Skipped $Source 'Kein Text extrahiert; Inhalt nicht pruefbar (gegebenenfalls OCR noetig)'
                    }
                    else { Find-InText -Text $decoded -Source $Source -Extracted }
                }
            }
            finally {
                if ($temporary) { [System.IO.File]::Delete($LocalFile) }
            }
            return
        }
        $stats.Skipped++
        Add-ScanIssue $Source 'Binaerinhalt oder nicht unterstuetzte Textkodierung' 'Skipped'
        Write-Verbose "Binaerdatei ausgelassen: $Source"
    }
    finally { if ($ownsStream) { $Stream.Dispose() } }
}

try {
    Initialize-Reports
    $directories = [System.Collections.Generic.Stack[string]]::new()
    $directories.Push($root.FullName)
    Write-ScanProgress -Source $root.FullName -Force
    while ($directories.Count -gt 0) {
        $directory = $directories.Pop()
        Write-ScanProgress -Source $directory
        $directoryErrors = @()
        $entries = @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Continue -ErrorVariable directoryErrors)
        foreach ($directoryError in $directoryErrors) {
            Add-ScanIssue $directory "Verzeichnis nicht vollstaendig lesbar ($($directoryError.Exception.GetType().Name))" 'Error'
        }
        foreach ($entry in $entries) {
            if ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                $stats.Skipped++
                Add-ScanIssue $entry.FullName 'Symbolischer Link oder Junction' 'Excluded'
                Write-Verbose "Link/Junction ausgelassen: $($entry.FullName)"
                continue
            }
            if ($entry.PSIsContainer) {
                if ($entry.Name -in $ExcludeDirectory) {
                    $stats.Skipped++
                    $fileCounts.ExcludedDirectories++
                    Add-ScanIssue $entry.FullName 'Konfigurierter Verzeichnisausschluss' 'Excluded'
                    Write-Verbose "Verzeichnis ausgeschlossen: $($entry.FullName)"
                }
                else {
                    $directories.Push($entry.FullName)
                }
                continue
            }
            $files.Add($entry)
            Write-ScanProgress -Source $entry.FullName
        }
    }
    $progress.Collecting = $false
    $firstSource = $root.FullName
    if ($files.Count -gt 0) { $firstSource = $files[0].FullName }
    Write-ScanProgress -Source $firstSource -Force
    for ($fileIndex = 0; $fileIndex -lt $files.Count; $fileIndex++) {
        $entry = $files[$fileIndex]
        $progress.Processed = $fileIndex
        Write-ScanProgress -Source $entry.FullName
        $currentFile = @{ Path = $entry.FullName; HadText = $false; Incomplete = $false; Failed = $false; Finished = $false }
        $stream = $null
        try {
            if ($entry.Length -gt $maxBytes) {
                Write-Skipped $entry.FullName "Datei groesser als ${MaxFileSizeMB} MB"
                $currentFile.Finished = $true
                continue
            }
            $stream = [System.IO.File]::OpenRead($entry.FullName)
            $budget = @{ Remaining = [long]$MaxExpandedSizeMB * 1MB; Entries = 0 }
            Invoke-ScanContent -Stream $stream -Name $entry.Name -Source $entry.FullName `
                -Depth 0 -Budget $budget -LocalFile $entry.FullName
            if ($null -ne $reportPaths) { Write-ScanReport }
            $currentFile.Finished = $true
        }
        catch [System.IO.IOException], [System.UnauthorizedAccessException],
              [System.IO.InvalidDataException], [System.Xml.XmlException],
              [System.TimeoutException], [System.ComponentModel.Win32Exception],
              [System.NotSupportedException],
              [System.Text.DecoderFallbackException],
              [System.Text.RegularExpressions.RegexMatchTimeoutException] {
            if ($reportFailed) { throw }
            $stats.Skipped++
            Add-ScanIssue $entry.FullName "Datei nicht vollstaendig geprueft ($($_.Exception.GetType().Name))" 'Error'
            Write-Error -Message "Datei nicht vollstaendig geprueft ($($_.Exception.GetType().Name)): $($entry.FullName)" -Category ReadError
        }
        finally {
            if ($null -ne $stream) { $stream.Dispose() }
            if (-not $currentFile.Finished -and -not $currentFile.Incomplete) {
                Add-ScanIssue $entry.FullName 'Dateiverarbeitung vorzeitig beendet' 'Error'
            }
            if ($currentFile.Finished -and -not $currentFile.HadText -and -not $currentFile.Incomplete) {
                Add-ScanIssue $entry.FullName 'Keine auswertbaren Textinhalte gefunden' 'Skipped'
            }
            if (-not $currentFile.Finished) { $currentFile.Incomplete = $true }
            if ($currentFile.HadText) {
                if ($currentFile.Incomplete) { $fileCounts.Partial++ }
                else { $fileCounts.Evaluated++ }
            }
            elseif ($currentFile.Failed) { $fileCounts.Errors++ }
            else { $fileCounts.Skipped++ }
            $currentFile = $null
        }
    }
    $scanFinished = $true
    $progress.Processed = $files.Count
    Write-ScanProgress -Source $root.FullName -Force
}
finally {
    try { Write-ScanProgress -Completed }
    finally {
        $progressClock.Stop()
        $endedAt = [DateTimeOffset]::Now
        try {
            if ($null -ne $scratch) {
                try { [System.IO.Directory]::Delete($scratch, $true) }
                catch [System.IO.IOException], [System.UnauthorizedAccessException] {
                    Add-ScanIssue $scratch 'Temporaere Dateien konnten nicht vollstaendig entfernt werden' 'Error'
                    Write-Warning "Temporaere Dateien konnten nicht vollstaendig entfernt werden: $scratch"
                }
            }
        }
        finally { Complete-ScanReport }
    }
}

Write-Verbose "Gepruefte Texteinheiten: $($stats.Scanned); ausgelassene/unvollstaendige Eintraege: $($stats.Skipped); Fundstellen: $($stats.Findings)"
