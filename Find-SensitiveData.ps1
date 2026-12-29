<#
.SYNOPSIS
Searches a directory tree for potentially sensitive data.
.DESCRIPTION
Returns finding objects; values are masked unless ShowSecrets is supplied.
Reads text, Office XML and ZIP using .NET. Other formats use installed local tools.
Encrypted files are not decrypted. No programs are downloaded or installed.
Requires Windows PowerShell 5.1 or PowerShell 7.
.EXAMPLE
.\Find-SensitiveData.ps1 -Path 'C:\Data' | Format-Table -AutoSize
.EXAMPLE
.\Find-SensitiveData.ps1 -Path 'C:\Data' -ShowSecrets |
    Export-Csv -LiteralPath 'C:\Reports\findings.csv' -NoTypeInformation -Encoding UTF8
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Path,

    [switch]$ShowSecrets,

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
    Write-Warning "${Reason}: $Source"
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
        $directory = New-Item -ItemType Directory -Path $script:scratch -ErrorAction Stop
        $security = [System.Security.AccessControl.DirectorySecurity]::new()
        $security.SetAccessRuleProtection($true, $false)
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $identity, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'
        )
        $security.AddAccessRule($rule)
        Set-Acl -LiteralPath $directory.FullName -AclObject $security -ErrorAction Stop
    }
    $file = Join-Path $script:scratch ([guid]::NewGuid().ToString('N') + $Extension)
    [System.IO.File]::WriteAllBytes($file, $Bytes)
    return $file
}

function Find-InText {
    param([string]$Text, [string]$Source)
    $reader = [System.IO.StringReader]::new($Text)
    try {
        $lineNumber = 0
        while ($null -ne ($line = $reader.ReadLine())) {
            $lineNumber++
            foreach ($rule in $rules) {
                foreach ($match in $rule.Regex.Matches($line)) {
                    $stats.Findings++
                    $value = '[MASKIERT]'
                    if ($ShowSecrets) { $value = $match.Groups['value'].Value }
                    [pscustomobject][ordered]@{
                        Path = $Source
                        Line = $lineNumber
                        Type = $rule.Type
                        Value = $value
                    }
                }
            }
        }
        $stats.Scanned++
    }
    finally {
        $reader.Dispose()
    }
}

function Convert-TextBytes {
    param([byte[]]$Bytes)
    $hasBom = $Bytes.Length -ge 2 -and (
        ($Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) -or
        ($Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) -or
        ($Bytes.Length -ge 4 -and $Bytes[0] -eq 0 -and $Bytes[1] -eq 0 -and
            $Bytes[2] -eq 0xFE -and $Bytes[3] -eq 0xFF)
    )
    if (-not $hasBom) {
        for ($i = 0; $i -lt [Math]::Min(4096, $Bytes.Length); $i++) {
            if ($Bytes[$i] -eq 0) { return $null }
        }
    }
    $stream = [System.IO.MemoryStream]::new($Bytes, $false)
    $reader = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::UTF8, $true)
    try { return $reader.ReadToEnd() }
    finally { $reader.Dispose() }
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
    Find-InText -Text ($lines -join "`n") -Source $Source
}

function Find-InZip {
    param([byte[]]$Bytes, [string]$Source, [int]$Depth, [hashtable]$Budget, [bool]$Office)
    $stream = [System.IO.MemoryStream]::new($Bytes, $false)
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipArchive]::new(
            $stream, [System.IO.Compression.ZipArchiveMode]::Read, $false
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
                Find-InText -Text ($sharedStrings -join "`n") -Source "$Source!xl/sharedStrings.xml"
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
                  [System.IO.IOException], [System.NotSupportedException] {
                Write-Skipped $entrySource "Archivteil nicht vollstaendig geprueft ($($_.Exception.GetType().Name))"
            }
        }
    }
    finally {
        if ($null -ne $zip) { $zip.Dispose() }
        $stream.Dispose()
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
        catch [System.IO.InvalidDataException], [System.TimeoutException], [System.IO.IOException] {
            Write-Skipped $entrySource "Archiveintrag nicht geprueft ($($_.Exception.GetType().Name))"
        }
    }
}

function Invoke-ScanContent {
    param(
        [byte[]]$Bytes, [string]$Name, [string]$Source, [int]$Depth,
        [hashtable]$Budget, [string]$LocalFile
    )
    $extension = [regex]::Match($Name, '\.[^./\\]*$').Value.ToLowerInvariant()
    $isOffice = $extension -in $officeExtensions
    $isContainer = $isOffice -or $extension -eq '.zip' -or $extension -in $archiveExtensions
    if ($isContainer -and $Depth -ge $MaxArchiveDepth) {
        Write-Skipped $Source 'Maximale Archiv-Verschachtelung erreicht'
        return
    }
    if ($extension -eq '.zip' -or $isOffice) {
        Find-InZip -Bytes $Bytes -Source $Source -Depth $Depth -Budget $Budget -Office $isOffice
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
                $decoded = [System.Text.Encoding]::UTF8.GetString($text)
                if ([string]::IsNullOrWhiteSpace($decoded)) {
                    Write-Skipped $Source 'Kein Text extrahiert; Inhalt nicht pruefbar (gegebenenfalls OCR noetig)'
                }
                else { Find-InText -Text $decoded -Source $Source }
            }
        }
        finally {
            if ($temporary) { [System.IO.File]::Delete($LocalFile) }
        }
        return
    }
    $text = Convert-TextBytes $Bytes
    if ($null -eq $text) {
        $stats.Skipped++
        Write-Verbose "Binaerdatei ausgelassen: $Source"
    }
    else { Find-InText -Text $text -Source $Source }
}

try {
    $directories = [System.Collections.Generic.Stack[string]]::new()
    $directories.Push($root.FullName)
    while ($directories.Count -gt 0) {
        $directory = $directories.Pop()
        foreach ($entry in (Get-ChildItem -LiteralPath $directory -Force -ErrorAction Continue)) {
            if ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                $stats.Skipped++
                Write-Verbose "Link/Junction ausgelassen: $($entry.FullName)"
                continue
            }
            if ($entry.PSIsContainer) {
                if ($entry.Name -in $ExcludeDirectory) {
                    $stats.Skipped++
                    Write-Verbose "Verzeichnis ausgeschlossen: $($entry.FullName)"
                }
                else {
                    $directories.Push($entry.FullName)
                }
                continue
            }
            if ($entry.Length -gt $maxBytes) {
                $stats.Skipped++
                Write-Warning "Datei groesser als ${MaxFileSizeMB} MB ausgelassen: $($entry.FullName)"
                continue
            }

            $stream = $null
            try {
                $stream = [System.IO.File]::OpenRead($entry.FullName)
                $bytes = Read-LimitedBytes $stream $maxBytes
                $budget = @{ Remaining = [long]$MaxExpandedSizeMB * 1MB; Entries = 0 }
                Invoke-ScanContent -Bytes $bytes -Name $entry.Name -Source $entry.FullName `
                    -Depth 0 -Budget $budget -LocalFile $entry.FullName
            }
            catch [System.IO.IOException], [System.UnauthorizedAccessException],
                  [System.IO.InvalidDataException], [System.Xml.XmlException],
                  [System.TimeoutException], [System.ComponentModel.Win32Exception],
                  [System.NotSupportedException],
                  [System.Text.RegularExpressions.RegexMatchTimeoutException] {
                $stats.Skipped++
                Write-Error -Message "Datei nicht vollstaendig geprueft ($($_.Exception.GetType().Name)): $($entry.FullName)" -Category ReadError
            }
            finally {
                if ($null -ne $stream) { $stream.Dispose() }
            }
        }
    }
}
finally {
    if ($null -ne $scratch) {
        try { [System.IO.Directory]::Delete($scratch, $true) }
        catch [System.IO.IOException], [System.UnauthorizedAccessException] {
            Write-Warning "Temporaere Dateien konnten nicht vollstaendig entfernt werden: $scratch"
        }
    }
}

Write-Verbose "Gepruefte Texteinheiten: $($stats.Scanned); ausgelassene/unvollstaendige Eintraege: $($stats.Skipped); Fundstellen: $($stats.Findings)"
