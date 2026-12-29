# Run directly with Windows PowerShell 5.1 or PowerShell 7; no test module required.
param(
    [switch]$IncludeOfficeIntegration,
    [ValidateSet('Word', 'Excel', 'PowerPoint')][string]$CreateLegacyFixture,
    [string]$FixtureDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$scanner = Join-Path (Split-Path $PSScriptRoot -Parent) 'Find-SensitiveData.ps1'
function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw $Message
    }
}

function New-ZipBytes {
    param([hashtable]$Files)
    Add-Type -AssemblyName System.IO.Compression
    $stream = [System.IO.MemoryStream]::new()
    $archive = [System.IO.Compression.ZipArchive]::new(
        $stream, [System.IO.Compression.ZipArchiveMode]::Create, $true
    )
    try {
        foreach ($name in $Files.Keys) {
            $entry = $archive.CreateEntry($name)
            $entryStream = $entry.Open()
            try {
                $bytes = $Files[$name]
                if ($bytes -is [string]) { $bytes = [System.Text.Encoding]::UTF8.GetBytes($bytes) }
                $entryStream.Write($bytes, 0, $bytes.Length)
            }
            finally { $entryStream.Dispose() }
        }
    }
    finally { $archive.Dispose() }
    try { return ,$stream.ToArray() }
    finally { $stream.Dispose() }
}

function Get-TestCrc32 {
    param([byte[]]$Bytes)
    $crc = [uint32]::MaxValue
    foreach ($value in $Bytes) {
        $crc = $crc -bxor $value
        for ($bit = 0; $bit -lt 8; $bit++) {
            if ($crc -band 1) { $crc = ($crc -shr 1) -bxor [uint32]3988292384 }
            else { $crc = $crc -shr 1 }
        }
    }
    return ($crc -bxor [uint32]::MaxValue)
}

function New-TestRarBlock {
    param([byte]$Type, [uint16]$Flags, [byte[]]$Body)
    $stream = [System.IO.MemoryStream]::new()
    $writer = [System.IO.BinaryWriter]::new($stream)
    try {
        $writer.Write($Type)
        $writer.Write($Flags)
        $writer.Write([uint16](7 + $Body.Length))
        $writer.Write($Body)
        $header = $stream.ToArray()
        $crc = Get-TestCrc32 $header
        return ,([System.BitConverter]::GetBytes([uint16]($crc -band 65535)) + $header)
    }
    finally { $writer.Dispose() }
}

function New-TestRarBytes {
    $data = [System.Text.Encoding]::ASCII.GetBytes('password=synthetic-rar')
    $name = [System.Text.Encoding]::ASCII.GetBytes('stored-config.txt')
    $stream = [System.IO.MemoryStream]::new()
    $writer = [System.IO.BinaryWriter]::new($stream)
    try {
        $writer.Write([uint32]$data.Length)
        $writer.Write([uint32]$data.Length)
        $writer.Write([byte]2)
        $writer.Write([uint32](Get-TestCrc32 $data))
        $writer.Write([uint32]0)
        $writer.Write([byte]20)
        $writer.Write([byte]0x30)
        $writer.Write([uint16]$name.Length)
        $writer.Write([uint32]0x20)
        $writer.Write($name)
        $body = $stream.ToArray()
        return ,([byte[]]@(0x52, 0x61, 0x72, 0x21, 0x1A, 7, 0) +
            (New-TestRarBlock 0x73 0 ([byte[]]::new(6))) +
            (New-TestRarBlock 0x74 0x8000 $body) + $data +
            (New-TestRarBlock 0x7B 0 ([byte[]]::new(0))))
    }
    finally { $writer.Dispose() }
}

function New-TestPdfBytes {
    $streamText = 'BT /F1 12 Tf 72 720 Td (password=synthetic-pdf) Tj ET'
    $objects = @(
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        ("<< /Length $($streamText.Length) >>`nstream`n$streamText`nendstream")
    )
    $text = [System.Text.StringBuilder]::new("%PDF-1.4`n")
    $offsets = @()
    for ($i = 0; $i -lt $objects.Count; $i++) {
        $offsets += $text.Length
        [void]$text.Append("$($i + 1) 0 obj`n$($objects[$i])`nendobj`n")
    }
    $xref = $text.Length
    [void]$text.Append("xref`n0 6`n0000000000 65535 f `n")
    foreach ($offset in $offsets) {
        [void]$text.Append($offset.ToString('D10') + " 00000 n `n")
    }
    [void]$text.Append("trailer`n<< /Size 6 /Root 1 0 R >>`nstartxref`n$xref`n%%EOF`n")
    return ,([System.Text.Encoding]::ASCII.GetBytes($text.ToString()))
}

function Test-LegacyOffice {
    param([string]$Kind, [string]$Directory, [switch]$CreateOnly)
    $program = @{ Word = 'WINWORD'; Excel = 'EXCEL'; PowerPoint = 'POWERPNT' }[$Kind]
    if ($null -eq [type]::GetTypeFromProgID("$Kind.Application", $false) -or
        @(Get-Process -Name $program -ErrorAction SilentlyContinue).Count -gt 0) {
        Write-Output "Office integration skipped (not installed or already active): $Kind"
        return
    }
    $application = $null
    $document = $null
    $extension = @{ Word = '.doc'; Excel = '.xls'; PowerPoint = '.ppt' }[$Kind]
    $file = Join-Path $Directory ("legacy$extension")
    if (-not $CreateOnly) {
        & {
            . $scanner -Path $Directory -AsObject -NoReport
            $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $ToolTimeoutSeconds = 30
            $null = Invoke-LocalProgram $shell @(
                '-NoProfile', '-NonInteractive', '-STA', '-File', $PSCommandPath,
                '-CreateLegacyFixture', $Kind, '-FixtureDirectory', $Directory
            )
        }
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        while (@(Get-Process -Name $program -ErrorAction SilentlyContinue).Count -gt 0 -and
            [DateTime]::UtcNow -lt $deadline) {
            Start-Sleep -Milliseconds 200
        }
        $scanOptions = @{ Path = $Directory; ShowSecrets = $true; AsObject = $true; NoReport = $true }
        if ($Kind -eq 'Excel') { $scanOptions.ExcludeDirectory = @('empty-workbook') }
        $officeWarnings = @()
        $found = @(& $scanner @scanOptions -WarningVariable officeWarnings -WarningAction SilentlyContinue)
        Assert-True (@($found | Where-Object Value -eq "synthetic-legacy-$Kind").Count -eq 1) "Legacy Office extraction failed: $Kind"
        if ($Kind -eq 'Excel') {
            Assert-True ($found.Count -eq 3 -and
                @($found | Where-Object { $_.Sheet -eq 'Credentials' -and $_.Cell -eq 'A1:B1' }).Count -eq 1 -and
                @($found | Where-Object { $_.Sheet -eq 'Offset' -and $_.Cell -eq 'AA7:AB7' -and
                    $_.Value -eq 'synthetic-excel-"quoted" value' }).Count -eq 1 -and
                @($found | Where-Object { $_.Sheet -eq 'Single' -and $_.Cell -eq 'D20' -and
                    $_.Value -eq 'synthetic-excel-single' }).Count -eq 1) 'Excel cell locations, complete pair values or empty-column handling failed.'
            $deadline = [DateTime]::UtcNow.AddSeconds(15)
            while (@(Get-Process -Name $program -ErrorAction SilentlyContinue).Count -gt 0 -and
                [DateTime]::UtcNow -lt $deadline) {
                Start-Sleep -Milliseconds 200
            }
            $emptyDirectory = Join-Path $Directory 'empty-workbook'
            $reportDirectory = Join-Path $Directory 'empty-reports'
            $officeWarnings = @()
            $emptyFindings = @(& $scanner -Path $emptyDirectory -AsObject -ReportDirectory $reportDirectory `
                -WarningVariable officeWarnings -WarningAction SilentlyContinue)
            $run = Get-ChildItem -LiteralPath $reportDirectory -Directory | Select-Object -First 1
            $report = [System.IO.File]::ReadAllText((Join-Path $run.FullName 'scan.txt'))
            Assert-True ($officeWarnings.Count -eq 0 -and $emptyFindings.Count -eq 0 -and
                $report.Contains('Status:                     Abgeschlossen') -and
                $report.Contains('Dateien ausgewertet:        1') -and
                $report.Contains('Leere Excel-Arbeitsmappen:   1') -and
                -not $report.Contains((Join-Path $emptyDirectory 'empty.xls'))) 'An empty workbook is still listed as a problem or changes the findings.'
            [System.IO.File]::Delete((Join-Path $emptyDirectory 'empty.xls'))
            $deadline = [DateTime]::UtcNow.AddSeconds(15)
            while (@(Get-Process -Name $program -ErrorAction SilentlyContinue).Count -gt 0 -and
                [DateTime]::UtcNow -lt $deadline) {
                Start-Sleep -Milliseconds 200
            }
        }
        [System.IO.File]::Delete($file)
        Write-Output "Office integration passed: $Kind"
        return
    }
    try {
        $application = New-Object -ComObject "$Kind.Application"
        $application.AutomationSecurity = 3
        switch ($Kind) {
            'Word' {
                $application.Visible = $false
                $application.DisplayAlerts = 0
                $document = $application.Documents.Add()
                $document.Content.Text = 'password=synthetic-legacy-Word'
                $document.SaveAs2($file, 0)
            }
            'Excel' {
                $application.Visible = $false
                $application.DisplayAlerts = $false
                $application.EnableEvents = $false
                $document = $application.Workbooks.Add()
                $sheet = $document.Worksheets.Item(1)
                $sheet.Name = 'Credentials'
                $sheet.Cells.Item(1, 1) = 'password'
                $sheet.Cells.Item(1, 2) = 'synthetic-legacy-Excel'
                $sheet.Cells.Item(2, 1) = 'Password'
                $sheet.Cells.Item(2, 3) = 'synthetic-disconnected-value'
                $sheet.Cells.Item(3, 1) = 'Password'
                $offsetSheet = $document.Worksheets.Add()
                $offsetSheet.Name = 'Offset'
                $offsetSheet.Cells.Item(7, 27) = 'api_key'
                $offsetSheet.Cells.Item(7, 28) = 'synthetic-excel-"quoted" value'
                $singleSheet = $document.Worksheets.Add()
                $singleSheet.Name = 'Single'
                $singleSheet.Cells.Item(20, 4) = 'pwd=synthetic-excel-single'
                $document.SaveAs($file, 56)
                $emptyDocument = $application.Workbooks.Add()
                $emptyDirectory = Join-Path $Directory 'empty-workbook'
                [void][System.IO.Directory]::CreateDirectory($emptyDirectory)
                try { $emptyDocument.SaveAs((Join-Path $emptyDirectory 'empty.xls'), 56) }
                finally {
                    $emptyDocument.Close(0)
                    [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($emptyDocument)
                }
            }
            'PowerPoint' {
                $document = $application.Presentations.Add(0)
                $slide = $document.Slides.Add(1, 12)
                $shape = $slide.Shapes.AddTextbox(1, 10, 10, 400, 40)
                $shape.TextFrame.TextRange.Text = 'password=synthetic-legacy-PowerPoint'
                $document.SaveAs($file, 1)
            }
        }
    }
    finally {
        if ($null -ne $document) {
            if ($Kind -eq 'PowerPoint') { $document.Close() } else { $document.Close(0) }
            [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($document)
        }
        if ($null -ne $application) {
            $application.Quit()
            [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($application)
        }
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while (@(Get-Process -Name $program -ErrorAction SilentlyContinue).Count -gt 0 -and
        [DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 200
    }
}

if ($CreateLegacyFixture) {
    Test-LegacyOffice -Kind $CreateLegacyFixture -Directory $FixtureDirectory -CreateOnly
    return
}

$testRoot = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
[void][System.IO.Directory]::CreateDirectory($testRoot)

try {
    Add-Type @'
using System;
using System.IO;
public class ScannerCountingStream : MemoryStream {
    public long BytesRead;
    public ScannerCountingStream(byte[] bytes) : base(bytes, false) {}
    public override int Read(byte[] buffer, int offset, int count) {
        int read = base.Read(buffer, offset, count);
        BytesRead += read;
        return read;
    }
}
public class ScannerFailingReportStream : MemoryStream {
    public override void Write(byte[] buffer, int offset, int count) {
        throw new IOException("Synthetic report write failure.");
    }
}
'@
    $nested = Join-Path $testRoot 'nested'
    [void][System.IO.Directory]::CreateDirectory($nested)
    $fixture = @'
password = "synthetic secret with spaces"
{"api_key": "synthetic-api-key", "username": "synthetic-user"}
<Password hint="synthetic-private-attribute">synthetic-xml-secret</Password>
Authorization: Bearer synthetic.bearer.token
-----BEGIN PRIVATE KEY-----
https://synthetic-user:synthetic-url-secret@example.invalid/
contact = person@example.invalid
password =
{"password": ""}
'@
    $fixturePath = Join-Path $nested 'settings.txt'
    [System.IO.File]::WriteAllText($fixturePath, $fixture)
    [System.IO.File]::WriteAllText(
        (Join-Path $testRoot 'unicode.txt'),
        'pwd=synthetic-unicode-secret',
        [System.Text.Encoding]::Unicode
    )
    [System.IO.File]::WriteAllBytes((Join-Path $testRoot 'binary.bin'), [byte[]]@(0, 1, 2, 3))
    $excluded = Join-Path $testRoot '.git'
    [void][System.IO.Directory]::CreateDirectory($excluded)
    [System.IO.File]::WriteAllText((Join-Path $excluded 'config'), 'password=excluded-secret')

    $masked = @(& $scanner -Path $testRoot -AsObject -NoReport)
    Assert-True ($masked.Count -eq 8) 'Unexpected default finding count.'
    Assert-True (@($masked | Where-Object Value -ne '[MASKIERT]').Count -eq 0) 'Default output exposes a value.'
    Assert-True (@($masked | Where-Object { $_.Path -eq $fixturePath -and $_.Line -eq 2 }).Count -eq 2) 'Multiple matches on one line not reported.'
    Assert-True (@($masked | Where-Object Type -eq 'E-Mail-Adresse').Count -eq 0) 'Email scanning should be opt-in.'
    Assert-True (@($masked | Where-Object { $_.Context.Contains('synthetic-private-attribute') }).Count -eq 0) 'Masked XML context exposes unrelated attribute values.'

    $clear = @(& $scanner -Path $testRoot -ShowSecrets -IncludeEmailAddresses -AsObject -NoReport)
    Assert-True (@($clear | Where-Object Value -eq 'synthetic secret with spaces').Count -eq 1) 'Quoted password not preserved.'
    Assert-True (@($clear | Where-Object Value -eq 'synthetic-xml-secret').Count -eq 1) 'XML password not detected.'
    Assert-True (@($clear | Where-Object Value -eq 'synthetic-unicode-secret').Count -eq 1) 'UTF-16 BOM not handled.'
    Assert-True (@($clear | Where-Object Value -eq 'person@example.invalid').Count -eq 1) 'Email address not detected.'
    Assert-True (@($clear | Where-Object Value -eq 'synthetic-user:synthetic-url-secret').Count -eq 1) 'URL credentials not detected.'

    $allDirectories = @(& $scanner -Path $testRoot -ExcludeDirectory @() -ShowSecrets -AsObject -NoReport)
    Assert-True (@($allDirectories | Where-Object Value -eq 'excluded-secret').Count -eq 1) 'Directory exclusion cannot be disabled.'

    $tokensPath = Join-Path $testRoot 'tokens.txt'
    [System.IO.File]::WriteAllLines($tokensPath, @(
        ('ghp_' + ('a' * 36)),
        ('AKIA' + ('A' * 16)),
        'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0In0.c3ludGhldGlj'
    ))
    $tokens = @(& $scanner -Path $testRoot -AsObject -NoReport | Where-Object Path -eq $tokensPath)
    Assert-True ($tokens.Count -eq 3) 'Standalone token formats not detected.'

    $largePath = Join-Path $testRoot 'large.txt'
    [System.IO.File]::WriteAllText($largePath, ('a' * (1MB + 1)))
    $sizeWarnings = @()
    $null = & $scanner -Path $testRoot -AsObject -NoReport -MaxFileSizeMB 1 -WarningVariable sizeWarnings -WarningAction SilentlyContinue
    Assert-True ($sizeWarnings.Count -eq 1) 'Oversized file was not reported.'

    $invalidRejected = $false
    try {
        $null = & $scanner -Path $fixturePath -AsObject -NoReport
    }
    catch {
        $invalidRejected = $true
    }
    Assert-True $invalidRejected 'A file was accepted as the search root.'

    $readableRoot = Join-Path $testRoot 'readable'
    [void][System.IO.Directory]::CreateDirectory($readableRoot)
    $readableFiles = @{
        'Script.mts' = 'synthetic-mts'
        'without-extension' = 'synthetic-extensionless'
        'plain-text.pdf' = 'synthetic-pdf-extension'
        'plain-text.docx' = 'synthetic-office-extension'
        'plain-text.rar' = 'synthetic-archive-extension'
    }
    foreach ($name in $readableFiles.Keys) {
        [System.IO.File]::WriteAllText(
            (Join-Path $readableRoot $name), "password=$($readableFiles[$name])",
            [System.Text.UTF8Encoding]::new($true)
        )
    }
    $readableFindings = @(& $scanner -Path $readableRoot -ShowSecrets -AsObject -NoReport -ErrorAction SilentlyContinue)
    foreach ($expected in $readableFiles.Values) {
        Assert-True (@($readableFindings | Where-Object Value -eq $expected).Count -eq 1) "Readable text was not scanned independently of its extension: $expected"
    }
    $readableMasked = @(& $scanner -Path $readableRoot -AsObject -NoReport)
    Assert-True ($readableMasked.Count -eq $readableFiles.Count -and
        @($readableMasked | Where-Object Value -ne '[MASKIERT]').Count -eq 0) 'Extension-independent text scan did not preserve masking.'

    $ignoreInput = Join-Path $testRoot 'ignore-input'
    $ignoreOutput = Join-Path $testRoot 'ignore-output'
    [void][System.IO.Directory]::CreateDirectory($ignoreInput)
    [System.IO.File]::WriteAllText((Join-Path $ignoreInput 'default.cfg'), @'
Password="synthetic-outside-section"
[RtsUserInfo]
Password="synthetic-reviewed-uft"; pwd="synthetic-neighbor"
"Password": "synthetic-json-property"
Passwd="synthetic-passwd"
[Other]
Password="synthetic-other-section"
[RtsUserInformation]
Password="synthetic-similar-section"
[rTsUsErInFo]
pAsSwOrD="synthetic-reviewed-case"
[RtsUserInfo] trailing-junk
Password="synthetic-malformed-section"
'@)
    [System.IO.File]::WriteAllText((Join-Path $ignoreInput 'default.cfg.bak'), "[RtsUserInfo]`nPassword=synthetic-backup")
    [System.IO.File]::WriteAllText((Join-Path $ignoreInput 'other.cfg'), "[RtsUserInfo]`nPassword=synthetic-other-file")
    [System.IO.File]::WriteAllBytes((Join-Path $ignoreInput 'uft.zip'), (New-ZipBytes @{
        'nested/default.cfg' = "[RtsUserInfo]`nPassword=synthetic-reviewed-archive"
        'nested/other.cfg' = "[RtsUserInfo]`nPassword=synthetic-archive-other"
    }))
    $ignoreFindings = @(& $scanner -Path $ignoreInput -AsObject -ShowSecrets -ReportDirectory $ignoreOutput)
    Assert-True ($ignoreFindings.Count -eq 10 -and
        @($ignoreFindings | Where-Object Value -like 'synthetic-reviewed-*').Count -eq 0) 'The UFT exception is missing or ignores other password fields.'
    foreach ($expected in @('synthetic-outside-section', 'synthetic-neighbor', 'synthetic-passwd',
        'synthetic-other-section', 'synthetic-similar-section', 'synthetic-backup', 'synthetic-other-file',
        'synthetic-archive-other', 'synthetic-malformed-section', 'synthetic-json-property')) {
        Assert-True (@($ignoreFindings | Where-Object Value -eq $expected).Count -eq 1) "A genuine finding was lost to the ignore rule: $expected"
    }
    $ignoreRun = Get-ChildItem -LiteralPath $ignoreOutput -Directory | Select-Object -First 1
    $ignoreText = [System.IO.File]::ReadAllText((Join-Path $ignoreRun.FullName 'scan.txt'))
    $ignoreCsvText = [System.IO.File]::ReadAllText((Join-Path $ignoreRun.FullName 'findings.csv'))
    Assert-True ($ignoreText.Contains('[Ignoriert 1]') -and $ignoreText.Contains('uft-rts-userinfo-password') -and
        $ignoreText.Contains('Ignorierte Fundstellen:     3') -and $ignoreText.Contains('Zeile:      3')) 'Ignored findings are not auditable with location and rule.'
    Assert-True (-not $ignoreText.Contains('synthetic-reviewed-') -and
        -not $ignoreCsvText.Contains('synthetic-reviewed-') -and
        @($ignoreFindings | Where-Object { $_.Context.Contains('synthetic-reviewed-') }).Count -eq 0) 'ShowSecrets leaked an ignored value through a report or neighboring finding context.'
    $withoutIgnores = @(& $scanner -Path $ignoreInput -AsObject -NoReport -ShowSecrets -IgnoreRules @())
    Assert-True ($withoutIgnores.Count -eq 13) 'Ignore rules cannot be disabled.'
    $customRules = @(@{
        Id = 'reviewed-specific-line'; FileName = 'other.cfg'; Type = 'Credential-Zuweisung'
        Path = Join-Path $ignoreInput 'other.cfg'; Line = 2; Key = 'Password'; Reason = 'Reviewed test case'
    })
    $customFindings = @(& $scanner -Path $ignoreInput -AsObject -NoReport -ShowSecrets -IgnoreRules $customRules)
    Assert-True ($customFindings.Count -eq 12 -and
        @($customFindings | Where-Object Value -eq 'synthetic-other-file').Count -eq 0 -and
        @($customFindings | Where-Object Value -eq 'synthetic-archive-other').Count -eq 1 -and
        @($customFindings | Where-Object Value -eq 'synthetic-reviewed-uft').Count -eq 1) 'Custom ignore rules do not replace defaults or respect path and line scope.'
    foreach ($invalidRule in @(
        @{ Id = 'too-broad'; FileName = 'default.cfg'; Type = 'Credential-Zuweisung'; Reason = 'Test' },
        @{ Id = 'bad-line'; FileName = 'default.cfg'; Type = 'Credential-Zuweisung'; Reason = 'Test'; Line = 0 },
        @{ Id = 'bad-field'; FileName = 'default.cfg'; Type = 'Credential-Zuweisung'; Reason = 'Test'; Key = 'Password'; Seciton = 'RtsUserInfo' }
    )) {
        $rejected = $false
        try { $null = & $scanner -Path $ignoreInput -AsObject -NoReport -IgnoreRules @($invalidRule) }
        catch [System.Management.Automation.RuntimeException] { $rejected = $true }
        Assert-True $rejected 'An invalid or overly broad ignore rule was silently accepted.'
    }

    $overlapInput = Join-Path $testRoot 'ignore-overlap'
    [void][System.IO.Directory]::CreateDirectory($overlapInput)
    $ignoredJwt = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0In0.c3ludGhldGlj'
    [System.IO.File]::WriteAllText((Join-Path $overlapInput 'DeFaUlT.CfG'), "[RtsUserInfo]`nPassword=`"$ignoredJwt`"; pwd=synthetic-neighbor-token")
    $overlapOutput = Join-Path $testRoot 'overlap-output'
    $overlapFindings = @(& $scanner -Path $overlapInput -AsObject -ShowSecrets -ReportDirectory $overlapOutput)
    $overlapRun = Get-ChildItem -LiteralPath $overlapOutput -Directory | Select-Object -First 1
    $overlapReport = [System.IO.File]::ReadAllText((Join-Path $overlapRun.FullName 'scan.txt'))
    Assert-True ($overlapFindings.Count -eq 1 -and $overlapFindings[0].Value -eq 'synthetic-neighbor-token' -and
        -not $overlapReport.Contains($ignoredJwt) -and $overlapReport.Contains('Ignorierte Fundstellen:     2')) 'Overlapping token recognition exposed a reviewed ignored value.'

    $authInput = Join-Path $testRoot 'authorization'
    [void][System.IO.Directory]::CreateDirectory($authInput)
    [System.IO.File]::WriteAllText((Join-Path $authInput 'headers.txt'), @'
Visual Basic
language = "Visual Basic .NET"
Basic synthetic-without-header
Bearer synthetic-without-header
Authorization: Visual Basic
X-Authorization: Basic synthetic-not-authorization
Authorization: Basic dXNlcjpwYXNz
authorization = "Bearer synthetic-auth-token"
{"Authorization": "Bearer synthetic-json-token"}
Proxy-Authorization: Basic cHJveHk6cGFzcw==
'@)
    $authFindings = @(& $scanner -Path $authInput -AsObject -NoReport -ShowSecrets)
    Assert-True ($authFindings.Count -eq 4 -and
        @($authFindings | Where-Object { $_.Type -ne 'Authorization-Header' -or $_.Line -lt 7 }).Count -eq 0) 'Authorization recognition lost real headers or matches Visual Basic and unrelated values.'

    $sheetInput = Join-Path $testRoot 'spreadsheet-input'
    $sheetOutput = Join-Path $testRoot 'spreadsheet-output'
    [void][System.IO.Directory]::CreateDirectory($sheetInput)
    [System.IO.File]::WriteAllBytes((Join-Path $sheetInput 'cells.xlsx'), (New-ZipBytes @{
        'xl/worksheets/sheet1.xml' = @'
<worksheet><sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>Password</t></is></c><c r="B1"/><c r="C1"/></row>
<row r="2"><c r="A2" t="inlineStr"><is><t>Password</t></is></c><c r="C2" t="inlineStr"><is><t>synthetic-gap-value</t></is></c></row>
<row><c r="AA7" t="inlineStr"><is><t>password</t></is></c><c r="AB7" t="inlineStr"><is><t>synthetic adjacent "quoted" value</t></is></c></row>
</sheetData></worksheet>
'@
    }))
    $sheetFindings = @(& $scanner -Path $sheetInput -AsObject -ReportDirectory $sheetOutput -ShowSecrets)
    Assert-True ($sheetFindings.Count -eq 1 -and $sheetFindings[0].LineKind -eq 'Cell' -and
        $sheetFindings[0].Cell -eq 'AA7:AB7' -and
        $sheetFindings[0].Value -eq 'synthetic adjacent "quoted" value') 'Spreadsheet cells are joined across blanks or their locations and complete values are lost.'
    $sheetRun = Get-ChildItem -LiteralPath $sheetOutput -Directory | Select-Object -First 1
    $sheetText = [System.IO.File]::ReadAllText((Join-Path $sheetRun.FullName 'scan.txt'))
    $sheetCsv = @(Import-Csv -LiteralPath (Join-Path $sheetRun.FullName 'findings.csv') -UseCulture)
    Assert-True ($sheetText.Contains('Zelle(n):   AA7:AB7') -and
        $sheetCsv.Count -eq 1 -and $sheetCsv[0].Cell -eq 'AA7:AB7') 'Cell locations are missing from TXT or CSV reports.'

    $encodingRoot = Join-Path $testRoot 'encodings'
    [void][System.IO.Directory]::CreateDirectory($encodingRoot)
    $ansiValue = 'synthetic-caf' + [char]0xE9
    $ansiText = "password=synthetic-before-fallback`n" + ('x' * 70000) + "`npwd=$ansiValue"
    $ansiBytes = [System.Text.Encoding]::GetEncoding(1252).GetBytes($ansiText)
    [System.IO.File]::WriteAllBytes((Join-Path $encodingRoot 'ansi.cfg'), $ansiBytes)
    [System.IO.File]::WriteAllBytes((Join-Path $encodingRoot 'ansi.zip'), (New-ZipBytes @{ 'ansi.cfg' = $ansiBytes }))
    $unicodeValue = 'synthetic-' + [char]::ConvertFromUtf32(0x1F512)
    $boundaryText = ('x' * 65533) + [char]::ConvertFromUtf32(0x1F512) + "`npassword=$unicodeValue"
    [System.IO.File]::WriteAllText(
        (Join-Path $encodingRoot 'boundary.txt'), $boundaryText, [System.Text.UTF8Encoding]::new($false)
    )
    $bomEncodings = @{
        'utf8' = [System.Text.UTF8Encoding]::new($true)
        'utf16le' = [System.Text.UnicodeEncoding]::new($false, $true)
        'utf16be' = [System.Text.UnicodeEncoding]::new($true, $true)
        'utf32le' = [System.Text.UTF32Encoding]::new($false, $true)
        'utf32be' = [System.Text.UTF32Encoding]::new($true, $true)
    }
    foreach ($name in $bomEncodings.Keys) {
        [System.IO.File]::WriteAllText((Join-Path $encodingRoot "$name.txt"), "pwd=$unicodeValue", $bomEncodings[$name])
    }
    [System.IO.File]::WriteAllBytes((Join-Path $encodingRoot 'invalid-bom.txt'), [byte[]]@(0xEF, 0xBB, 0xBF, 0xFF))
    $encodingWarnings = @()
    $encodingErrors = @()
    $encodingOutput = Join-Path $testRoot 'encoding-reports'
    $encodingFindings = @(& $scanner -Path $encodingRoot -AsObject -ShowSecrets -ReportDirectory $encodingOutput `
        -WarningVariable encodingWarnings -WarningAction SilentlyContinue -ErrorVariable encodingErrors -ErrorAction SilentlyContinue)
    Assert-True (@($encodingFindings | Where-Object Value -eq $ansiValue).Count -eq 2 -and
        @($encodingFindings | Where-Object Value -eq 'synthetic-before-fallback').Count -eq 2) 'Late Windows-1252 fallback lost, duplicated or corrupted findings.'
    Assert-True (@($encodingFindings | Where-Object Value -eq $unicodeValue).Count -eq 6) 'Unicode BOMs or a multibyte character across the validation buffer boundary failed.'
    Assert-True ($encodingWarnings.Count -eq 2 -and $encodingErrors.Count -gt 0 -and
        @($encodingFindings | Where-Object { $_.Value.Contains([char]0xFFFD) }).Count -eq 0) 'Invalid encodings were silently replaced or an invalid BOM was treated as ANSI.'
    $encodingRun = Get-ChildItem -LiteralPath $encodingOutput -Directory | Select-Object -First 1
    $encodingReport = [System.IO.File]::ReadAllText((Join-Path $encodingRun.FullName 'scan.txt'))
    Assert-True ($encodingReport.Contains('Windows-1252 angenommen') -and
        $encodingReport.Contains('invalid-bom.txt') -and
        $encodingReport.Contains('Dateien mit Lesefehlern:    1')) 'Encoding assumptions or errors are missing from the report.'

    & {
        $records = [System.Collections.Generic.List[object]]::new()
        function Write-Progress {
            param(
                [int]$Id, [string]$Activity, [string]$Status,
                [string]$CurrentOperation, [int]$PercentComplete = -1, [switch]$Completed
            )
            $records.Add([pscustomobject]@{
                Status = $Status
                Source = $CurrentOperation
                Percent = $PercentComplete
                Completed = [bool]$Completed
            })
        }
        $ProgressPreference = 'Continue'
        $withProgress = @(& $scanner -Path $readableRoot -AsObject -NoReport)
        $scanRecords = @($records | Where-Object { -not $_.Completed -and $_.Percent -ge 0 })
        Assert-True (@($records | Where-Object { -not $_.Completed -and $_.Percent -eq -1 }).Count -gt 0) 'File discovery progress not reported.'
        Assert-True ($scanRecords.Count -ge 2 -and $scanRecords[0].Percent -eq 0 -and
            $scanRecords[-1].Percent -eq 100) 'Scan progress did not span zero to one hundred percent.'
        Assert-True (Test-Path -LiteralPath $scanRecords[0].Source -PathType Leaf) 'Progress did not identify the current file.'
        Assert-True ($scanRecords[-1].Status -like "*$($readableFiles.Count)/$($readableFiles.Count)*" -and
            $records[$records.Count - 1].Completed) 'Final progress count or completion record is missing.'
        Assert-True ($withProgress.Count -eq $readableFiles.Count -and
            @($withProgress | Where-Object Value -ne '[MASKIERT]').Count -eq 0) 'Progress changed the findings pipeline.'

        $records.Clear()
        $ProgressPreference = 'SilentlyContinue'
        $withoutProgress = @(& $scanner -Path $readableRoot -AsObject -NoReport)
        Assert-True ($records.Count -eq 0 -and $withoutProgress.Count -eq $withProgress.Count) 'PowerShell progress preference was not respected.'

        $records.Clear()
        $ProgressPreference = 'Continue'
        $emptyProgressRoot = Join-Path $testRoot 'progress-empty'
        [void][System.IO.Directory]::CreateDirectory($emptyProgressRoot)
        $emptyFindings = @(& $scanner -Path $emptyProgressRoot -AsObject -NoReport)
        Assert-True ($emptyFindings.Count -eq 0 -and
            @($records | Where-Object Percent -eq 100).Count -gt 0 -and
            $records[$records.Count - 1].Completed) 'Empty-directory progress did not complete cleanly.'

        $records.Clear()
        $firstFinding = @(& $scanner -Path $readableRoot -AsObject -NoReport | Select-Object -First 1)
        Assert-True ($firstFinding.Count -eq 1 -and $records.Count -gt 0 -and
            $records[$records.Count - 1].Completed) 'Progress was not cleared after the pipeline stopped early.'
    }

    $formats = Join-Path $testRoot 'formats'
    [void][System.IO.Directory]::CreateDirectory($formats)
    $docx = New-ZipBytes @{
        'word/document.xml' = '<w:document xmlns:w="urn:word"><w:body><w:p><w:r><w:t>pass</w:t></w:r><w:r><w:t>word=synthetic-docx</w:t></w:r></w:p></w:body></w:document>'
        'word/header1.xml' = '<w:hdr xmlns:w="urn:word"><w:p><w:r><w:t>api_key=synthetic-header</w:t></w:r></w:p></w:hdr>'
    }
    [System.IO.File]::WriteAllBytes((Join-Path $formats 'document.docx'), $docx)
    [System.IO.File]::WriteAllBytes((Join-Path $formats 'book.xlsx'), (New-ZipBytes @{
        'xl/sharedStrings.xml' = '<sst><si><t>password</t></si><si><r><t>synthetic-</t></r><r><t>xlsx</t></r></si></sst>'
        'xl/worksheets/sheet1.xml' = '<worksheet><sheetData><row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row></sheetData></worksheet>'
    }))
    [System.IO.File]::WriteAllBytes((Join-Path $formats 'slides.pptx'), (New-ZipBytes @{
        'ppt/slides/slide1.xml' = '<p:sld xmlns:p="urn:ppt" xmlns:a="urn:drawing"><a:p><a:r><a:t>password=</a:t></a:r><a:r><a:t>synthetic-pptx</a:t></a:r></a:p></p:sld>'
        'ppt/notesSlides/notesSlide1.xml' = '<a:p xmlns:a="urn:drawing"><a:r><a:t>token=synthetic-notes</a:t></a:r></a:p>'
    }))
    [System.IO.File]::WriteAllBytes((Join-Path $formats 'bundle.zip'), (New-ZipBytes @{
        'nested/document.docx' = $docx
        '../outside.txt' = 'pwd=synthetic-virtual-path'
        '.git/ignored.txt' = 'pwd=synthetic-excluded-archive'
        'nested.zip' = (New-ZipBytes @{ 'config.ini' = 'pwd=synthetic-nested-zip' })
        'plain/Script.mts' = 'pwd=synthetic-archived-mts'
        'plain/misnamed.pdf' = 'pwd=synthetic-archived-text'
    }))
    $formatFindings = @(& $scanner -Path $formats -ShowSecrets -AsObject -NoReport)
    foreach ($expected in @('synthetic-xlsx', 'synthetic-pptx', 'synthetic-notes',
        'synthetic-nested-zip', 'synthetic-virtual-path', 'synthetic-header', 'synthetic-docx',
        'synthetic-archived-mts', 'synthetic-archived-text')) {
        Assert-True (@($formatFindings | Where-Object Value -eq $expected).Count -gt 0) "Missing format finding: $expected"
    }
    Assert-True (@($formatFindings | Where-Object Value -eq 'synthetic-excluded-archive').Count -eq 0) 'Archive exclusions ignored.'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $testRoot 'outside.txt'))) 'Archive path escaped to disk.'
    Assert-True (@($formatFindings | Where-Object { $_.Path -like '*bundle.zip!nested/document.docx!word/document.xml' }).Count -eq 1) 'Nested finding lost its container path.'
    $maskedFormats = @(& $scanner -Path $formats -AsObject -NoReport)
    Assert-True (@($maskedFormats | Where-Object Value -ne '[MASKIERT]').Count -eq 0) 'Extracted content is not masked.'

    $depthWarnings = @()
    $limited = @(& $scanner -Path $formats -MaxArchiveDepth 1 -ShowSecrets -AsObject -NoReport -WarningVariable depthWarnings -WarningAction SilentlyContinue)
    Assert-True ($depthWarnings.Count -gt 0) 'Missing nesting limit warning.'
    Assert-True (@($limited | Where-Object Value -eq 'synthetic-nested-zip').Count -eq 0) 'Archive nesting limit ignored.'
    $entryErrors = @()
    $null = & $scanner -Path $formats -MaxArchiveEntries 1 -AsObject -NoReport -ErrorAction SilentlyContinue -ErrorVariable entryErrors
    Assert-True ($entryErrors.Count -gt 0) 'Archive entry limit ignored.'

    $unsafe = Join-Path $testRoot 'unsafe'
    [void][System.IO.Directory]::CreateDirectory($unsafe)
    [System.IO.File]::WriteAllBytes((Join-Path $unsafe 'dtd.docx'), (New-ZipBytes @{
        'word/document.xml' = '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///nonexistent-sensitive-file">]><x>&e;</x>'
    }))
    [System.IO.File]::WriteAllBytes((Join-Path $unsafe 'large.zip'), (New-ZipBytes @{
        'large.txt' = ('a' * (1MB + 1))
    }))
    $unsafeWarnings = @()
    $null = & $scanner -Path $unsafe -AsObject -NoReport -MaxFileSizeMB 1 -WarningVariable unsafeWarnings -WarningAction SilentlyContinue
    Assert-True ($unsafeWarnings.Count -eq 2) 'DTD or expanded entry size limit not enforced.'
    $budgetRoot = Join-Path $testRoot 'budget'
    [void][System.IO.Directory]::CreateDirectory($budgetRoot)
    [System.IO.File]::WriteAllBytes((Join-Path $budgetRoot 'budget.zip'), (New-ZipBytes @{
        'first.txt' = (('a' * 700000) + "`npwd=synthetic-budget-first")
        'second.txt' = (('b' * 700000) + "`npwd=synthetic-budget-second")
    }))
    $budgetWarnings = @()
    $budgetFindings = @(& $scanner -Path $budgetRoot -AsObject -NoReport -MaxExpandedSizeMB 1 -WarningVariable budgetWarnings -WarningAction SilentlyContinue)
    Assert-True ($budgetWarnings.Count -eq 1 -and $budgetFindings.Count -eq 1) 'Cumulative expanded byte limit ignored.'
    [System.IO.File]::Delete((Join-Path $budgetRoot 'budget.zip'))
    $exactText = "pwd=synthetic-exact`n"
    $exactText += 'a' * (1MB - $exactText.Length)
    [System.IO.File]::WriteAllBytes((Join-Path $budgetRoot 'exact.zip'), (New-ZipBytes @{ 'exact.txt' = $exactText }))
    $exactWarnings = @()
    $exactFindings = @(& $scanner -Path $budgetRoot -AsObject -NoReport -MaxFileSizeMB 1 -MaxExpandedSizeMB 1 -MaxArchiveEntries 1 -WarningVariable exactWarnings)
    Assert-True ($exactWarnings.Count -eq 0 -and $exactFindings.Count -eq 1) 'Exact size/entry limits should be allowed without an incomplete-scan warning.'
    [System.IO.File]::Delete((Join-Path $budgetRoot 'exact.zip'))
    [System.IO.File]::WriteAllBytes((Join-Path $budgetRoot 'entry-budget.zip'), (New-ZipBytes @{
        'outer.txt' = 'pwd=synthetic-outer-budget'
        'inner.zip' = (New-ZipBytes @{ 'first.txt' = 'pwd=synthetic-inner-one'; 'second.txt' = 'pwd=synthetic-inner-two' })
    }))
    $entryWarnings = @()
    $entryFindings = @(& $scanner -Path $budgetRoot -AsObject -NoReport -MaxArchiveEntries 3 -ShowSecrets -WarningVariable entryWarnings -WarningAction SilentlyContinue)
    Assert-True ($entryWarnings.Count -eq 1 -and $entryFindings.Count -eq 1 -and $entryFindings[0].Value -eq 'synthetic-outer-budget') 'Nested entry counts did not share the parent budget or stopped eligible siblings.'

    $external = Join-Path $testRoot 'external'
    [void][System.IO.Directory]::CreateDirectory($external)
    $sevenZip = $null
    foreach ($candidate in @('C:\Program Files\7-Zip\7z.exe', 'C:\Program Files (x86)\7-Zip\7z.exe')) {
        if (Test-Path -LiteralPath $candidate) { $sevenZip = $candidate; break }
    }
    if (-not $sevenZip) {
        $command = Get-Command 7z.exe,7zz.exe,7za.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $command) { $sevenZip = $command.Source }
    }
    if ($sevenZip) {
        $source = Join-Path $testRoot 'archive-input.txt'
        [System.IO.File]::WriteAllText($source, 'password=synthetic-external-archive')
        foreach ($format in @('7z', 'tar', 'gzip')) {
            $archiveFile = Join-Path $external ("container.$format")
            $null = & $sevenZip a "-t$format" $archiveFile $source '-bd' '-bb0'
            Assert-True ($LASTEXITCODE -eq 0) "Could not create $format fixture."
        }
        [System.IO.File]::WriteAllBytes((Join-Path $external 'stored.rar'), (New-TestRarBytes))
        $externalFindings = @(& $scanner -Path $external -ShowSecrets -AsObject -NoReport)
        Assert-True (@($externalFindings | Where-Object Value -eq 'synthetic-external-archive').Count -eq 3) '7z/tar/gzip extraction failed.'
        Assert-True (@($externalFindings | Where-Object Value -eq 'synthetic-rar').Count -eq 1) 'RAR extraction failed.'
        $specialName = Join-Path $testRoot '@literal name.txt'
        [System.IO.File]::WriteAllText($specialName, 'password=synthetic-at-name')
        $null = & $sevenZip a '-t7z' (Join-Path $external 'special.7z') $specialName '-bd' '-bb0'
        Assert-True ($LASTEXITCODE -eq 0) 'Could not create special-name archive.'
        $specialFindings = @(& $scanner -Path $external -ShowSecrets -AsObject -NoReport)
        Assert-True (@($specialFindings | Where-Object Value -eq 'synthetic-at-name').Count -eq 1) 'Literal archive name with @ and spaces not handled.'
        $embedded = Join-Path $external 'embedded.zip'
        [System.IO.File]::WriteAllBytes($embedded, (New-ZipBytes @{
            'inside.7z' = [System.IO.File]::ReadAllBytes((Join-Path $external 'container.7z'))
        }))
        $nestedExternal = @(& $scanner -Path $external -ShowSecrets -AsObject -NoReport)
        Assert-True (@($nestedExternal | Where-Object { $_.Path -like '*embedded.zip!inside.7z!*' -and $_.Value -eq 'synthetic-external-archive' }).Count -eq 1) 'Nested external archive extraction failed.'
        $encrypted = Join-Path $external 'encrypted.7z'
        $null = & $sevenZip a '-t7z' '-pSynthetic-Test-Only' $encrypted $source '-bd' '-bb0'
        Assert-True ($LASTEXITCODE -eq 0) 'Could not create encrypted fixture.'
        $encryptedWarnings = @()
        $null = & $scanner -Path $external -AsObject -NoReport -WarningVariable encryptedWarnings -WarningAction SilentlyContinue
        Assert-True ($encryptedWarnings.Count -gt 0) 'Encrypted archive not reported.'
    }
    else { Write-Output 'External archive integration skipped: 7-Zip not installed.' }

    $pdfRoot = Join-Path $testRoot 'pdf'
    [void][System.IO.Directory]::CreateDirectory($pdfRoot)
    [System.IO.File]::WriteAllBytes((Join-Path $pdfRoot 'sample.pdf'), (New-TestPdfBytes))
    $pdfWarnings = @()
    $pdfFindings = @(& $scanner -Path $pdfRoot -ShowSecrets -AsObject -NoReport -WarningVariable pdfWarnings -WarningAction SilentlyContinue)
    if ($null -ne (Get-Command pdftotext.exe -CommandType Application -ErrorAction SilentlyContinue)) {
        Assert-True (@($pdfFindings | Where-Object Value -eq 'synthetic-pdf').Count -eq 1) 'PDF text extraction failed.'
    }
    else {
        Assert-True ($pdfFindings.Count -eq 0 -and $pdfWarnings.Count -eq 1) 'Missing PDF converter not reported.'
        Write-Output 'PDF extraction integration skipped: pdftotext not installed (missing-tool warning verified).'
    }

    $reportInput = Join-Path $testRoot 'report-input'
    $reportOutput = Join-Path $testRoot 'report-output'
    [void][System.IO.Directory]::CreateDirectory($reportInput)
    $reportScript = Join-Path $reportInput 'Script.mts'
    [System.IO.File]::WriteAllText($reportScript, "comment`nPWD = `"synthetic-report-password`"; token = `"=1+1`"; other = `"synthetic-private-context`"")
    [System.IO.File]::WriteAllText((Join-Path $reportInput 'empty.txt'), '')
    [System.IO.File]::WriteAllBytes((Join-Path $reportInput 'binary.bin'), [byte[]]@(0, 1, 2))
    [System.IO.File]::WriteAllBytes((Join-Path $reportInput 'broken.zip'), [byte[]]@(0x50, 0x4B, 3, 4, 0, 0))
    [System.IO.File]::WriteAllBytes((Join-Path $reportInput 'office.docx'), $docx)
    [System.IO.File]::WriteAllBytes((Join-Path $reportInput 'bundle.zip'), (New-ZipBytes @{
        'inner.ini' = 'pwd=synthetic-report-archive'
        'binary.bin' = [byte[]]@(0, 1, 2)
    }))
    [void][System.IO.Directory]::CreateDirectory((Join-Path $reportInput '.git'))
    $display = @(& $scanner -Path $reportInput -ReportDirectory $reportOutput -ErrorAction SilentlyContinue 6>&1)
    $console = ($display | ForEach-Object { $_.ToString() }) -join "`n"
    Assert-True ($console.Contains('Fundstelle: ' + $reportScript) -and $console.Contains('Zeile:      2') -and
        $console.Contains('Ausschnitt:') -and $console.Contains('Extraktionszeile:')) 'Readable console findings are incomplete.'
    $runDirectory = @(Get-ChildItem -LiteralPath $reportOutput -Directory)
    Assert-True ($runDirectory.Count -eq 1) 'Expected a separate directory for each report run.'
    $textReport = [System.IO.File]::ReadAllText((Join-Path $runDirectory[0].FullName 'scan.txt'))
    $csvReport = @(Import-Csv -LiteralPath (Join-Path $runDirectory[0].FullName 'findings.csv') -UseCulture)
    foreach ($text in @($console, $textReport)) {
        Assert-True (-not $text.Contains('synthetic-report-password') -and -not $text.Contains('synthetic-private-context') -and
            -not $text.Contains('=1+1') -and -not $text.Contains('synthetic-report-archive')) 'Masked report exposes a value or unrelated line context.'
        Assert-True ($text.Contains('Status:                     Mit Einschraenkungen beendet') -and
            $text.Contains('Dateien ermittelt:          6') -and
            $text.Contains('Dateien ausgewertet:        3') -and
            $text.Contains('Teilweise ausgewertet:      1') -and
            $text.Contains('Nicht ausgewertet:          1') -and
            $text.Contains('Dateien mit Lesefehlern:    1') -and
            $text.Contains('Ausgeschlossene Ordner:     1') -and
            $text.Contains('Dateien mit Fundstellen:    3') -and
            $text.Contains('Verdaechtige Fundstellen:   5')) 'Report summary counts are inconsistent.'
        Assert-True ($text.Contains('binary.bin') -and $text.Contains('broken.zip') -and
            $text.Contains('Grund:')) 'Skipped and failed inputs are missing from the report.'
    }
    Assert-True ($csvReport.Count -eq 5 -and @($csvReport | Where-Object Value -ne '[MASKIERT]').Count -eq 0 -and
        @($csvReport | Where-Object { $_.Context.Contains('synthetic-') -or $_.Context.Contains('=1+1') }).Count -eq 0) 'CSV findings or masking do not match the console.'
    Assert-True (@($csvReport | Where-Object LineKind -eq 'Extracted').Count -eq 2) 'Extracted document line locations are not distinguished.'
    $acl = Get-Acl -LiteralPath $runDirectory[0].FullName
    Assert-True $acl.AreAccessRulesProtected 'Reports inherit potentially broad directory access.'

    $clearReportOutput = Join-Path $testRoot 'clear-report-output'
    $clearReportFindings = @(& $scanner -Path $reportInput -AsObject -ShowSecrets -ReportDirectory $clearReportOutput -ErrorAction SilentlyContinue)
    Assert-True (@($clearReportFindings | Where-Object Value -eq '=1+1').Count -eq 1) 'Object mode changed the actual credential value.'
    $clearDirectory = Get-ChildItem -LiteralPath $clearReportOutput -Directory | Select-Object -First 1
    $clearCsv = @(Import-Csv -LiteralPath (Join-Path $clearDirectory.FullName 'findings.csv') -UseCulture)
    Assert-True (@($clearCsv | Where-Object Value -eq "'=1+1").Count -eq 1) 'CSV formula-like values are not neutralized.'
    $clearText = [System.IO.File]::ReadAllText((Join-Path $clearDirectory.FullName 'scan.txt'))
    Assert-True ($clearText.Contains('synthetic-report-password') -and $clearText.Contains('synthetic-private-context')) 'Explicit plaintext mode does not include the requested context.'

    $unsafeReportRejected = $false
    try { $null = & $scanner -Path $reportInput -ReportDirectory (Join-Path $reportInput 'reports') -AsObject }
    catch [System.Management.Automation.RuntimeException] { $unsafeReportRejected = $true }
    Assert-True ($unsafeReportRejected -and -not (Test-Path -LiteralPath (Join-Path $reportInput 'reports'))) 'Report output inside the input tree was not rejected before creation.'

    $emptyReportInput = Join-Path $testRoot 'empty-report-input'
    $emptyReportOutput = Join-Path $testRoot 'empty-report-output'
    [void][System.IO.Directory]::CreateDirectory($emptyReportInput)
    $null = & $scanner -Path $emptyReportInput -ReportDirectory $emptyReportOutput -AsObject
    $emptyDirectory = Get-ChildItem -LiteralPath $emptyReportOutput -Directory | Select-Object -First 1
    $emptyCsvPath = Join-Path $emptyDirectory.FullName 'findings.csv'
    Assert-True (([System.IO.File]::ReadAllLines($emptyCsvPath)).Count -eq 1 -and
        @(Import-Csv -LiteralPath $emptyCsvPath -UseCulture).Count -eq 0) 'Empty scans must still write CSV column headers.'
    Assert-True (([System.IO.File]::ReadAllText((Join-Path $emptyDirectory.FullName 'scan.txt'))).Contains('Keine Fundstellen erkannt.')) 'An empty scan lacks an explicit no-findings result.'

    $abortedReportOutput = Join-Path $testRoot 'aborted-report-output'
    $oneFinding = @(& $scanner -Path $readableRoot -AsObject -ReportDirectory $abortedReportOutput | Select-Object -First 1)
    $abortedDirectory = Get-ChildItem -LiteralPath $abortedReportOutput -Directory | Select-Object -First 1
    $abortedText = [System.IO.File]::ReadAllText((Join-Path $abortedDirectory.FullName 'scan.txt'))
    Assert-True ($oneFinding.Count -eq 1 -and $abortedText.Contains('ABGEBROCHEN / UNVOLLSTAENDIG') -and
        @(Import-Csv -LiteralPath (Join-Path $abortedDirectory.FullName 'findings.csv') -UseCulture).Count -eq 1) 'Interrupted scans must preserve partial findings without reporting success.'

    $streamInput = Join-Path $testRoot 'stream-input'
    $streamOutput = Join-Path $testRoot 'stream-reports'
    [void][System.IO.Directory]::CreateDirectory($streamInput)
    $streamValue = 'synthetic "quoted",; value'
    [System.IO.File]::WriteAllText((Join-Path $streamInput 'many.cfg'), ("password='$streamValue'`n" * 270))
    & {
        $seen = 0
        & $scanner -Path $streamInput -AsObject -ShowSecrets -ReportDirectory $streamOutput | ForEach-Object {
            $seen++
            if ($seen -eq 128 -or $seen -eq 256) {
                $run = Get-ChildItem -LiteralPath $streamOutput -Directory | Select-Object -First 1
                $liveCsv = @(Import-Csv -LiteralPath (Join-Path $run.FullName 'findings.csv') -UseCulture)
                $liveText = Get-Content -LiteralPath (Join-Path $run.FullName 'scan.txt') -Raw -Encoding UTF8
                Assert-True ($liveCsv.Count -eq $seen -and
                    @($liveCsv | Where-Object Value -ne $streamValue).Count -eq 0) 'CSV batches are not readable during the scan or corrupt quoting.'
                Assert-True ($liveText.Contains('LAEUFT / UNVOLLSTAENDIG') -and
                    $liveText.Contains("[Fund $seen]") -and -not $liveText.Contains('SCAN-ZUSAMMENFASSUNG')) 'Incremental TXT findings or the unfinished-run marker are missing.'
            }
        }
        Assert-True ($seen -eq 270) 'Incremental reports changed the object pipeline.'
    }
    $streamRun = Get-ChildItem -LiteralPath $streamOutput -Directory | Select-Object -First 1
    $streamCsv = @(Import-Csv -LiteralPath (Join-Path $streamRun.FullName 'findings.csv') -UseCulture)
    $streamText = [System.IO.File]::ReadAllText((Join-Path $streamRun.FullName 'scan.txt'))
    Assert-True ($streamCsv.Count -eq 270 -and $streamCsv[-1].Line -eq 270 -and
        $streamText.Contains('Verdaechtige Fundstellen:   270') -and
        $streamText.IndexOf('SCAN-ZUSAMMENFASSUNG') -gt $streamText.IndexOf('[Fund 270]')) 'Final partial CSV batch or appended summary is incomplete.'

    $contextInput = Join-Path $testRoot 'long-context'
    [void][System.IO.Directory]::CreateDirectory($contextInput)
    [System.IO.File]::WriteAllText((Join-Path $contextInput 'long.mts'),
        (('x' * 1000) + ' PWD = "synthetic-context-value" ' + ('y' * 1000)))
    $bounded = @(& $scanner -Path $contextInput -AsObject -NoReport -ShowSecrets)
    Assert-True ($bounded.Count -eq 1 -and $bounded[0].Context.Length -le 212 -and
        $bounded[0].Context.Contains('PWD = "synthetic-context-value"')) 'Long context must remain bounded around the actual finding.'

    foreach ($failurePoint in @('DuringScan', 'AtCompletion', 'CsvDuringScan')) {
        & {
            $failedReportOutput = Join-Path $testRoot "failed-report-$failurePoint"
            $failure = @{ Injected = $false }
            function Write-Progress {
                param(
                    [int]$Id, [string]$Activity, [string]$Status,
                    [string]$CurrentOperation, [int]$PercentComplete = -1, [switch]$Completed
                )
                if (-not $failure.Injected -and
                    (($Completed -and $failurePoint -eq 'AtCompletion') -or
                    (-not $Completed -and $PercentComplete -eq 0 -and $failurePoint -in @('DuringScan', 'CsvDuringScan')))) {
                    $failure.Injected = $true
                    $kind = 'Text'
                    if ($failurePoint -eq 'CsvDuringScan') { $kind = 'Csv' }
                    $reportWriters[$kind].Dispose()
                    $reportWriters[$kind] = [System.IO.StreamWriter]::new(
                        [ScannerFailingReportStream]::new(), [System.Text.UTF8Encoding]::new($false), 128
                    )
                }
            }
            $ProgressPreference = 'Continue'
            $information = @()
            $writeFailed = $false
            $failureInput = $readableRoot
            if ($failurePoint -eq 'CsvDuringScan') { $failureInput = $streamInput }
            try {
                $null = & $scanner -Path $failureInput -ReportDirectory $failedReportOutput `
                    -InformationVariable information -ErrorAction Stop 6>&1
            }
            catch [System.Management.Automation.RuntimeException] { $writeFailed = $true }
            $failureDisplay = ($information | ForEach-Object { $_.ToString() }) -join "`n"
            Assert-True ($failure.Injected -and $writeFailed -and
                $failureDisplay.Contains('BERICHTSSPEICHERUNG FEHLGESCHLAGEN') -and
                -not $failureDisplay.Contains('TXT-Bericht:')) "A report write failure must be explicit, not look like a saved report ($failurePoint)."
        }
    }

    $empty = Join-Path $testRoot 'empty'
    [void][System.IO.Directory]::CreateDirectory($empty)
    & {
        . $scanner -Path $empty -AsObject -NoReport
        $probeStream = [ScannerCountingStream]::new([byte[]]::new(8MB))
        try {
            $null = Invoke-ScanContent -Stream $probeStream -Name 'binary.bin' -Source 'synthetic.bin' `
                -Depth 0 -Budget @{ Remaining = 100MB; Entries = 0 }
            Assert-True ($probeStream.BytesRead -le 4096) 'Binary rejection still reads the complete file.'
        }
        finally { $probeStream.Dispose() }
        $null = Find-InText -Text ("password=synthetic-counter-only`n" * 2000) -Source 'synthetic.cfg'
        Assert-True ($stats.Findings -eq 2000 -and $findingCounts['Credential-Zuweisung'] -eq 2000 -and
            $reportBuffer.Count -eq 0) 'NoReport retains findings or loses aggregate counts.'
        $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $output = Invoke-LocalProgram $shell @('-NoProfile', '-NonInteractive', '-Command', '[Console]::Write("synthetic argument")')
        Assert-True ([System.Text.Encoding]::UTF8.GetString($output) -eq 'synthetic argument') 'External process quoting failed.'
        $ToolTimeoutSeconds = 1
        $timedOut = $false
        try { $null = Invoke-LocalProgram $shell @('-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 10') }
        catch [System.TimeoutException] { $timedOut = $true }
        Assert-True $timedOut 'External process timeout not enforced.'
        $ToolTimeoutSeconds = 10
        $limitedOutput = $false
        try { $null = Invoke-LocalProgram $shell @('-NoProfile', '-NonInteractive', '-Command', '[Console]::Write("a" * 1000)') -Limit 100 }
        catch [System.IO.InvalidDataException] { $limitedOutput = $true }
        Assert-True $limitedOutput 'External output size limit ignored.'
        $missingRejected = $false
        try { $null = Invoke-LocalProgram (Join-Path $empty 'missing-tool.exe') @() }
        catch [System.ComponentModel.Win32Exception] { $missingRejected = $true }
        Assert-True $missingRejected 'Missing executable error was hidden by process cleanup.'
        $emptyExitCode = 0
        $emptyOutput = Invoke-LocalProgram $shell @('-NoProfile', '-NonInteractive', '-Command', 'exit 3') `
            -SuccessExitCodes @(0, 3) -ExitCode ([ref]$emptyExitCode)
        Assert-True ($emptyExitCode -eq 3 -and $emptyOutput.Length -eq 0) 'Explicit successful worker status was not returned.'
        $nonzeroRejected = $false
        try { $null = Invoke-LocalProgram $shell @('-NoProfile', '-NonInteractive', '-Command', 'exit 3') }
        catch [System.IO.InvalidDataException] { $nonzeroRejected = $true }
        Assert-True $nonzeroRejected 'Nonzero converter exit codes are accepted without explicit approval.'
    }
    & {
        . $scanner -Path $empty -AsObject -NoReport
        $officeAvailable.Excel = $true
        $workerResult = @{ ExitCode = 3; Text = "`r`n" }
        function Get-Process {
            param([string]$Name)
            Assert-True ($Name -eq 'EXCEL') 'Unexpected process lookup in empty-workbook test.'
        }
        function Invoke-LocalProgram {
            param([string]$Program, [string[]]$ArgumentList, [int[]]$SuccessExitCodes, [ref]$ExitCode)
            Assert-True (3 -in $SuccessExitCodes) 'Excel empty-workbook status was not allowed.'
            $ExitCode.Value = $workerResult.ExitCode
            return ,([System.Text.Encoding]::UTF8.GetBytes($workerResult.Text))
        }
        $content = [byte[]]@(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)
        $currentFile = @{ Path = 'empty.xls'; HadText = $false; Incomplete = $false; Failed = $false }
        $emptyWarnings = @(Invoke-ScanContent -Bytes $content -Name 'empty.xls' -Source 'empty.xls' `
            -Depth 0 -Budget @{ Remaining = 100MB; Entries = 0 } -LocalFile 'empty.xls' 3>&1)
        Assert-True ($emptyWarnings.Count -eq 0 -and $issues.Count -eq 0 -and
            $currentFile.HadText -and -not $currentFile.Incomplete -and
            $stats.EmptyWorkbooks -eq 1 -and $stats.Scanned -eq 1 -and $stats.Findings -eq 0) 'An explicitly empty workbook is not counted as successfully read.'
        $workerResult.ExitCode = 0
        $currentFile = @{ Path = 'unreadable.xls'; HadText = $false; Incomplete = $false; Failed = $false }
        $unreadableWarnings = @(Invoke-ScanContent -Bytes $content -Name 'unreadable.xls' -Source 'unreadable.xls' `
            -Depth 0 -Budget @{ Remaining = 100MB; Entries = 0 } -LocalFile 'unreadable.xls' 3>&1)
        Assert-True ($unreadableWarnings.Count -eq 1 -and $issues.Count -eq 1 -and
            $currentFile.Incomplete -and -not $currentFile.HadText -and
            $stats.EmptyWorkbooks -eq 1) 'Missing extracted text without an empty-workbook confirmation is silently accepted.'
        $workerResult.Text = @'
{"Kind":"Row","Sheet":"Credentials","Row":12,"Cells":[{"Column":27,"Text":"password"},{"Column":28,"Text":"synthetic complete cell value"}]}
{"Kind":"Row","Sheet":"Credentials","Row":13,"Cells":[{"Column":1,"Text":"Password"}]}
{"Kind":"Row","Sheet":"Credentials","Row":14,"Cells":[{"Column":1,"Text":"Password"},{"Column":3,"Text":"synthetic-disconnected"}]}
{"Kind":"Row","Sheet":"Credentials","Row":15,"Cells":[{"Column":2,"Text":"pwd=synthetic-inline-cell"}]}
{"Kind":"Unscanned"}
'@
        $currentFile = @{ Path = 'cells.xls'; HadText = $false; Incomplete = $false; Failed = $false }
        $excelResults = @(Invoke-ScanContent -Bytes $content -Name 'cells.xls' -Source 'cells.xls' `
            -Depth 0 -Budget @{ Remaining = 100MB; Entries = 0 } -LocalFile 'cells.xls' 3>&1)
        $excelWarnings = @($excelResults | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        $excelFindings = @($excelResults | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] })
        Assert-True ($excelFindings.Count -eq 2 -and $excelWarnings.Count -eq 1 -and
            $currentFile.HadText -and $currentFile.Incomplete -and
            @($excelFindings | Where-Object { $_.Sheet -eq 'Credentials' -and $_.Cell -eq 'AA12:AB12' -and $_.Line -eq 12 }).Count -eq 1 -and
            @($excelFindings | Where-Object { $_.Sheet -eq 'Credentials' -and $_.Cell -eq 'B15' -and $_.LineKind -eq 'Cell' }).Count -eq 1) 'Excel metadata, gaps or explicitly unscanned workbook content are handled incorrectly.'
        foreach ($invalidMetadata in @('not-json', '{"Kind":"Row","Sheet":"Test","Row":1,"Cells":[{"Column":1}]}',
            '{"Kind":"Row","Sheet":"Test","Row":0,"Cells":[{"Column":1,"Text":"password=synthetic"}]}')) {
            $workerResult.Text = $invalidMetadata
            $rejectedMetadata = $false
            try {
                $null = Invoke-ScanContent -Bytes $content -Name 'invalid.xls' -Source 'invalid.xls' `
                    -Depth 0 -Budget @{ Remaining = 100MB; Entries = 0 } -LocalFile 'invalid.xls'
            }
            catch [System.IO.InvalidDataException] { $rejectedMetadata = $true }
            Assert-True $rejectedMetadata 'Invalid Excel metadata was silently accepted as a completed scan.'
        }
    }
    & {
        $excelIgnore = @(@{
            Id = 'reviewed-cell'; FileName = 'reviewed.xls'; Type = 'Credential-Zuweisung'
            Key = 'Password'; Reason = 'Reviewed synthetic cell'
        })
        . $scanner -Path $empty -AsObject -NoReport -ShowSecrets -IgnoreRules $excelIgnore
        $cellFindings = @(Find-InExcelText -Source 'reviewed.xls' -Text (
            '{"Kind":"Row","Sheet":"Review","Row":1,"Cells":[{"Column":1,"Text":"Password"},{"Column":2,"Text":"' +
            $ignoredJwt + '"},{"Column":4,"Text":"api_key"},{"Column":5,"Text":"synthetic-real-cell"}]}'
        ))
        Assert-True ($cellFindings.Count -eq 1 -and $cellFindings[0].Value -eq 'synthetic-real-cell' -and
            $stats.Ignored -eq 1) 'A token detector bypassed an ignored spreadsheet pair.'
        $neighborCells = @(Find-InExcelText -Source 'reviewed.xls' -Text @'
{"Kind":"Row","Sheet":"Review","Row":2,"Cells":[{"Column":1,"Text":"client_secret"},{"Column":2,"Text":"Password=\"synthetic-reviewed-cell\"; pwd=synthetic-cell-neighbor"}]}
'@)
        Assert-True ($neighborCells.Count -eq 1 -and $neighborCells[0].Value -eq 'synthetic-cell-neighbor' -and
            -not $neighborCells[0].Context.Contains('synthetic-reviewed-cell')) 'A spreadsheet pair or neighboring finding exposed an ignored direct cell value.'
    }
    if ($IncludeOfficeIntegration) {
        $legacy = Join-Path $testRoot 'legacy'
        [void][System.IO.Directory]::CreateDirectory($legacy)
        $failedKinds = @()
        foreach ($kind in @('Word', 'Excel', 'PowerPoint')) {
            try { Test-LegacyOffice -Kind $kind -Directory $legacy }
            catch [System.TimeoutException], [System.IO.InvalidDataException] {
                Write-Warning "Office integration failed ($($_.Exception.GetType().Name)): $kind"
                $failedKinds += $kind
            }
        }
        Assert-True ($failedKinds.Count -eq 0) "Office integration failed: $($failedKinds -join ', ')"
    }
    Write-Output 'All sensitive-data scanner tests passed.'
}
finally {
    [System.IO.Directory]::Delete($testRoot, $true)
}
