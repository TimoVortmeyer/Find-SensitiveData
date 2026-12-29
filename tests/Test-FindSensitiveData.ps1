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
            . $scanner -Path $Directory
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
        $found = @(& $scanner -Path $Directory -ShowSecrets)
        Assert-True (@($found | Where-Object Value -eq "synthetic-legacy-$Kind").Count -eq 1) "Legacy Office extraction failed: $Kind"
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
                $sheet.Cells.Item(1, 1) = 'password'
                $sheet.Cells.Item(1, 2) = 'synthetic-legacy-Excel'
                $document.SaveAs($file, 56)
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
    $nested = Join-Path $testRoot 'nested'
    [void][System.IO.Directory]::CreateDirectory($nested)
    $fixture = @'
password = "synthetic secret with spaces"
{"api_key": "synthetic-api-key", "username": "synthetic-user"}
<Password>synthetic-xml-secret</Password>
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

    $masked = @(& $scanner -Path $testRoot)
    Assert-True ($masked.Count -eq 8) 'Unexpected default finding count.'
    Assert-True (@($masked | Where-Object Value -ne '[MASKIERT]').Count -eq 0) 'Default output exposes a value.'
    Assert-True (@($masked | Where-Object { $_.Path -eq $fixturePath -and $_.Line -eq 2 }).Count -eq 2) 'Multiple matches on one line not reported.'
    Assert-True (@($masked | Where-Object Type -eq 'E-Mail-Adresse').Count -eq 0) 'Email scanning should be opt-in.'

    $clear = @(& $scanner -Path $testRoot -ShowSecrets -IncludeEmailAddresses)
    Assert-True (@($clear | Where-Object Value -eq 'synthetic secret with spaces').Count -eq 1) 'Quoted password not preserved.'
    Assert-True (@($clear | Where-Object Value -eq 'synthetic-xml-secret').Count -eq 1) 'XML password not detected.'
    Assert-True (@($clear | Where-Object Value -eq 'synthetic-unicode-secret').Count -eq 1) 'UTF-16 BOM not handled.'
    Assert-True (@($clear | Where-Object Value -eq 'person@example.invalid').Count -eq 1) 'Email address not detected.'
    Assert-True (@($clear | Where-Object Value -eq 'synthetic-user:synthetic-url-secret').Count -eq 1) 'URL credentials not detected.'

    $allDirectories = @(& $scanner -Path $testRoot -ExcludeDirectory @() -ShowSecrets)
    Assert-True (@($allDirectories | Where-Object Value -eq 'excluded-secret').Count -eq 1) 'Directory exclusion cannot be disabled.'

    $tokensPath = Join-Path $testRoot 'tokens.txt'
    [System.IO.File]::WriteAllLines($tokensPath, @(
        ('ghp_' + ('a' * 36)),
        ('AKIA' + ('A' * 16)),
        'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0In0.c3ludGhldGlj'
    ))
    $tokens = @(& $scanner -Path $testRoot | Where-Object Path -eq $tokensPath)
    Assert-True ($tokens.Count -eq 3) 'Standalone token formats not detected.'

    $largePath = Join-Path $testRoot 'large.txt'
    [System.IO.File]::WriteAllText($largePath, ('a' * (1MB + 1)))
    $sizeWarnings = @()
    $null = & $scanner -Path $testRoot -MaxFileSizeMB 1 -WarningVariable sizeWarnings -WarningAction SilentlyContinue
    Assert-True ($sizeWarnings.Count -eq 1) 'Oversized file was not reported.'

    $invalidRejected = $false
    try {
        $null = & $scanner -Path $fixturePath
    }
    catch {
        $invalidRejected = $true
    }
    Assert-True $invalidRejected 'A file was accepted as the search root.'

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
    }))
    $formatFindings = @(& $scanner -Path $formats -ShowSecrets)
    foreach ($expected in @('synthetic-xlsx', 'synthetic-pptx', 'synthetic-notes',
        'synthetic-nested-zip', 'synthetic-virtual-path', 'synthetic-header', 'synthetic-docx')) {
        Assert-True (@($formatFindings | Where-Object Value -eq $expected).Count -gt 0) "Missing format finding: $expected"
    }
    Assert-True (@($formatFindings | Where-Object Value -eq 'synthetic-excluded-archive').Count -eq 0) 'Archive exclusions ignored.'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $testRoot 'outside.txt'))) 'Archive path escaped to disk.'
    Assert-True (@($formatFindings | Where-Object { $_.Path -like '*bundle.zip!nested/document.docx!word/document.xml' }).Count -eq 1) 'Nested finding lost its container path.'
    $maskedFormats = @(& $scanner -Path $formats)
    Assert-True (@($maskedFormats | Where-Object Value -ne '[MASKIERT]').Count -eq 0) 'Extracted content is not masked.'

    $depthWarnings = @()
    $limited = @(& $scanner -Path $formats -MaxArchiveDepth 1 -ShowSecrets -WarningVariable depthWarnings -WarningAction SilentlyContinue)
    Assert-True ($depthWarnings.Count -gt 0) 'Missing nesting limit warning.'
    Assert-True (@($limited | Where-Object Value -eq 'synthetic-nested-zip').Count -eq 0) 'Archive nesting limit ignored.'
    $entryErrors = @()
    $null = & $scanner -Path $formats -MaxArchiveEntries 1 -ErrorAction SilentlyContinue -ErrorVariable entryErrors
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
    $null = & $scanner -Path $unsafe -MaxFileSizeMB 1 -WarningVariable unsafeWarnings -WarningAction SilentlyContinue
    Assert-True ($unsafeWarnings.Count -eq 2) 'DTD or expanded entry size limit not enforced.'
    $budgetRoot = Join-Path $testRoot 'budget'
    [void][System.IO.Directory]::CreateDirectory($budgetRoot)
    [System.IO.File]::WriteAllBytes((Join-Path $budgetRoot 'budget.zip'), (New-ZipBytes @{
        'first.txt' = (('a' * 700000) + "`npwd=synthetic-budget-first")
        'second.txt' = (('b' * 700000) + "`npwd=synthetic-budget-second")
    }))
    $budgetWarnings = @()
    $budgetFindings = @(& $scanner -Path $budgetRoot -MaxExpandedSizeMB 1 -WarningVariable budgetWarnings -WarningAction SilentlyContinue)
    Assert-True ($budgetWarnings.Count -eq 1 -and $budgetFindings.Count -eq 1) 'Cumulative expanded byte limit ignored.'
    [System.IO.File]::Delete((Join-Path $budgetRoot 'budget.zip'))
    $exactText = "pwd=synthetic-exact`n"
    $exactText += 'a' * (1MB - $exactText.Length)
    [System.IO.File]::WriteAllBytes((Join-Path $budgetRoot 'exact.zip'), (New-ZipBytes @{ 'exact.txt' = $exactText }))
    $exactWarnings = @()
    $exactFindings = @(& $scanner -Path $budgetRoot -MaxFileSizeMB 1 -MaxExpandedSizeMB 1 -MaxArchiveEntries 1 -WarningVariable exactWarnings)
    Assert-True ($exactWarnings.Count -eq 0 -and $exactFindings.Count -eq 1) 'Exact size/entry limits should be allowed without an incomplete-scan warning.'
    [System.IO.File]::Delete((Join-Path $budgetRoot 'exact.zip'))
    [System.IO.File]::WriteAllBytes((Join-Path $budgetRoot 'entry-budget.zip'), (New-ZipBytes @{
        'outer.txt' = 'pwd=synthetic-outer-budget'
        'inner.zip' = (New-ZipBytes @{ 'first.txt' = 'pwd=synthetic-inner-one'; 'second.txt' = 'pwd=synthetic-inner-two' })
    }))
    $entryWarnings = @()
    $entryFindings = @(& $scanner -Path $budgetRoot -MaxArchiveEntries 3 -ShowSecrets -WarningVariable entryWarnings -WarningAction SilentlyContinue)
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
        $externalFindings = @(& $scanner -Path $external -ShowSecrets)
        Assert-True (@($externalFindings | Where-Object Value -eq 'synthetic-external-archive').Count -eq 3) '7z/tar/gzip extraction failed.'
        Assert-True (@($externalFindings | Where-Object Value -eq 'synthetic-rar').Count -eq 1) 'RAR extraction failed.'
        $specialName = Join-Path $testRoot '@literal name.txt'
        [System.IO.File]::WriteAllText($specialName, 'password=synthetic-at-name')
        $null = & $sevenZip a '-t7z' (Join-Path $external 'special.7z') $specialName '-bd' '-bb0'
        Assert-True ($LASTEXITCODE -eq 0) 'Could not create special-name archive.'
        $specialFindings = @(& $scanner -Path $external -ShowSecrets)
        Assert-True (@($specialFindings | Where-Object Value -eq 'synthetic-at-name').Count -eq 1) 'Literal archive name with @ and spaces not handled.'
        $embedded = Join-Path $external 'embedded.zip'
        [System.IO.File]::WriteAllBytes($embedded, (New-ZipBytes @{
            'inside.7z' = [System.IO.File]::ReadAllBytes((Join-Path $external 'container.7z'))
        }))
        $nestedExternal = @(& $scanner -Path $external -ShowSecrets)
        Assert-True (@($nestedExternal | Where-Object { $_.Path -like '*embedded.zip!inside.7z!*' -and $_.Value -eq 'synthetic-external-archive' }).Count -eq 1) 'Nested external archive extraction failed.'
        $encrypted = Join-Path $external 'encrypted.7z'
        $null = & $sevenZip a '-t7z' '-pSynthetic-Test-Only' $encrypted $source '-bd' '-bb0'
        Assert-True ($LASTEXITCODE -eq 0) 'Could not create encrypted fixture.'
        $encryptedWarnings = @()
        $null = & $scanner -Path $external -WarningVariable encryptedWarnings -WarningAction SilentlyContinue
        Assert-True ($encryptedWarnings.Count -gt 0) 'Encrypted archive not reported.'
    }
    else { Write-Output 'External archive integration skipped: 7-Zip not installed.' }

    $pdfRoot = Join-Path $testRoot 'pdf'
    [void][System.IO.Directory]::CreateDirectory($pdfRoot)
    [System.IO.File]::WriteAllBytes((Join-Path $pdfRoot 'sample.pdf'), (New-TestPdfBytes))
    $pdfWarnings = @()
    $pdfFindings = @(& $scanner -Path $pdfRoot -ShowSecrets -WarningVariable pdfWarnings -WarningAction SilentlyContinue)
    if ($null -ne (Get-Command pdftotext.exe -CommandType Application -ErrorAction SilentlyContinue)) {
        Assert-True (@($pdfFindings | Where-Object Value -eq 'synthetic-pdf').Count -eq 1) 'PDF text extraction failed.'
    }
    else {
        Assert-True ($pdfFindings.Count -eq 0 -and $pdfWarnings.Count -eq 1) 'Missing PDF converter not reported.'
        Write-Output 'PDF extraction integration skipped: pdftotext not installed (missing-tool warning verified).'
    }

    $empty = Join-Path $testRoot 'empty'
    [void][System.IO.Directory]::CreateDirectory($empty)
    & {
        . $scanner -Path $empty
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
