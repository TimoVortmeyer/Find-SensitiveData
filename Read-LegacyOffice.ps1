# Internal STA worker. Called in a separate process with a timeout.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][ValidateSet('Word', 'Excel', 'PowerPoint')][string]$Kind,
    [Parameter(Mandatory = $true)][long]$MaxCharacters
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$program = @{ Word = 'WINWORD'; Excel = 'EXCEL'; PowerPoint = 'POWERPNT' }[$Kind]
if (@(Get-Process -Name $program -ErrorAction SilentlyContinue).Count -gt 0) {
    throw 'Eine bestehende Office-Sitzung darf nicht verwendet werden.'
}

Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class OfficeWindowProcess {
    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
}
'@

$application = $null
$document = $null
$ownsApplication = $false
$written = 0L
$previousUpdateLinks = $null
$emptyWorkbook = $false

function Write-OfficeText {
    param([string]$Text)
    $script:written += $Text.Length + 1
    if ($script:written -gt $MaxCharacters) {
        throw [System.IO.InvalidDataException]::new('Office-Textlimit ueberschritten.')
    }
    [Console]::Out.WriteLine($Text)
}

function Write-PowerPointShapes {
    param($Shapes)
    foreach ($shape in $Shapes) {
        if ($shape.Type -eq 6) {
            Write-PowerPointShapes $shape.GroupItems
        }
        if ($shape.HasTextFrame -eq -1 -and $shape.TextFrame.HasText -eq -1) {
            Write-OfficeText ($shape.TextFrame.TextRange.Text -replace "`r", "`n")
        }
        if ($shape.HasTable -eq -1) {
            foreach ($row in $shape.Table.Rows) {
                $cells = foreach ($cell in $row.Cells) {
                    $cell.Shape.TextFrame.TextRange.Text
                }
                Write-OfficeText ($cells -join ' = ')
            }
        }
    }
}

try {
    $started = [DateTime]::UtcNow
    $application = New-Object -ComObject "$Kind.Application"
    $officeProcessId = [uint32]0
    [void][OfficeWindowProcess]::GetWindowThreadProcessId(
        [IntPtr]$application.Hwnd, [ref]$officeProcessId
    )
    $officeProcess = Get-Process -Id $officeProcessId -ErrorAction Stop
    $ownsApplication = $officeProcess.StartTime.ToUniversalTime() -ge $started -and
        $officeProcess.ProcessName -eq $program
    if (-not $ownsApplication) {
        throw 'Office-Instanz ist nicht eindeutig diesem Worker zugeordnet.'
    }
    $application.AutomationSecurity = 3
    $password = ''
    switch ($Kind) {
        'Word' {
            $application.Visible = $false
            $application.DisplayAlerts = 0
            $previousUpdateLinks = $application.Options.UpdateLinksAtOpen
            $application.Options.UpdateLinksAtOpen = $false
            $document = $application.Documents.Open(
                $Path, $false, $true, $false, $password, $password, $false,
                $password, $password, 0, [Type]::Missing, $false, $false,
                [Type]::Missing, $true
            )
            foreach ($story in $document.StoryRanges) {
                $range = $story
                while ($null -ne $range) {
                    Write-OfficeText ($range.Text -replace "`r", "`n")
                    $range = $range.NextStoryRange
                }
            }
        }
        'Excel' {
            $application.Visible = $false
            $application.DisplayAlerts = $false
            $application.EnableEvents = $false
            $application.AskToUpdateLinks = $false
            $document = $application.Workbooks.Open(
                $Path, 0, $true, 5, $password, $password, $true
            )
            $hasCellContent = $false
            $hasOtherContent = $document.Sheets.Count -ne $document.Worksheets.Count
            foreach ($sheet in $document.Worksheets) {
                if ($sheet.Shapes.Count -gt 0 -or $sheet.Comments.Count -gt 0) {
                    $hasOtherContent = $true
                }
                $range = $sheet.UsedRange
                if ($range.CountLarge -gt 1000000) {
                    throw [System.IO.InvalidDataException]::new('Excel-Zelllimit ueberschritten.')
                }
                $values = $range.Formula
                if ($values -is [array]) {
                    for ($row = $values.GetLowerBound(0); $row -le $values.GetUpperBound(0); $row++) {
                        $cells = @(
                          for ($column = $values.GetLowerBound(1); $column -le $values.GetUpperBound(1); $column++) {
                            $cellValue = [string]$values[$row, $column]
                            if ([string]::IsNullOrWhiteSpace($cellValue)) { continue }
                            $hasCellContent = $true
                            [pscustomobject]@{
                                Column = [int]$range.Column + $column - $values.GetLowerBound(1)
                                Text = $cellValue
                            }
                          }
                        )
                        if ($cells.Count -gt 0) {
                            $record = [pscustomobject]@{
                                Kind = 'Row'; Sheet = $sheet.Name
                                Row = [int]$range.Row + $row - $values.GetLowerBound(0); Cells = $cells
                            }
                            Write-OfficeText ($record | ConvertTo-Json -Compress -Depth 4)
                        }
                    }
                }
                else {
                    if (-not [string]::IsNullOrWhiteSpace([string]$values)) {
                        $hasCellContent = $true
                        $record = [pscustomobject]@{
                            Kind = 'Row'; Sheet = $sheet.Name; Row = [int]$range.Row
                            Cells = @([pscustomobject]@{ Column = [int]$range.Column; Text = [string]$values })
                        }
                        Write-OfficeText ($record | ConvertTo-Json -Compress -Depth 4)
                    }
                }
            }
            if ($hasOtherContent) {
                Write-OfficeText '{"Kind":"Unscanned"}'
            }
            $emptyWorkbook = $document.Worksheets.Count -gt 0 -and -not $hasCellContent -and -not $hasOtherContent
        }
        'PowerPoint' {
            $application.DisplayAlerts = 1
            $document = $application.Presentations.Open($Path, -1, 0, 0)
            foreach ($slide in $document.Slides) {
                Write-PowerPointShapes $slide.Shapes
                Write-PowerPointShapes $slide.NotesPage.Shapes
            }
        }
    }
}
finally {
    if ($null -ne $document) {
        if ($Kind -eq 'PowerPoint') { $document.Close() }
        else { $document.Close(0) }
        [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($document)
    }
    foreach ($name in @('range', 'story', 'sheet', 'row', 'cell', 'shape', 'slide', 'collection')) {
        Set-Variable -Name $name -Value $null
    }
    if ($null -ne $application) {
        if ($ownsApplication) {
            if ($null -ne $previousUpdateLinks) {
                $application.Options.UpdateLinksAtOpen = $previousUpdateLinks
            }
            $remaining = switch ($Kind) {
                'Word' { $application.Documents.Count }
                'Excel' { $application.Workbooks.Count }
                'PowerPoint' { $application.Presentations.Count }
            }
            if ($remaining -eq 0) { $application.Quit() }
        }
        [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($application)
    }
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
}

# The caller accepts this status only for successfully read, empty Excel workbooks.
if ($emptyWorkbook) { exit 3 }
