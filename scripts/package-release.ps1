param(
    [string]$Version = "",
    [string]$TargetDir = "target\release",
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($Version)) {
    $cargo = Get-Content -Raw "Cargo.toml"
    if ($cargo -match '(?m)^version\s*=\s*"([^"]+)"') {
        $Version = $Matches[1]
    } else {
        throw "Failed to determine version from Cargo.toml"
    }
}

$guiExe = Join-Path $TargetDir "netsense.exe"
$cliExe = Join-Path $TargetDir "netsense-cli.exe"
foreach ($required in @($guiExe, $cliExe, "README.md", "LICENSE")) {
    if (-not (Test-Path $required)) {
        throw "Required file not found: $required"
    }
}

if (Test-Path $OutDir) {
    Remove-Item -Recurse -Force $OutDir
}
New-Item -ItemType Directory -Path $OutDir | Out-Null

$stageDir = Join-Path $OutDir "stage"
New-Item -ItemType Directory -Path $stageDir | Out-Null

Copy-Item $guiExe (Join-Path $OutDir "netsense.exe")
Copy-Item $cliExe (Join-Path $OutDir "netsense-cli.exe")

Copy-Item $guiExe (Join-Path $stageDir "netsense.exe")
Copy-Item $cliExe (Join-Path $stageDir "netsense-cli.exe")
Copy-Item "README.md" (Join-Path $stageDir "README.md")
Copy-Item "LICENSE" (Join-Path $stageDir "LICENSE")

$zipName = "NetSense-v$Version-windows-x64.zip"
$zipPath = Join-Path $OutDir $zipName
Compress-Archive -Path (Join-Path $stageDir "*") -DestinationPath $zipPath -Force
Remove-Item -Recurse -Force $stageDir

$artifacts = @(
    (Join-Path $OutDir "netsense.exe"),
    (Join-Path $OutDir "netsense-cli.exe"),
    $zipPath
)

$sumLines = @()
foreach ($file in $artifacts) {
    $name = [System.IO.Path]::GetFileName($file)
    $hash = (Get-FileHash -Path $file -Algorithm SHA256).Hash.ToLowerInvariant()
    $line = "$hash  $name"
    $sumLines += $line
    Set-Content -Path "$file.sha256" -Value $line -Encoding ASCII -NoNewline
    Add-Content -Path "$file.sha256" -Value "`n" -Encoding ASCII -NoNewline
}

Set-Content -Path (Join-Path $OutDir "SHA256SUMS.txt") -Value (($sumLines -join "`n") + "`n") -Encoding ASCII -NoNewline
Write-Output "Packaged NetSense v$Version into $OutDir"
Get-ChildItem -Path $OutDir -File | Sort-Object Name | ForEach-Object {
    Write-Output ("  {0} ({1} bytes)" -f $_.Name, $_.Length)
}
