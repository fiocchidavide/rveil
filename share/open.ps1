# Open a file someone sent you with `rveil share --windows`.
#
#   powershell -NoProfile -c "& ([scriptblock]::Create((irm <this release's open.ps1 URL>))) '<passphrase>' <file.age>"
#
# What it does:
#   1. Finds <file.age> in the current folder or in Downloads.
#   2. Downloads rveil @VERSION@ (github.com/fiocchidavide/rveil) into a
#      temporary folder and checks it against the SHA-256 written below.
#      Nothing is installed.
#   3. Runs `rveil open`, which decrypts, checks and unpacks next to the file.
#      It never overwrites: if a name is taken, it unpacks into <name>.unsealed.
#   4. Removes the temporary folder.
#
# For Windows PowerShell 5.1, which Windows 10 and 11 ship with, and later.
# It uses only what is built into PowerShell itself: a terminal opened from
# PowerShell 7 can leave Windows PowerShell unable to load its modules, and
# with them commands like Get-FileHash. Keep this file ASCII: Windows
# PowerShell reads a download that doesn't declare its charset as Latin-1.
param([string] $Passphrase, [string] $File)

$ErrorActionPreference = 'Stop'
# Windows PowerShell redraws its progress bar for every block it downloads,
# which makes the download many times slower.
$ProgressPreference = 'SilentlyContinue'

$Version = '@VERSION@'
$BaseUrl = "https://github.com/fiocchidavide/rveil/releases/download/$Version"
if ($env:RVEIL_OPEN_BASE_URL) { $BaseUrl = $env:RVEIL_OPEN_BASE_URL }
$Sha256 = @{
    amd64 = '@SHA256_WINDOWS_AMD64@'
    arm64 = '@SHA256_WINDOWS_ARM64@'
}

if (-not $Passphrase -or -not $File) {
    throw "Usage: ... '<passphrase>' <file.age>"
}

# Downloads can have been moved, to another drive for one: the registry says
# where it is. The value is absent on some systems that never moved it.
$folders = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
$downloads = (Get-ItemProperty -LiteralPath $folders -ErrorAction SilentlyContinue).'{374DE290-123F-4565-9164-39C4925E467B}'
if (-not $downloads) { $downloads = Join-Path $env:USERPROFILE 'Downloads' }

# Browsers rename repeat downloads ("<id> (1).age"): the exact name wins,
# else the newest renamed copy. rveil finds the id inside either name.
$stem = $File -replace '\.age$', ''
$archive = $null
foreach ($dir in (Get-Location).ProviderPath, $downloads) {
    $exact = Join-Path $dir $File
    if (Test-Path -LiteralPath $exact -PathType Leaf) {
        $archive = $exact
        break
    }
    $newest = Get-ChildItem -LiteralPath $dir -Filter "$stem*.age" -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($newest) {
        $archive = $newest.FullName
        break
    }
}
if (-not $archive) {
    throw "Couldn't find $File here or in Downloads. Download it first, or run this from its folder."
}

# The machine's processor, not this process's: a 32-bit PowerShell on 64-bit
# Windows says x86, and keeps the real one in PROCESSOR_ARCHITEW6432.
$processor = $env:PROCESSOR_ARCHITEW6432
if (-not $processor) { $processor = $env:PROCESSOR_ARCHITECTURE }
switch ($processor) {
    'AMD64' { $arch = 'amd64' }
    'ARM64' { $arch = 'arm64' }
    default { throw "No rveil build for this processor: $processor" }
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ('rveil-open.' + [IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $rveil = Join-Path $tmp 'rveil.exe'
    Write-Host "> Fetching rveil $Version"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/rveil-windows-$arch.exe" -OutFile $rveil
    } catch {
        throw "Download of rveil failed: $($_.Exception.Message)"
    }
    $stream = [IO.File]::OpenRead($rveil)
    try {
        $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($stream)
    } finally {
        $stream.Dispose()
    }
    # -ne ignores case, as hexadecimal should be compared.
    if (([BitConverter]::ToString($hash) -replace '-', '') -ne $Sha256[$arch]) {
        throw "The downloaded rveil doesn't match its known checksum; stopping."
    }
    # On a console set to UTF-8, Windows PowerShell pipes a byte-order mark
    # first, whatever $OutputEncoding says; rveil drops it.
    $Passphrase | & $rveil open -k - -C (Split-Path -Parent $archive) $archive
    if ($LASTEXITCODE -ne 0) {
        throw "rveil couldn't open $archive."
    }
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
