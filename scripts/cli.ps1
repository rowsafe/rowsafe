# SPDX-License-Identifier: Apache-2.0
#
# rowsafe CLI installer for Windows, served at https://rowsafe.sh/cli.ps1
#
#   irm https://rowsafe.sh/cli.ps1 | iex
#
# Downloads the rowsafe CLI for this computer from the latest GitHub release
# of rowsafe/rowsafe, checks it against the release's SHA256SUMS, and puts it
# on your PATH. No administrator needed. Run it again to update.
#
# Where it goes: %LOCALAPPDATA%\Programs\Rowsafe, added to your user PATH.
# (On a Windows server that runs the Rowsafe agent, install.ps1 already put
# rowsafe.exe in %ProgramFiles%\Rowsafe.)
#
# Environment:
#   ROWSAFE_VERSION      a version such as 0.10.12 (default: the latest)
#   ROWSAFE_INSTALL_DIR  install into this folder instead
#   ROWSAFE_NO_MODIFY_PATH=1  never change the PATH

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1's progress bar slows downloads to a crawl.
$ProgressPreference = 'SilentlyContinue'

function Install-RowsafeCli {
    $repo = 'rowsafe/rowsafe'
    $downloadBase = $env:ROWSAFE_DOWNLOAD_BASE
    if (-not $downloadBase) { $downloadBase = "https://github.com/$repo/releases/download" }
    $latestUrl = $env:ROWSAFE_LATEST_URL
    if (-not $latestUrl) { $latestUrl = "https://github.com/$repo/releases/latest" }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $a = $env:PROCESSOR_ARCHITEW6432
    if (-not $a) { $a = $env:PROCESSOR_ARCHITECTURE }
    switch ($a) {
        'AMD64' { $arch = 'amd64' }
        'ARM64' { $arch = 'arm64' }
        default { throw "the rowsafe CLI is built for x64 and ARM64 Windows (this is $a)" }
    }

    $version = $env:ROWSAFE_VERSION
    if ($version) { $version = $version.TrimStart('v') }
    if (-not $version -or $version -eq 'latest') {
        # The latest release's tag, from where /releases/latest redirects
        # (no API call, so no rate limit).
        $req = [Net.HttpWebRequest]::Create($latestUrl)
        $req.AllowAutoRedirect = $false
        $req.Method = 'HEAD'
        $resp = $req.GetResponse()
        try { $loc = $resp.Headers['Location'] } finally { $resp.Close() }
        if (-not $loc -or $loc -notmatch '/tag/v(\d+\.\d+\.\d+)$') {
            throw "couldn't find the latest release on GitHub; try again, or set ROWSAFE_VERSION (e.g. 0.10.12)"
        }
        $version = $Matches[1]
    }
    if ($version -notmatch '^\d+\.\d+\.\d+$') { throw "ROWSAFE_VERSION should look like 0.10.12, not $version" }

    $asset = "rowsafe-windows-$arch.exe"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('rowsafe-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Write-Host "Downloading rowsafe $version for windows/$arch..."
        $exe = Join-Path $tmp 'rowsafe.exe'
        $sums = Join-Path $tmp 'SHA256SUMS'
        Invoke-WebRequest -Uri "$downloadBase/v$version/$asset" -OutFile $exe -UseBasicParsing -TimeoutSec 300
        Invoke-WebRequest -Uri "$downloadBase/v$version/SHA256SUMS" -OutFile $sums -UseBasicParsing -TimeoutSec 60
        $want = $null
        foreach ($l in Get-Content -LiteralPath $sums) {
            $f = $l -split '\s+', 2
            if ($f.Count -eq 2 -and ($f[1] -eq $asset -or $f[1] -eq "*$asset")) { $want = $f[0].ToLowerInvariant(); break }
        }
        if (-not $want) { throw "$asset isn't listed in the release's SHA256SUMS" }
        $got = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($got -ne $want) { throw "the download doesn't match the release's SHA256SUMS (got $got, want $want); nothing was installed" }
        & $exe version *> $null
        if ($LASTEXITCODE -ne 0) { throw "the downloaded CLI doesn't run on this computer; nothing was installed" }

        $dir = $env:ROWSAFE_INSTALL_DIR
        if (-not $dir) { $dir = Join-Path $env:LOCALAPPDATA 'Programs\Rowsafe' }
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $dest = Join-Path $dir 'rowsafe.exe'
        # A running rowsafe.exe can't be overwritten, but it can be renamed.
        if (Test-Path -LiteralPath $dest) {
            $old = "$dest.old"
            Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
            Move-Item -LiteralPath $dest -Destination $old -Force
        }
        Copy-Item -LiteralPath $exe -Destination $dest -Force
        Remove-Item -LiteralPath "$dest.old" -Force -ErrorAction SilentlyContinue
        Write-Host "Installed rowsafe $version in $dest."
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $userPath) { $userPath = '' }
    $onPath = ($env:Path -split ';') -contains $dir
    if (-not $onPath) {
        if ($env:ROWSAFE_NO_MODIFY_PATH -eq '1') {
            Write-Host "Add $dir to your PATH."
        } elseif (($userPath -split ';') -notcontains $dir) {
            [Environment]::SetEnvironmentVariable('Path', ($userPath.TrimEnd(';') + ';' + $dir).TrimStart(';'), 'User')
            Write-Host "Added $dir to your PATH. Open a new terminal, then:"
        } else {
            Write-Host 'Open a new terminal, then:'
        }
        $env:Path = $env:Path.TrimEnd(';') + ';' + $dir
    }
    $other = Get-Command rowsafe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($other -and $other.Source -ne $dest) { Write-Host "Note: $($other.Source) comes first on your PATH; remove it to use this one." }
    Write-Host ''
    Write-Host '  rowsafe pulse postgres://USER@HOST/DB   check a PostgreSQL database now, no account'
    Write-Host '  rowsafe login                            backups, restore tests and the dashboard'
}

try {
    Install-RowsafeCli
} catch {
    Write-Host "rowsafe: $($_.Exception.Message)" -ForegroundColor Red
}
