# SPDX-License-Identifier: Apache-2.0
#
# Rowsafe agent installer for Windows (preview), served at
# https://rowsafe.sh/install.ps1. In a PowerShell opened as Administrator:
#
#   irm https://rowsafe.sh/install.ps1 | iex
#
# Free, no account: everything runs on this server and is used with the
# rowsafe command here (from a prompt opened as Administrator): continuous
# backups of PostgreSQL to your own S3-compatible bucket, encrypted on this
# server with a passphrase only you hold; restore to any second, Marks, a
# weekly restore test (Proof), restored copies; Pulse (monitoring, health
# checks, fixes) and Databases & users.
#
# To connect the server to a Rowsafe account instead, pass a one-time
# enrollment token (from `rowsafe hosts enroll-token`):
#
#   & ([scriptblock]::Create((irm https://rowsafe.sh/install.ps1))) -Token rse_...
#   (or set $env:ROWSAFE_ENROLL_TOKEN = 'rse_...' before irm ... | iex)
#
# Options (with the scriptblock form):
#   -Token rse_...   connect to a Rowsafe account (ROWSAFE_URL, default
#                    https://api.rowsafe.sh, for a self-hosted control plane)
#   -Port N          the PostgreSQL to protect, when there are several
#   -Name NAME       its name in Rowsafe (2-40 lowercase letters, digits, dashes)
#   -Version X.Y.Z   install that release (default: the stable channel;
#                    $env:ROWSAFE_VERSION, $env:ROWSAFE_CHANNEL)
#   -Uninstall       remove the agent; asks before removing its PostgreSQL role
#                    and this server's Rowsafe settings (backups stay in the bucket)
#
# For automation (CI, provisioning scripts) only:
#   -NonInteractive  never ask: take the answers from the environment and stop
#                    with an error (exit code 1) where one is missing. Secrets
#                    come from environment variables, are handed to the agent
#                    on its standard input (never a command line, never
#                    printed) and removed from this process's environment:
#                      ROWSAFE_PG_SUPERUSER_PASSWORD  PostgreSQL's superuser
#                        password, to set up Rowsafe's role (ROWSAFE_PG_SUPERUSER,
#                        default postgres)
#                      ROWSAFE_REPO_S3_ENDPOINT, _BUCKET, _REGION (us-east-1),
#                        _URI_STYLE (path), _PORT: the bucket
#                      ROWSAFE_REPO_S3_KEY, ROWSAFE_REPO_S3_KEY_SECRET: its keys
#                      ROWSAFE_REPO_CIPHER_PASS: the backup passphrase (20+
#                        characters; keep it: backups can't be restored without it)
#                    It turns backups on without asking (the plan is printed),
#                    never restarts PostgreSQL, and fails unless the first backup
#                    and its restore test pass. With -Uninstall it removes
#                    Rowsafe's PostgreSQL role too, and %ProgramData%\Rowsafe
#                    only with -DeleteSettings.
#   -From DIR        install from a folder holding a release (manifest.json,
#                    manifest.json.sig and the files it lists) instead of
#                    downloading it; the signature and checksums are checked
#                    the same way.
#
# What it does, asking before every change to PostgreSQL:
#   1. downloads rowsafe-agent.exe and rowsafe.exe for this machine from the
#      signed release manifest (Ed25519 signature checked against the key
#      built into this script, then each file's SHA-256 and size), into
#      %ProgramFiles%\Rowsafe, and adds it to the PATH;
#   2. finds PostgreSQL (the registry), asks you for its superuser's
#      password (hidden; used for that step only, never stored or sent) and
#      sets up the agent's own role, rowsafe, with a random password kept on
#      this server (DPAPI; readable only by SYSTEM, Administrators and the
#      agent's service), plus pg_hba.conf lines for 127.0.0.1 if none lets
#      it in (shown first, a copy kept, a reload, never a restart);
#   3. asks where backups go (an S3-compatible bucket; the keys and the
#      passphrase are typed here, hidden, and kept with DPAPI too) and tests it;
#   4. installs the RowsafeAgent service (NT SERVICE\RowsafeAgent, started
#      automatically), shows the backup plan, turns backups on when you say
#      yes, waits for the first backup and runs a first restore test.
#
# Windows is a preview. Not available there yet: Rewind in place and bring
# back rows, Restart from Rowsafe, standbys, pooling, file backups,
# self-updates (run this installer again to update), backups to a folder or
# Rowsafe Storage.

[CmdletBinding()]
param(
    [string]$Token = $env:ROWSAFE_ENROLL_TOKEN,
    [int]$Port = 0,
    [string]$Name = '',
    [string]$Version = $env:ROWSAFE_VERSION,
    [switch]$Uninstall,
    [switch]$NonInteractive,
    [switch]$DeleteSettings,
    [string]$From = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1's progress bar slows downloads to a crawl.
$ProgressPreference = 'SilentlyContinue'

# Rendered by `make release`: the Ed25519 public key release manifests are
# signed with (base64 of the 32 raw bytes).
$ReleasePublicKey = '@RELEASE_PUBLIC_KEY@'

$DefaultReleasesUrl = 'https://releases.rowsafe.sh/agent'
$MaxArtifactSize = 512MB
$ServiceName = 'RowsafeAgent'
$InstallDir = Join-Path $env:ProgramFiles 'Rowsafe'
$DataDir = Join-Path $env:ProgramData 'Rowsafe'
$EnvFile = Join-Path $DataDir 'config\agent.env'
$AgentExe = Join-Path $InstallDir 'rowsafe-agent.exe'
$CliExe = Join-Path $InstallDir 'rowsafe.exe'
$LocalUrl = 'npipe://rowsafe'
$NameRe = '^[a-z][a-z0-9-]{1,39}$'
$BucketRe = '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$'
$script:TurnedOn = $false
$script:DbId = ''
$script:AgentOut = @()

# ---------------------------------------------------------------- output

function Say([string]$m) { Write-Host $m }
function Step([string]$m) { Write-Host ''; Write-Host "==> $m" -ForegroundColor Cyan }
function Ok([string]$m) { Write-Host "    ok: $m" -ForegroundColor Green }
function Note([string]$m) { Write-Host "    $m" }
function Warn([string]$m) { Write-Host "warning: $m" -ForegroundColor Yellow }
function Fail([string]$m) { throw [System.InvalidOperationException]::new($m) }

function Ask([string]$q, [string]$def = '') {
    if ($NonInteractive) {
        if ($def -eq '') { Fail "-NonInteractive: no answer for '$q'" }
        return $def
    }
    $p = $q
    if ($def -ne '') { $p = "$q [$def]" }
    $v = Read-Host $p
    if ([string]::IsNullOrWhiteSpace($v)) { return $def }
    return $v.Trim()
}

# Confirm-Yes asks a yes/no question; without a person (-NonInteractive)
# the answer is $auto (by default the same as the default answer).
function Confirm-Yes([string]$q, [bool]$def = $true, $auto = $null) {
    if ($NonInteractive) {
        if ($null -eq $auto) { $auto = $def }
        $a = 'no'
        if ($auto) { $a = 'yes' }
        Note "$q -> $a (-NonInteractive)"
        return [bool]$auto
    }
    $hint = '[y/N]'
    if ($def) { $hint = '[Y/n]' }
    while ($true) {
        $v = (Read-Host "$q $hint").Trim().ToLowerInvariant()
        if ($v -eq '') { return $def }
        if ($v -eq 'y' -or $v -eq 'yes') { return $true }
        if ($v -eq 'n' -or $v -eq 'no') { return $false }
    }
}

function Choose([string]$q, [int]$def, [int]$max) {
    if ($NonInteractive) { return $def }
    while ($true) {
        $v = Ask $q "$def"
        $n = 0
        if ([int]::TryParse($v, [ref]$n) -and $n -ge 1 -and $n -le $max) { return $n }
        Write-Host "    Type a number from 1 to $max." -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------------- the agent

# Quote one argument for a Windows command line.
function Quote-Arg([string]$a) {
    if ($a -match '^[A-Za-z0-9_.:/\\=-]+$') { return $a }
    return '"' + ($a -replace '"', '\"') + '"'
}

# Agent-Interactive runs rowsafe-agent.exe on this console (its own hidden
# prompts and questions work) and returns its exit code.
function Agent-Interactive([string[]]$Arguments, [string]$Exe = $AgentExe) {
    $line = ($Arguments | ForEach-Object { Quote-Arg $_ }) -join ' '
    $p = Start-Process -FilePath $Exe -ArgumentList $line -NoNewWindow -Wait -PassThru
    return $p.ExitCode
}

# Agent-Capture runs rowsafe-agent.exe and keeps its output (stdout and
# stderr) in $script:AgentOut; returns its exit code.
function Agent-Capture([string[]]$Arguments) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $script:AgentOut = @(& $AgentExe @Arguments 2>&1 | ForEach-Object { "$_" })
    } finally {
        $ErrorActionPreference = $prev
    }
    return $LASTEXITCODE
}

# Agent-Show runs rowsafe-agent.exe, prints its output indented, returns its exit code.
function Agent-Show([string[]]$Arguments) {
    $rc = Agent-Capture $Arguments
    foreach ($l in $script:AgentOut) { Note $l }
    return $rc
}

# Agent-Stdin runs rowsafe-agent.exe with $Value on its standard input (a
# secret: never on its command line), printing its output; returns its
# exit code.
function Agent-Stdin([string]$Value, [string[]]$Arguments) {
    # A process of its own with only standard input redirected: its output
    # goes straight to this console (or log), and the value is written
    # exactly, then the input is closed.
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $AgentExe
    $psi.Arguments = ($Arguments | ForEach-Object { Quote-Arg $_ }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    # Bytes, not the StreamWriter: with a UTF-8 console it would put a byte
    # order mark in front of the value.
    $bytes = [Text.Encoding]::UTF8.GetBytes($Value + "`n")
    $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $p.StandardInput.BaseStream.Flush()
    $p.StandardInput.Close()
    $p.WaitForExit()
    return $p.ExitCode
}

# Take-Secret returns an environment variable's value and removes it from
# this process's environment (for -NonInteractive).
function Take-Secret([string]$Var, [bool]$Required = $true) {
    $v = [Environment]::GetEnvironmentVariable($Var, 'Process')
    if (-not $v -and $Required) { Fail "-NonInteractive: set $Var" }
    [Environment]::SetEnvironmentVariable($Var, $null, 'Process')
    return $v
}

# ---------------------------------------------------------------- checks

function Assert-Ready {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) {
        Fail 'run this in a PowerShell opened with "Run as administrator".'
    }
    if (-not [Environment]::Is64BitOperatingSystem) {
        Fail 'Rowsafe runs on 64-bit Windows (x64 or ARM64).'
    }
    # Windows PowerShell 5.1 may still default to older TLS.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

function Get-Arch {
    $a = $env:PROCESSOR_ARCHITEW6432
    if (-not $a) { $a = $env:PROCESSOR_ARCHITECTURE }
    switch ($a) {
        'AMD64' { return 'amd64' }
        'ARM64' { return 'arm64' }
    }
    Fail "Rowsafe is built for x64 and ARM64 Windows (this is $a)."
}

# ---------------------------------------------------------------- release

$Ed25519Source = @'
using System;
using System.Numerics;
using System.Security.Cryptography;

// Ed25519 signature verification (RFC 8032): Windows has no built-in
// Ed25519. C# 5, for Windows PowerShell 5.1's Add-Type.
public static class RowsafeEd25519
{
    static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    static readonly BigInteger D = M(-121665 * Inv(121666));
    static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);

    static BigInteger M(BigInteger a) { BigInteger r = a % P; return r.Sign < 0 ? r + P : r; }
    static BigInteger Inv(BigInteger a) { return BigInteger.ModPow(M(a), P - 2, P); }

    static BigInteger FromLE(byte[] b, int off, int len)
    {
        byte[] t = new byte[len + 1];
        Array.Copy(b, off, t, 0, len);
        return new BigInteger(t);
    }

    static BigInteger[] Add(BigInteger[] p, BigInteger[] q)
    {
        BigInteger a = M((p[1] - p[0]) * (q[1] - q[0]));
        BigInteger b = M((p[1] + p[0]) * (q[1] + q[0]));
        BigInteger c = M(2 * p[3] * q[3] * D);
        BigInteger d = M(2 * p[2] * q[2]);
        BigInteger e = b - a, f = d - c, g = d + c, h = b + a;
        return new BigInteger[] { M(e * f), M(g * h), M(f * g), M(e * h) };
    }

    static BigInteger[] Mul(BigInteger s, BigInteger[] p)
    {
        BigInteger[] q = new BigInteger[] { 0, 1, 1, 0 };
        while (s.Sign > 0)
        {
            if (!s.IsEven) q = Add(q, p);
            p = Add(p, p);
            s >>= 1;
        }
        return q;
    }

    static bool RecoverX(BigInteger y, int sign, out BigInteger x)
    {
        x = 0;
        if (y >= P) return false;
        BigInteger x2 = M((y * y - 1) * Inv(D * y * y + 1));
        if (x2.IsZero) return sign == 0;
        x = BigInteger.ModPow(x2, (P + 3) / 8, P);
        if (!M(x * x - x2).IsZero) x = M(x * SqrtM1);
        if (!M(x * x - x2).IsZero) return false;
        if ((int)(x % 2) != sign) x = P - x;
        return true;
    }

    static bool Decode(byte[] b, int off, out BigInteger[] pt)
    {
        pt = null;
        byte[] t = new byte[32];
        Array.Copy(b, off, t, 0, 32);
        int sign = t[31] >> 7;
        t[31] &= 0x7f;
        BigInteger y = FromLE(t, 0, 32), x;
        if (!RecoverX(y, sign, out x)) return false;
        pt = new BigInteger[] { x, y, 1, M(x * y) };
        return true;
    }

    static byte[] Encode(BigInteger[] pt)
    {
        BigInteger zi = Inv(pt[2]);
        BigInteger x = M(pt[0] * zi), y = M(pt[1] * zi);
        byte[] raw = y.ToByteArray();
        byte[] o = new byte[32];
        Array.Copy(raw, o, Math.Min(32, raw.Length));
        if (!x.IsEven) o[31] |= 0x80;
        return o;
    }

    public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey == null || publicKey.Length != 32 || signature == null || signature.Length != 64 || message == null) return false;
        BigInteger[] a;
        if (!Decode(publicKey, 0, out a)) return false;
        BigInteger s = FromLE(signature, 32, 32);
        if (s >= L) return false;
        byte[] h;
        using (SHA512 sha = SHA512.Create())
        {
            byte[] buf = new byte[64 + message.Length];
            Array.Copy(signature, 0, buf, 0, 32);
            Array.Copy(publicKey, 0, buf, 32, 32);
            Array.Copy(message, 0, buf, 64, message.Length);
            h = sha.ComputeHash(buf);
        }
        BigInteger k = FromLE(h, 0, 64) % L;
        BigInteger gy = M(4 * Inv(5)), gx;
        RecoverX(gy, 0, out gx);
        BigInteger[] g = new BigInteger[] { gx, gy, 1, M(gx * gy) };
        BigInteger[] negA = new BigInteger[] { M(-a[0]), a[1], 1, M(-a[3]) };
        byte[] r = Encode(Add(Mul(s, g), Mul(k, negA)));
        int diff = 0;
        for (int i = 0; i < 32; i++) diff |= r[i] ^ signature[i];
        return diff == 0;
    }
}
'@

function Test-ReleaseSignature([byte[]]$Manifest, [string]$SigText) {
    if ($ReleasePublicKey -match '@') {
        Fail 'this copy of the installer has no release key built in. Use https://rowsafe.sh/install.ps1 (or one rendered by make release).'
    }
    if ($ReleasePublicKey -notmatch '^[A-Za-z0-9+/]{43}=$') { Fail 'the release public key built into this installer is malformed' }
    $sig = ($SigText -replace '\s', '')
    if ($sig -notmatch '^[A-Za-z0-9+/]{86}==$') { Fail 'the release signature is malformed' }
    if (-not ('RowsafeEd25519' -as [type])) {
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            Add-Type -TypeDefinition $Ed25519Source
        } else {
            Add-Type -TypeDefinition $Ed25519Source -ReferencedAssemblies System.Numerics
        }
    }
    $ok = [RowsafeEd25519]::Verify([Convert]::FromBase64String($ReleasePublicKey), $Manifest, [Convert]::FromBase64String($sig))
    if (-not $ok) { Fail "the release manifest's signature is INVALID. Refusing to install; nothing was changed." }
}

function Get-Bytes([string]$Url) {
    # The bytes as served (a signature covers them exactly).
    $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -MaximumRedirection 3 -TimeoutSec 120
    return , $r.RawContentStream.ToArray()
}

# Resolve-Release reads and checks the signed manifest; sets
# $script:Release (version) and $script:Artifacts.
function Resolve-Release {
    $base = $env:ROWSAFE_RELEASES_URL
    if (-not $base) { $base = $DefaultReleasesUrl }
    $base = $base.TrimEnd('/')
    if ($base -notmatch '^https://') { Fail 'ROWSAFE_RELEASES_URL must be an https URL' }
    $where = $env:ROWSAFE_CHANNEL
    if (-not $where) { $where = 'stable' }
    if ($Version) {
        if ($Version -notmatch '^v?\d+\.\d+\.\d+$') { Fail "-Version must look like 1.2.3 (got '$Version')" }
        $where = $Version.TrimStart('v')
    } elseif ($where -notmatch '^[a-z0-9][a-z0-9-]{0,31}$') {
        Fail "invalid ROWSAFE_CHANNEL '$where'"
    }
    if ($From) {
        Step "Checking the release in $From"
        $manifest = [IO.File]::ReadAllBytes((Join-Path $From 'manifest.json'))
        $sig = [IO.File]::ReadAllText((Join-Path $From 'manifest.json.sig'))
    } else {
        Step "Fetching the signed release manifest ($where)"
        $manifest = Get-Bytes "$base/$where/manifest.json"
        $sig = [Text.Encoding]::ASCII.GetString((Get-Bytes "$base/$where/manifest.json.sig"))
    }
    Test-ReleaseSignature $manifest $sig
    $m = [Text.Encoding]::UTF8.GetString($manifest) | ConvertFrom-Json
    if ($m.version -notmatch '^\d+\.\d+\.\d+$') { Fail "the signed manifest has an invalid version '$($m.version)'" }
    if ($Version -and $m.version -ne $Version.TrimStart('v')) { Fail "asked for $Version but the signed manifest is for $($m.version)" }
    $script:Release = $m.version
    $script:Artifacts = $m.artifacts
    Ok "manifest for $($m.version) is signed by the Rowsafe release key"
}

# Get-Artifact downloads the manifest's entry key into Dest, checking its
# size and SHA-256 against the signed manifest.
function Get-Artifact([string]$Key, [string]$Dest) {
    $a = $script:Artifacts.PSObject.Properties[$Key]
    if (-not $a) { Fail "release $script:Release has no build for $Key" }
    $a = $a.Value
    if ($a.url -notmatch '^https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._~/%+-]+$') { Fail "the signed manifest has an invalid download URL for $Key" }
    if ($a.sha256 -notmatch '^[0-9a-f]{64}$') { Fail "the signed manifest has an invalid sha256 for $Key" }
    if ($a.size -le 0 -or $a.size -gt $MaxArtifactSize) { Fail "the signed manifest has an implausible size for $Key" }
    if ($From) {
        $leaf = [IO.Path]::GetFileName(([uri]$a.url).AbsolutePath)
        Copy-Item -LiteralPath (Join-Path $From $leaf) -Destination $Dest
    } else {
        Invoke-WebRequest -Uri $a.url -OutFile $Dest -UseBasicParsing -MaximumRedirection 3 -TimeoutSec 600
    }
    $size = (Get-Item -LiteralPath $Dest).Length
    if ($size -ne $a.size) { Fail "downloaded $size bytes but the signed manifest says $($a.size); refusing to install" }
    $sum = (Get-FileHash -LiteralPath $Dest -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($sum -ne $a.sha256) { Fail "checksum mismatch for $Key (got $sum, signed manifest says $($a.sha256)); refusing to install" }
}

function Install-Binaries([string]$Arch) {
    Step "Downloading rowsafe-agent and rowsafe $script:Release (windows/$Arch)"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('rowsafe-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Get-Artifact "windows/$Arch" (Join-Path $tmp 'rowsafe-agent.exe')
        Get-Artifact "cli/windows/$Arch" (Join-Path $tmp 'rowsafe.exe')
        Ok 'SHA-256 and size match the signed manifest'
        Step "Installing into $InstallDir"
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        $wasRunning = $svc -and $svc.Status -eq 'Running'
        if ($wasRunning) {
            Note 'stopping the agent to replace it (PostgreSQL keeps running)'
            Stop-Service -Name $ServiceName
        }
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        Copy-Item -LiteralPath (Join-Path $tmp 'rowsafe-agent.exe') -Destination $AgentExe -Force
        Copy-Item -LiteralPath (Join-Path $tmp 'rowsafe.exe') -Destination $CliExe -Force
        if ($wasRunning) { Start-Service -Name $ServiceName }
        Ok "rowsafe-agent.exe and rowsafe.exe $script:Release"
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
    $path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if (($path -split ';') -notcontains $InstallDir) {
        [Environment]::SetEnvironmentVariable('Path', ($path.TrimEnd(';') + ';' + $InstallDir), 'Machine')
        Ok "added $InstallDir to the PATH (new prompts find rowsafe)"
    }
    if (($env:Path -split ';') -notcontains $InstallDir) { $env:Path = $env:Path.TrimEnd(';') + ';' + $InstallDir }
}

# ---------------------------------------------------------------- agent.env

function Read-EnvFile {
    $h = [ordered]@{}
    if (Test-Path -LiteralPath $EnvFile) {
        foreach ($l in Get-Content -LiteralPath $EnvFile) {
            $t = $l.Trim()
            if ($t -eq '' -or $t.StartsWith('#')) { continue }
            $i = $t.IndexOf('=')
            if ($i -lt 1) { continue }
            $h[$t.Substring(0, $i).Trim()] = $t.Substring($i + 1).Trim().Trim("'").Trim('"')
        }
    }
    return $h
}

function Write-EnvFile($Values) {
    New-Item -ItemType Directory -Force -Path (Split-Path $EnvFile) | Out-Null
    $lines = @('# Rowsafe agent settings (install.ps1). Secrets are not kept here:',
        '# they are in the agent''s secret store (rowsafe-agent.exe secret ...).')
    foreach ($k in $Values.Keys) {
        if ($Values[$k] -ne $null -and "$($Values[$k])" -ne '') { $lines += "$k=$($Values[$k])" }
    }
    Set-Content -LiteralPath $EnvFile -Value $lines -Encoding ASCII
}

# ---------------------------------------------------------------- PostgreSQL

# Find-Postgres picks the PostgreSQL to protect into $script:Pg.
function Find-Postgres {
    Step 'Looking for PostgreSQL on this server'
    [void](Agent-Capture @('postgres', 'find'))
    $found = @()
    foreach ($l in $script:AgentOut) {
        $f = $l -split "`t"
        if ($f.Count -lt 7) { Note $l; continue }
        $found += [pscustomobject]@{ Port = [int]$f[0]; Version = $f[1]; Major = [int]$f[2]; Service = $f[3]; State = $f[4]; DataDir = $f[5]; BaseDir = $f[6] }
    }
    if ($Port -gt 0) {
        $found = @($found | Where-Object { $_.Port -eq $Port })
        if ($found.Count -eq 0) { Fail "no PostgreSQL installed here listens on port $Port (the registry lists none)" }
    }
    if ($found.Count -eq 0) {
        Fail 'no PostgreSQL found on this server (the PostgreSQL installers record it in the registry). Install PostgreSQL 13 or newer, then run this again.'
    }
    $running = @($found | Where-Object { $_.State -ne 'stopped' })
    foreach ($pg in @($found | Where-Object { $_.State -eq 'stopped' })) {
        Note "PostgreSQL $($pg.Version) on port $($pg.Port) (service $($pg.Service)) is not running; skipped."
    }
    if ($running.Count -eq 0) { Fail 'no running PostgreSQL found. Start it, then run this again.' }
    $pick = $running[0]
    if ($running.Count -gt 1) {
        Say ''
        Say 'Which PostgreSQL should Rowsafe protect?'
        for ($i = 0; $i -lt $running.Count; $i++) {
            Say ("  {0}) PostgreSQL {1} on port {2} ({3})" -f ($i + 1), $running[$i].Version, $running[$i].Port, $running[$i].DataDir)
        }
        $pick = $running[(Choose 'Choose' 1 $running.Count) - 1]
    }
    $script:Pg = $pick
    Ok "PostgreSQL $($pick.Version) on port $($pick.Port), data in $($pick.DataDir)"
}

function Set-PostgresRole {
    Step "The agent's own PostgreSQL role"
    if ((Agent-Capture @('secret', 'has', 'pg-password')) -eq 0) {
        if (-not (Confirm-Yes "Rowsafe's PostgreSQL role is already set up. Check and set it up again?" $false)) { Ok 'kept the role rowsafe'; return }
    }
    Note "Rowsafe signs in to PostgreSQL as its own role, rowsafe, from this server only."
    Note "Setting it up takes PostgreSQL's superuser password once; it isn't stored or sent anywhere."
    if ($NonInteractive) {
        $user = $env:ROWSAFE_PG_SUPERUSER
        if (-not $user) { $user = 'postgres' }
        $pw = Take-Secret 'ROWSAFE_PG_SUPERUSER_PASSWORD'
        $rc = Agent-Stdin $pw @('postgres', 'role', '--port', "$($script:Pg.Port)", '--user', $user, '--yes')
        $pw = $null
        if ($rc -ne 0) { Fail "the role could not be set up (exit code $rc, see above)" }
        return
    }
    while ($true) {
        $rc = Agent-Interactive @('postgres', 'role', '--port', "$($script:Pg.Port)")
        if ($rc -eq 0) { return }
        if ($rc -eq 3) { Fail 'nothing was changed. Rowsafe needs its role to watch and back up PostgreSQL; run this again when you are ready.' }
        if (-not (Confirm-Yes 'Try again?' $true $false)) { Fail 'the role could not be set up (see above); nothing else was changed.' }
    }
}

# ---------------------------------------------------------------- storage

function Show-Passphrase([string]$p) {
    $line = '+' + ('-' * 54) + '+'
    Say ''
    Say "  $line"
    Say ('  | {0,-52} |' -f 'Your backup encryption passphrase:')
    Say ('  | {0,-52} |' -f '')
    Write-Host ('  |      {0,-46} |' -f $p) -ForegroundColor White
    Say ('  | {0,-52} |' -f '')
    Say ('  | {0,-52} |' -f 'Save this in your password manager now.')
    Say ('  | {0,-52} |' -f "Without it, your backups can't be restored.")
    Say ('  | {0,-52} |' -f "Rowsafe can't recover it.")
    Say "  $line"
    Say ''
}

function Set-Passphrase {
    if ((Agent-Capture @('secret', 'has', 'repo-passphrase')) -eq 0) {
        Say ''
        Say 'This server already has a backup encryption passphrase. Keep it unless'
        Say 'you are starting over: backups made with it can only be restored with it.'
        if (Confirm-Yes 'Keep the current encryption passphrase?' $true) { Ok 'kept the current encryption passphrase'; return }
    }
    if ($NonInteractive) {
        $pass = Take-Secret 'ROWSAFE_REPO_CIPHER_PASS'
        $rc = Agent-Stdin $pass @('secret', 'set', 'repo-passphrase', '--min', '20')
        $pass = $null
        if ($rc -ne 0) { Fail 'the passphrase was not set (ROWSAFE_REPO_CIPHER_PASS: 20 characters or more)' }
        Ok 'passphrase set'
        return
    }
    Say ''
    Say 'Backups are encrypted on this server before they are uploaded.'
    Say '  1) Generate a strong passphrase for me (recommended)'
    Say '  2) Use my own passphrase'
    if ((Choose 'Choose 1-2' 1 2) -eq 1) {
        if ((Agent-Capture @('secret', 'generate', 'repo-passphrase')) -ne 0) { Fail ('could not make a passphrase: ' + ($script:AgentOut -join ' ')) }
        $p = ($script:AgentOut | Select-Object -Last 1).Trim()
        Show-Passphrase $p
        $last4 = $p.Substring($p.Length - 4)
        $p = $null
        $script:AgentOut = @()
        while ((Read-Host 'Saved it? Type its last 4 characters to continue') -cne $last4) {
            Write-Host "    That doesn't match. Save the passphrase in the box above, then type its last 4 characters." -ForegroundColor Yellow
        }
        Ok 'passphrase confirmed'
        return
    }
    $rc = Agent-Interactive @('secret', 'set', 'repo-passphrase', '--prompt', 'Your passphrase (at least 20 characters)', '--confirm', '--min', '20')
    if ($rc -ne 0) { Fail 'the passphrase was not set' }
    Note 'Keep it in your password manager: without it, backups can''t be restored.'
    Ok 'passphrase set'
}

function Host-Of([string]$v) {
    $v = $v.Trim() -replace '^[A-Za-z]+://', ''
    return ($v -split '/')[0].ToLowerInvariant()
}

# Ask-Storage fills $script:S (endpoint, bucket, region, uri style, port)
# and stores the keys in the secret store.
function Ask-Storage {
    Say ''
    Say 'Where should Rowsafe store your backups?'
    Say '  1) Cloudflare R2          recommended: 10 GB free, no egress fees'
    Say '  2) Backblaze B2'
    Say '  3) Amazon S3'
    Say '  4) Wasabi'
    Say '  5) DigitalOcean Spaces'
    Say '  6) Other S3-compatible storage (MinIO, Ceph, Hetzner, OVH, ...)'
    $n = Choose 'Choose 1-6' 1 6
    $s = @{ Endpoint = ''; Region = ''; Uri = 'path'; Port = '' }
    switch ($n) {
        1 {
            Note 'In Cloudflare: R2 > Create bucket, then R2 > Manage API tokens > Create API token'
            Note 'with "Object Read & Write" for that bucket. The token page shows the account ID.'
            while ($true) {
                $h = Host-Of (Ask 'Cloudflare account ID')
                if ($h -match '^([0-9a-f]{32})((\.(eu|fedramp))?\.r2\.cloudflarestorage\.com)?$') { break }
                Write-Host '    An account ID is 32 characters, 0-9 and a-f.' -ForegroundColor Yellow
            }
            if ($h -like '*.r2.cloudflarestorage.com') { $s.Endpoint = $h }
            elseif (Confirm-Yes 'Is the bucket in the EU jurisdiction (created with "EU" data location)?' $false) { $s.Endpoint = "$h.eu.r2.cloudflarestorage.com" }
            else { $s.Endpoint = "$h.r2.cloudflarestorage.com" }
            $s.Region = 'auto'
        }
        2 {
            Note 'In Backblaze: Buckets lists each bucket''s endpoint (s3.us-west-004.backblazeb2.com).'
            Note 'Under Application Keys, add a key with Read and Write access to the bucket.'
            while ($true) {
                $h = Host-Of (Ask 'Bucket endpoint or region (e.g. us-west-004)')
                if ($h -match '^(s3\.)?([a-z]+-[a-z]+-[0-9]{3})(\.backblazeb2\.com)?$') { $r = $Matches[2]; break }
                Write-Host "    That isn't a B2 region; it looks like us-west-004." -ForegroundColor Yellow
            }
            $s.Endpoint = "s3.$r.backblazeb2.com"; $s.Region = $r
        }
        3 {
            Note 'Use an IAM access key allowed to list, read, write and delete objects in the bucket.'
            while ($true) {
                $h = Host-Of (Ask 'AWS region of the bucket (e.g. us-east-1, eu-central-1)')
                if ($h -match '^(s3[.-])?([a-z]{2}(-gov)?-[a-z]+-[0-9])(\.amazonaws\.com)?$') { $r = $Matches[2]; break }
                Write-Host "    That isn't an AWS region; it looks like us-east-1." -ForegroundColor Yellow
            }
            $s.Endpoint = "s3.$r.amazonaws.com"; $s.Region = $r; $s.Uri = 'host'
        }
        4 {
            Note 'Use an access key whose user may read, write and delete in the bucket.'
            while ($true) {
                $h = Host-Of (Ask 'Wasabi region of the bucket (e.g. us-east-1, eu-central-1)')
                if ($h -eq 's3.wasabisys.com') { $h = 'us-east-1' }
                if ($h -match '^(s3\.)?([a-z]{2}-[a-z]+-[0-9])(\.wasabisys\.com)?$') { $r = $Matches[2]; break }
                Write-Host "    That isn't a Wasabi region; it looks like us-east-1." -ForegroundColor Yellow
            }
            $s.Endpoint = "s3.$r.wasabisys.com"; $s.Region = $r
        }
        5 {
            Note 'Create a key under Spaces Object Storage > Access Keys with read/write access to the Space.'
            while ($true) {
                $h = Host-Of (Ask 'Datacenter of the Space (e.g. nyc3, fra1, sgp1)')
                if ($h -match '^([a-z0-9-]+\.)?([a-z]{3}[0-9])(\.digitaloceanspaces\.com)?$') { $r = $Matches[2]; break }
                Write-Host "    That isn't a Spaces datacenter; it looks like nyc3." -ForegroundColor Yellow
            }
            $s.Endpoint = "$r.digitaloceanspaces.com"; $s.Region = 'us-east-1'; $s.Uri = 'host'
        }
        6 {
            Note 'The S3 API endpoint of your storage over HTTPS, e.g. s3.example.com or minio.example.com:9000.'
            while ($true) {
                $v = Ask 'Endpoint'
                if ($v -match '^http://') { Write-Host '    Plain http:// is not supported; the endpoint must serve HTTPS.' -ForegroundColor Yellow; continue }
                $h = Host-Of $v
                $p = ''
                if ($h -match '^(.+):(\d{1,5})$') { $h = $Matches[1]; $p = $Matches[2] }
                if ($h -match '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$') { if ($p -eq '443') { $p = '' }; break }
                Write-Host "    That doesn't look like a host name (and optional :port)." -ForegroundColor Yellow
            }
            $s.Endpoint = $h; $s.Port = $p
            $s.Region = Ask 'Region (most self-hosted storage accepts us-east-1)' 'us-east-1'
            if (-not (Confirm-Yes 'Use path-style URLs? MinIO, Ceph and most self-hosted storage need them.' $true)) { $s.Uri = 'host' }
        }
    }
    while ($true) {
        $b = (Ask 'Bucket name') -replace '^s3://', ''
        $b = $b.TrimEnd('/')
        if ($b -cmatch $BucketRe) { break }
        Write-Host '    Bucket names are 3-63 characters: lowercase letters, numbers, dots and hyphens.' -ForegroundColor Yellow
    }
    if ($s.Uri -eq 'host' -and $b.Contains('.')) { $s.Uri = 'path' }
    $s.Bucket = $b
    if ((Agent-Interactive @('secret', 'set', 'repo-key', '--prompt', 'Access key ID')) -ne 0) { Fail 'the access key ID was not set' }
    if ((Agent-Interactive @('secret', 'set', 'repo-key-secret', '--prompt', 'Secret access key')) -ne 0) { Fail 'the secret access key was not set' }
    $script:S = $s
}

# Storage-FromEnv takes the bucket from the environment (-NonInteractive).
function Storage-FromEnv {
    $s = @{ Endpoint = $env:ROWSAFE_REPO_S3_ENDPOINT; Bucket = $env:ROWSAFE_REPO_S3_BUCKET
        Region = $env:ROWSAFE_REPO_S3_REGION; Uri = $env:ROWSAFE_REPO_S3_URI_STYLE; Port = $env:ROWSAFE_REPO_S3_PORT }
    if (-not $s.Endpoint -or -not $s.Bucket) { Fail '-NonInteractive: set ROWSAFE_REPO_S3_ENDPOINT and ROWSAFE_REPO_S3_BUCKET' }
    if (-not $s.Region) { $s.Region = 'us-east-1' }
    if (-not $s.Uri) { $s.Uri = 'path' }
    if (-not $s.Port) { $s.Port = '' }
    $key = Take-Secret 'ROWSAFE_REPO_S3_KEY'
    $secret = Take-Secret 'ROWSAFE_REPO_S3_KEY_SECRET'
    if ((Agent-Stdin $key @('secret', 'set', 'repo-key')) -ne 0) { Fail 'the access key ID was not set' }
    if ((Agent-Stdin $secret @('secret', 'set', 'repo-key-secret')) -ne 0) { Fail 'the secret access key was not set' }
    $key = $null; $secret = $null
    $script:S = $s
}

function Set-Storage($Envs) {
    Step 'Backup storage'
    if ($NonInteractive -and $env:ROWSAFE_REPO_S3_BUCKET) {
        Storage-FromEnv
        $Envs['ROWSAFE_STORAGE'] = 'own'
        $Envs['ROWSAFE_REPO_S3_ENDPOINT'] = $script:S.Endpoint
        $Envs['ROWSAFE_REPO_S3_BUCKET'] = $script:S.Bucket
        $Envs['ROWSAFE_REPO_S3_REGION'] = $script:S.Region
        $Envs['ROWSAFE_REPO_S3_URI_STYLE'] = $script:S.Uri
        $Envs['ROWSAFE_REPO_S3_PORT'] = $script:S.Port
        Write-EnvFile $Envs
        Step 'Testing the backup storage'
        if ((Agent-Interactive @('storage', 'test')) -ne 0) { Fail 'the backup storage test failed (see above)' }
        Ok 'the bucket works'
        Set-Passphrase
        return
    }
    $have = $Envs.Contains('ROWSAFE_REPO_S3_BUCKET') -and ((Agent-Capture @('secret', 'has', 'repo-key-secret')) -eq 0)
    if ($have) {
        Say "Backups go to bucket '$($Envs['ROWSAFE_REPO_S3_BUCKET'])' at $($Envs['ROWSAFE_REPO_S3_ENDPOINT'])."
        if (-not (Confirm-Yes 'Replace these storage settings?' $false)) { Ok 'kept the current storage settings'; return }
        Note 'Existing backups stay where they are; new ones go to the new storage.'
    } else {
        Say 'Rowsafe keeps your backups in a storage bucket that you own. You need an'
        Say 'empty bucket and an access key that can read, write and delete in it.'
        Note '(Backups to a folder or a network share aren''t available on Windows yet.)'
    }
    while ($true) {
        Ask-Storage
        $Envs['ROWSAFE_STORAGE'] = 'own'
        $Envs['ROWSAFE_REPO_S3_ENDPOINT'] = $script:S.Endpoint
        $Envs['ROWSAFE_REPO_S3_BUCKET'] = $script:S.Bucket
        $Envs['ROWSAFE_REPO_S3_REGION'] = $script:S.Region
        $Envs['ROWSAFE_REPO_S3_URI_STYLE'] = $script:S.Uri
        $Envs['ROWSAFE_REPO_S3_PORT'] = $script:S.Port
        Write-EnvFile $Envs
        Step 'Testing the backup storage'
        if ((Agent-Interactive @('storage', 'test')) -eq 0) { Ok 'the bucket works'; break }
        if (-not (Confirm-Yes 'The test failed (see above). Enter the storage settings again?' $true $false)) {
            Fail 'the backup storage does not work yet; run this again to fix it'
        }
    }
    Set-Passphrase
}

# ---------------------------------------------------------------- setup

function Start-Agent {
    Step 'Starting the agent'
    # Again, so agent.env (written since) has the folders' access list.
    if ((Agent-Show @('service', 'install')) -ne 0) { Fail 'the RowsafeAgent service could not be set up (see above)' }
    $svc = Get-Service -Name $ServiceName
    if ($svc.Status -eq 'Running') {
        Restart-Service -Name $ServiceName
    } elseif ((Agent-Show @('service', 'start')) -ne 0) {
        Fail "the agent didn't start; see $DataDir\logs\agent.log"
    }
    Ok 'the RowsafeAgent service runs (as NT SERVICE\RowsafeAgent; starts with Windows)'
    # Connected once its state has its identity (the first heartbeat).
    $deadline = (Get-Date).AddSeconds(60)
    while (-not (Test-Path -LiteralPath (Join-Path $DataDir 'state\agent.json'))) {
        if ((Get-Date) -gt $deadline) { Fail "the agent didn't connect within a minute; see $DataDir\logs\agent.log" }
        Start-Sleep -Seconds 1
    }
}

function Protect-Postgres {
    Step 'Preparing a plan'
    [void](Agent-Capture @('setup', 'discover'))
    $row = $null
    foreach ($l in $script:AgentOut) {
        $f = $l -split "`t"
        if ($f.Count -ge 13 -and $f[0] -eq "$($script:Pg.Port)") { $row = $f }
    }
    if (-not $row) {
        foreach ($l in $script:AgentOut) { Note $l }
        Fail "the agent can't reach PostgreSQL on port $($script:Pg.Port) (see above)"
    }
    $dbName = $Name
    if ($row[7] -eq 'yes') {
        $dbName = $row[6]
        $script:DbId = $row[12]
        switch ($row[8]) {
            'active' { Ok "$dbName is already protected"; return $dbName }
            'verifying' { Ok "backups are on for $dbName; Rowsafe is checking them"; return $dbName }
            'awaiting_restart' { [void](Offer-Restart); return $dbName }
        }
    }
    if (-not $dbName) {
        $dbName = Ask 'Name it in Rowsafe' $row[6]
    }
    if ($NonInteractive -and $dbName -cnotmatch $NameRe) { Fail "-NonInteractive: pass -Name (the suggested name '$dbName' isn't valid)" }
    while ($dbName -cnotmatch $NameRe) {
        Write-Host '    Use 2-40 lowercase letters, digits and dashes, starting with a letter.' -ForegroundColor Yellow
        $dbName = Ask 'Name it in Rowsafe' $row[6]
    }
    $idFile = Join-Path ([IO.Path]::GetTempPath()) ('rowsafe-id-' + [Guid]::NewGuid().ToString('N'))
    while ($true) {
        $rc = Agent-Interactive @('setup', 'plan', '--name', $dbName, '--port', "$($script:Pg.Port)", '--socket-dir', '127.0.0.1', '--id-file', $idFile)
        if ($rc -ne 7) { break }
        if ($NonInteractive) { Fail "the name $dbName is taken: pass another -Name" }
        $dbName = Ask 'That name is taken. Name it in Rowsafe' ''
    }
    if (Test-Path -LiteralPath $idFile) { $script:DbId = (Get-Content -LiteralPath $idFile -Raw).Trim(); Remove-Item -LiteralPath $idFile -Force }
    switch ($rc) {
        0 { }
        5 { Ok "$dbName is already protected"; return $dbName }
        10 { [void](Offer-Restart); return $dbName }
        default { Fail "could not prepare a plan for $dbName (see above)" }
    }
    Say ''
    if (-not (Confirm-Yes "Nothing changes until you say yes. Turn on backups for $dbName now?" $true $true)) {
        Note 'OK, nothing was changed. Run this installer again when you are ready.'
        return $null
    }
    Step "Turning on backups for $dbName"
    $rc = Agent-Interactive @('setup', 'apply', '--database', $script:DbId)
    switch ($rc) {
        0 { [void](Agent-Interactive @('setup', 'wait', '--database', $script:DbId, '--timeout', '10m')) }
        10 {
            if (-not (Offer-Restart)) {
                if ($NonInteractive) { Fail 'PostgreSQL needs a restart for backups; -NonInteractive never restarts it' }
                return $dbName
            }
        }
        default { Fail "turning on backups for $dbName failed (see above); nothing restarted" }
    }
    $script:TurnedOn = $true
    return $dbName
}

# Offer-Restart asks to restart PostgreSQL's service for new settings;
# $true when it restarted (and backups started).
function Offer-Restart {
    $svc = $script:Pg.Service
    Say ''
    Say 'PostgreSQL needs a restart for its new settings (the plan above lists them).'
    Say 'Until then, backups wait. Rowsafe never restarts PostgreSQL on its own.'
    if (-not $svc -or $svc -eq '-' -or -not (Get-Service -Name $svc -ErrorAction SilentlyContinue)) {
        Note 'Restart PostgreSQL when it suits you; backups start on their own after.'
        return $false
    }
    if (-not (Confirm-Yes "Restart the $svc service now? Its connections drop for a few seconds." $false)) {
        Note "Restart it when it suits you (Services > $svc > Restart); backups start on their own after."
        return $false
    }
    Restart-Service -Name $svc
    Ok "restarted $svc"
    [void](Agent-Interactive @('setup', 'wait', '--database', $script:DbId, '--timeout', '10m'))
    return $true
}

# Wait-Backup waits (up to 30 minutes) for the first full backup to finish.
function Wait-Backup([string]$dbName) {
    if (-not $script:DbId) { return $false }
    Step "Waiting for the first backup of $dbName to finish"
    Note 'This takes a few minutes for most databases. Ctrl+C is safe: the backup carries on.'
    $deadline = (Get-Date).AddMinutes(30)
    while ((Get-Date) -lt $deadline) {
        if ((Agent-Capture @('setup', 'status', '--database', $script:DbId)) -eq 0) {
            $f = ($script:AgentOut | Select-Object -Last 1) -split "`t"
            if ($f.Count -ge 4 -and $f[3] -eq 'done') { Ok 'the first backup is done'; return $true }
        }
        Start-Sleep -Seconds 10
    }
    Note "The first backup is still running. Its restore test (Proof) runs on its own every week;"
    Note "for one now, once it is done: rowsafe proof $dbName (from a prompt opened as Administrator)"
    return $false
}

function Run-Proof([string]$dbName) {
    if (-not (Wait-Backup $dbName)) {
        if ($NonInteractive) { Fail 'the first backup did not finish in 30 minutes' }
        return
    }
    Step "Proof: restoring the first backup of $dbName to check it"
    Note 'A copy is restored next to PostgreSQL (in a private folder), checked, then deleted.'
    $rc = Agent-Interactive @('proof', $dbName) $CliExe
    if ($rc -ne 0 -and $NonInteractive) { Fail "the first restore test didn't pass (exit code $rc)" }
    if ($rc -eq 0) { Ok 'the backup restores' } else { Warn "the first restore test didn't pass (see above); rowsafe proofs $dbName shows the details" }
}

function Show-Next([string]$dbName) {
    if (-not $dbName) { $dbName = 'NAME' }
    Say ''
    Say 'On this server, from a prompt opened as Administrator:'
    Say "    rowsafe status $dbName         protected? (backups, the change log, Proof)"
    Say "    rowsafe mark $dbName LABEL      a restore point, e.g. before a migration"
    Say "    rowsafe backups $dbName        backups; rowsafe proofs ${dbName}: restore tests"
    Say '    rowsafe help local           everything that works without an account'
    Say ''
    Say "Logs: $DataDir\logs\agent.log. Run this installer again to update or change settings."
}

# ---------------------------------------------------------------- uninstall

function Remove-Rowsafe {
    Step "Removing the Rowsafe agent from $env:COMPUTERNAME"
    if (-not (Confirm-Yes 'Remove the Rowsafe agent from this server? Backups in your bucket stay.' $false $true)) { Note 'OK, nothing was changed.'; return }
    if (Test-Path -LiteralPath $AgentExe) {
        [void](Agent-Show @('service', 'stop'))
        if (Confirm-Yes "Also remove Rowsafe's PostgreSQL role, its pg_hba.conf lines and its replication slot? (asks for PostgreSQL's superuser password)" $true) {
            try {
                Find-Postgres
                if ($NonInteractive) {
                    $user = $env:ROWSAFE_PG_SUPERUSER
                    if (-not $user) { $user = 'postgres' }
                    $pw = Take-Secret 'ROWSAFE_PG_SUPERUSER_PASSWORD'
                    $rc = Agent-Stdin $pw @('postgres', 'role', '--remove', '--port', "$($script:Pg.Port)", '--user', $user, '--yes')
                    $pw = $null
                    if ($rc -ne 0) { Fail "Rowsafe's PostgreSQL role could not be removed (exit code $rc)" }
                } else {
                    [void](Agent-Interactive @('postgres', 'role', '--remove', '--port', "$($script:Pg.Port)"))
                }
            } catch {
                if ($NonInteractive) { throw }
                Warn "PostgreSQL wasn't changed: $($_.Exception.Message)"
            }
        }
        [void](Agent-Show @('service', 'uninstall'))
    }
    Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    $path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $parts = @($path -split ';' | Where-Object { $_ -and $_ -ne $InstallDir })
    [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'Machine')
    Ok "removed $InstallDir"
    if (Test-Path -LiteralPath $DataDir) {
        Say ''
        Say "$DataDir keeps this server's Rowsafe settings, state and keys, including the"
        Say 'backup encryption passphrase: without it the backups in your bucket can''t be restored.'
        if (Confirm-Yes "Delete $DataDir too?" $false ([bool]$DeleteSettings)) {
            Remove-Item -LiteralPath $DataDir -Recurse -Force
            Ok "deleted $DataDir"
        } else {
            Note "kept $DataDir"
        }
    }
}

# ---------------------------------------------------------------- main

function Install-Rowsafe {
    Assert-Ready
    if ($Uninstall) { Remove-Rowsafe; return }
    $arch = Get-Arch
    $account = [bool]$Token
    if ($account -and $Token -notmatch '^rse_[A-Za-z0-9_-]+$') { Fail '-Token does not look like an enrollment token (rse_...)' }
    if ($Name -and $Name -cnotmatch $NameRe) { Fail '-Name: use 2-40 lowercase letters, digits and dashes, starting with a letter' }
    $envs = Read-EnvFile
    $enrolled = Test-Path -LiteralPath (Join-Path $DataDir 'state\agent.json')
    $wasLocal = $envs.Contains('ROWSAFE_URL') -and $envs['ROWSAFE_URL'] -eq $LocalUrl
    if ($enrolled -and $envs.Contains('ROWSAFE_URL')) {
        if ($wasLocal -and $account) { Fail 'this server already runs Rowsafe without an account. Moving it to an account is not available on Windows yet: run this with -Uninstall first (keep the settings folder: it holds the backup passphrase).' }
        if (-not $wasLocal) { $account = $true } # connected to an account: update it as it is
    }
    if ($account -and -not $enrolled -and -not $Token) { Fail 'connecting to an account needs -Token rse_... (a one-time enrollment token)' }
    Step "Installing the Rowsafe agent on $env:COMPUTERNAME (Windows, $arch; preview)"
    if ($account) { Note 'connecting it to your Rowsafe account' } else { Note 'free, without an account: everything runs on this server' }
    Resolve-Release
    Install-Binaries $arch
    # The folders, open only to SYSTEM, Administrators and the agent's service.
    if ((Agent-Show @('service', 'install')) -ne 0) { Fail 'the RowsafeAgent service could not be installed (see above)' }
    Find-Postgres
    Set-PostgresRole
    if ($account) {
        $url = $env:ROWSAFE_URL
        if (-not $url -and $envs.Contains('ROWSAFE_URL')) { $url = $envs['ROWSAFE_URL'] }
        if (-not $url) { $url = 'https://api.rowsafe.sh' }
        if ($url -notmatch '^https://') { Fail 'ROWSAFE_URL must be an https URL' }
        $envs['ROWSAFE_URL'] = $url
        if (-not $enrolled) {
            $Token | & $AgentExe secret set enroll-token
            if ($LASTEXITCODE -ne 0) { Fail 'the enrollment token could not be stored' }
        }
    } else {
        $envs['ROWSAFE_URL'] = $LocalUrl
    }
    if ($script:Pg.BaseDir -and $script:Pg.BaseDir -ne '-') { $envs['ROWSAFE_PG_BIN_DIR'] = Join-Path $script:Pg.BaseDir 'bin' }
    Write-EnvFile $envs
    Set-Storage $envs
    Start-Agent
    $dbName = Protect-Postgres
    if ($dbName -and $script:TurnedOn) { Run-Proof $dbName }
    Say ''
    Ok "Rowsafe $script:Release is installed"
    if (-not $account) { Show-Next $dbName }
}

# CI dot-sources this file with ROWSAFE_INSTALLER_TEST=1 to test its functions.
if ($env:ROWSAFE_INSTALLER_TEST -eq '1') { return }

try {
    Install-Rowsafe
} catch {
    Write-Host ''
    Write-Host "error: $($_.Exception.Message)" -ForegroundColor Red
    # A script (not irm | iex in a person's session) gets an exit code.
    if ($NonInteractive) { exit 1 }
}
