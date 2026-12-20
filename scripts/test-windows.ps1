# SPDX-License-Identifier: Apache-2.0
#
# End-to-end test of Rowsafe on a Windows server (CI job "agent on Windows
# (preview)", GitHub's windows-2025 runner; run as Administrator on a
# throwaway machine only: it installs a service, changes PostgreSQL's
# pg_hba.conf and creates a local user).
#
#   pwsh scripts/test-windows.ps1
#
# Needs: Go, the runner's PostgreSQL (PGBIN, PGDATA, PGUSER, PGPASSWORD),
# and rclone.exe (RCLONE, checked by the workflow) as the S3 bucket.
# Builds the agent and the CLI, signs a release with a throwaway key,
# installs it with install.ps1 -NonInteractive -From (Windows PowerShell
# 5.1), then checks the service, access lists, the named pipe, a backup, a
# Mark, Proof, a restored copy at the Mark (exact rows), the service's
# recovery, and that -Uninstall leaves nothing behind.

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Root = Split-Path -Parent $PSScriptRoot
$Work = Join-Path $env:RUNNER_TEMP 'rowsafe-e2e'
if (-not $env:RUNNER_TEMP) { $Work = Join-Path ([IO.Path]::GetTempPath()) 'rowsafe-e2e' }
$Dist = Join-Path $Work 'dist'
$Logs = Join-Path $Work 'logs'
$Name = 'ci'
$Cli = Join-Path $env:ProgramFiles 'Rowsafe\rowsafe.exe'
$DataDir = Join-Path $env:ProgramData 'Rowsafe'
$Allowed = @('NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators', 'NT SERVICE\RowsafeAgent')
$script:Failures = @()

function Step([string]$m) { Write-Host ''; Write-Host "==> $m" -ForegroundColor Cyan }
function Pass([string]$m) { Write-Host "PASS: $m" -ForegroundColor Green }
function Check([bool]$ok, [string]$what) {
    if ($ok) { Pass $what; return }
    Write-Host "FAIL: $what" -ForegroundColor Red
    $script:Failures += $what
}
function Must([bool]$ok, [string]$what) {
    Check $ok $what
    if (-not $ok) { throw "stopping: $what" }
}

function Psql([string]$sql, [string]$db = 'postgres') {
    $out = & (Join-Path $env:PGBIN 'psql.exe') -h 127.0.0.1 -U $env:PGUSER -d $db -X -A -t -v ON_ERROR_STOP=1 -c $sql
    if ($LASTEXITCODE -ne 0) { throw "psql failed: $sql" }
    return ($out | Out-String).Trim()
}

# Run runs a native command, prints its output, returns its exit code;
# its output is in $script:Out.
function Run([string]$exe, [string[]]$a) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $script:Out = @(& $exe @a 2>&1 | ForEach-Object { "$_" }) } finally { $ErrorActionPreference = $prev }
    $script:Out | ForEach-Object { Write-Host "    $_" }
    return $LASTEXITCODE
}

function Identities([string]$path) {
    return @((Get-Acl -LiteralPath $path).Access | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
}
function Only-Agent([string]$path) {
    $ids = Identities $path
    $extra = @($ids | Where-Object { $Allowed -notcontains $_ })
    if ($extra.Count) { Write-Host "    $path also lets in: $($extra -join ', ')" }
    return ($extra.Count -eq 0)
}

New-Item -ItemType Directory -Force -Path $Dist, $Logs | Out-Null

# ---------------------------------------------------------------- PostgreSQL

Step 'PostgreSQL on this runner'
$pgVersion = Psql 'SHOW server_version'
Write-Host "    PostgreSQL $pgVersion, data in $env:PGDATA"
Must ([int]($pgVersion -split '\.')[0] -ge 13) 'PostgreSQL 13 or newer'
Get-ChildItem 'HKLM:\SOFTWARE\PostgreSQL\Installations' -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    registry: $($_.PSChildName)" }

$hba = Psql 'SHOW hba_file'
$hbaAclBefore = (Get-Acl -LiteralPath $hba).Sddl
# Take away the default replication line for 127.0.0.1, so the installer
# has to add its own (and -Uninstall to remove it again).
$orig = [IO.File]::ReadAllText($hba)
$lines = $orig -split "`r?`n"
$nl = "`n"
if ($orig.Contains("`r`n")) { $nl = "`r`n" }
$prepared = (($lines | ForEach-Object { if ($_ -match '^\s*host\s+replication\s+all\s+(127\.0\.0\.1/32|::1/128)\s') { "#ci# $_" } else { $_ } }) -join $nl)
[IO.File]::WriteAllText($hba, $prepared)
[void](Psql 'SELECT pg_reload_conf()')
Write-Host "    pg_hba.conf without its replication lines for localhost"

# ---------------------------------------------------------------- release

Step 'A release signed with a throwaway key'
Push-Location $Root
try {
    go build -o (Join-Path $Dist 'rowsafe-agent-windows-amd64.exe') ./cmd/rowsafe-agent
    if ($LASTEXITCODE) { throw 'building the agent failed' }
    go build -o (Join-Path $Dist 'rowsafe-windows-amd64.exe') ./cmd/rowsafe
    if ($LASTEXITCODE) { throw 'building the CLI failed' }
    go build -o (Join-Path $Work 'rowsafe-release.exe') ./cmd/rowsafe-release
    if ($LASTEXITCODE) { throw 'building rowsafe-release failed' }
} finally { Pop-Location }
foreach ($n in 'rowsafe-agent-linux-amd64', 'rowsafe-agent-linux-arm64') { Set-Content -LiteralPath (Join-Path $Dist $n) -Value 'not used on Windows' }
$keys = & (Join-Path $Work 'rowsafe-release.exe') keygen
$pub = ($keys | Select-String '^public: (.+)$').Matches[0].Groups[1].Value
$env:ROWSAFE_RELEASE_PRIVATE_KEY = ($keys | Select-String '^private: (.+)$').Matches[0].Groups[1].Value
$manifest = & (Join-Path $Work 'rowsafe-release.exe') manifest --version 0.0.1 --base-url https://releases.example.com/agent --dist $Dist
[IO.File]::WriteAllText((Join-Path $Dist 'manifest.json'), ($manifest -join "`n"))
& (Join-Path $Work 'rowsafe-release.exe') sign (Join-Path $Dist 'manifest.json')
if ($LASTEXITCODE) { throw 'signing failed' }
Remove-Item Env:ROWSAFE_RELEASE_PRIVATE_KEY
$installer = (Get-Content -Raw (Join-Path $Root 'scripts/install.ps1')).Replace('@RELEASE_PUBLIC_KEY@', $pub)
[IO.File]::WriteAllText((Join-Path $Dist 'install.ps1'), $installer)

# ---------------------------------------------------------------- the bucket

Step 'An S3 bucket (rclone serve s3)'
$s3Root = Join-Path $Work 's3'
New-Item -ItemType Directory -Force -Path (Join-Path $s3Root 'rowsafe-ci') | Out-Null
# Throwaway keys for a bucket that only listens on 127.0.0.1 in this job.
$s3Key = 'ci' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
$s3Secret = [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')
$rclone = Start-Process -FilePath $env:RCLONE -PassThru -NoNewWindow `
    -RedirectStandardError (Join-Path $Logs 'rclone.log') `
    -ArgumentList @('serve', 's3', '--addr', '127.0.0.1:9000', '--auth-key', "$s3Key,$s3Secret", $s3Root)
$deadline = (Get-Date).AddSeconds(30)
while (-not (Test-NetConnection 127.0.0.1 -Port 9000 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
    if ((Get-Date) -gt $deadline) { throw 'rclone serve s3 did not start' }
    Start-Sleep -Seconds 1
}
Pass 'the bucket listens on 127.0.0.1:9000'

# ---------------------------------------------------------------- install

Step 'install.ps1 -NonInteractive -From (Windows PowerShell 5.1)'
$env:ROWSAFE_PG_SUPERUSER = $env:PGUSER
$env:ROWSAFE_PG_SUPERUSER_PASSWORD = $env:PGPASSWORD
$env:ROWSAFE_REPO_S3_ENDPOINT = 'http://127.0.0.1:9000'
$env:ROWSAFE_REPO_S3_BUCKET = 'rowsafe-ci'
$env:ROWSAFE_REPO_S3_KEY = $s3Key
$env:ROWSAFE_REPO_S3_KEY_SECRET = $s3Secret
$env:ROWSAFE_REPO_CIPHER_PASS = [Guid]::NewGuid().ToString('N')
$start = Get-Date
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Dist 'install.ps1') -NonInteractive -From $Dist -Name $Name
$rc = $LASTEXITCODE
Write-Host "    installer finished in $([int]((Get-Date) - $start).TotalSeconds)s"
Must ($rc -eq 0) 'install.ps1 -NonInteractive installs, backs up and passes the first Proof'

# ---------------------------------------------------------------- the service

Step 'The service'
$svc = Get-CimInstance Win32_Service -Filter "Name='RowsafeAgent'"
Check ($svc.State -eq 'Running') "RowsafeAgent is running ($($svc.State))"
Check ($svc.StartName -eq 'NT SERVICE\RowsafeAgent') "it runs as NT SERVICE\RowsafeAgent ($($svc.StartName))"
$qc = (& sc.exe qc RowsafeAgent | Out-String)
Check ($qc -match 'AUTO_START\s+\(DELAYED\)') 'it starts automatically, delayed'
$qf = (& sc.exe qfailure RowsafeAgent | Out-String)
Write-Host $qf
Check ($qf -match 'RESTART') 'it has restart recovery actions'

Step 'Access lists'
Check (Only-Agent (Join-Path $DataDir 'config\agent.env')) 'agent.env: SYSTEM, Administrators and the agent only'
Check (Only-Agent (Join-Path $DataDir 'state')) 'the state folder: SYSTEM, Administrators and the agent only'
Check (Only-Agent (Join-Path $DataDir 'state\secrets')) 'the secrets: SYSTEM, Administrators and the agent only'
Check ((Get-Acl -LiteralPath $DataDir).AreAccessRulesProtected) "$DataDir does not inherit ProgramData's access list"
foreach ($f in Get-ChildItem -LiteralPath (Join-Path $DataDir 'state') -Recurse -File -ErrorAction SilentlyContinue) {
    if (-not (Only-Agent $f.FullName)) { Check $false "$($f.FullName): SYSTEM, Administrators and the agent only" }
}
$pf = Identities (Join-Path $env:ProgramFiles 'Rowsafe')
Check ($pf -contains 'BUILTIN\Users') "everyone can run rowsafe.exe from $env:ProgramFiles\Rowsafe"
Check ((Get-Acl -LiteralPath $hba).Sddl -eq $hbaAclBefore) "pg_hba.conf keeps its access list"
Check ([IO.File]::ReadAllText($hba) -match '(?m)^host\s+replication\s+rowsafe\s+127\.0\.0\.1/32') 'the installer added its replication line'

# ---------------------------------------------------------------- the pipe

Step 'rowsafe over the named pipe'
# Protected once the agent's next heartbeat reports the WAL stream (every
# minute or so): give it three.
$deadline = (Get-Date).AddMinutes(3)
do {
    $code = Run $Cli @('status', $Name)
    if ($code -eq 0 -or (Get-Date) -gt $deadline) { break }
    Start-Sleep -Seconds 15
} while ($true)
Must ($code -eq 0) "rowsafe status $Name (elevated): protected"

Step 'A non-administrator cannot use the pipe'
$user = 'rowsafe-ci-user'
# A throwaway local account on a throwaway runner; the password is never printed.
$pw = 'Aa1!' + [Guid]::NewGuid().ToString('N')
$sec = ConvertTo-SecureString $pw -AsPlainText -Force
New-LocalUser -Name $user -Password $sec -AccountNeverExpires -UserMayNotChangePassword | Out-Null
$cred = New-Object System.Management.Automation.PSCredential (".\$user", $sec)
$errFile = Join-Path $Work 'nonadmin.err'
try {
    $p = Start-Process -FilePath $Cli -ArgumentList @('status', $Name) -Credential $cred -Wait -PassThru `
        -WorkingDirectory $env:SystemRoot -RedirectStandardError $errFile -RedirectStandardOutput (Join-Path $Work 'nonadmin.out')
    $err = Get-Content -Raw -LiteralPath $errFile -ErrorAction SilentlyContinue
    Write-Host "    exit $($p.ExitCode): $err"
    Check ($p.ExitCode -ne 0 -and $err -match 'administrator') 'a non-administrator is told to use Run as administrator'
} catch {
    Write-Host "    couldn't start a process as another user here: $($_.Exception.Message)" -ForegroundColor Yellow
}
Remove-LocalUser -Name $user

# ---------------------------------------------------------------- data, Mark, Proof, a copy

Step 'Rows, a Mark, more changes'
[void](Psql 'CREATE TABLE ci_t (id int PRIMARY KEY, v text); INSERT INTO ci_t SELECT g, md5(g::text) FROM generate_series(1, 1000) g')
Must ((Run $Cli @('mark', $Name, 'before-change')) -eq 0) "rowsafe mark $Name before-change"
[void](Psql "INSERT INTO ci_t SELECT g, md5(g::text) FROM generate_series(1001, 1500) g; DELETE FROM ci_t WHERE id <= 100; UPDATE ci_t SET v = 'changed' WHERE id BETWEEN 101 AND 150")
Check ((Psql 'SELECT count(*) FROM ci_t') -eq '1400') 'production has 1400 rows now'

Step 'Proof (a restore test, run by the service account)'
Check ((Run $Cli @('proof', $Name)) -eq 0) "rowsafe proof $Name"

Step 'A copy at the Mark, compared with production'
if ((Run $Cli @('restore', $Name, '--to', 'before-change')) -eq 0) {
    Pass 'a copy restored to the Mark'
    $cmpErr = Join-Path $Logs 'compare.err'
    $json = & $Cli rewind compare $Name public.ci_t --db postgres --json 2> $cmpErr
    if ($LASTEXITCODE -eq 0) {
        Write-Host ($json -join "`n")
        $r = ($json -join "`n") | ConvertFrom-Json
        $t = @($r.tables | Where-Object { $_.table -like '*ci_t' })[0]
        Check ($t.missing_in_production -eq 100) "100 rows deleted since the Mark ($($t.missing_in_production))"
        Check ($t.changed -eq 50) "50 rows changed since the Mark ($($t.changed))"
        Check ($t.only_in_production -eq 500) "500 rows added since the Mark ($($t.only_in_production))"
    } else {
        Get-Content -LiteralPath $cmpErr -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    $_" }
        Check $false 'rowsafe rewind compare'
    }
    [void](Run $Cli @('rewind', 'drop', $Name, '--yes'))
} else {
    Check $false "rowsafe restore $Name --to before-change"
}

Step 'The service comes back after its process dies'
$before = (Get-CimInstance Win32_Service -Filter "Name='RowsafeAgent'").ProcessId
Stop-Process -Id $before -Force
$deadline = (Get-Date).AddSeconds(60)
do {
    Start-Sleep -Seconds 2
    $now = Get-CimInstance Win32_Service -Filter "Name='RowsafeAgent'"
} while (($now.State -ne 'Running' -or $now.ProcessId -eq $before) -and (Get-Date) -lt $deadline)
Check ($now.State -eq 'Running' -and $now.ProcessId -ne $before) 'Windows restarted the agent'
Check ((Run $Cli @('status', $Name)) -eq 0) "rowsafe status $Name after the restart"

Step 'What the agent logged'
$log = Join-Path $DataDir 'logs\agent.log'
if (Test-Path -LiteralPath $log) {
    $bad = @(Select-String -LiteralPath $log -Pattern 'panic|level=ERROR' | Select-Object -First 20)
    $bad | ForEach-Object { Write-Host "    $($_.Line)" }
    Check (-not ($bad | Where-Object { $_.Line -match 'panic' })) 'no panic in the agent log'
}
Copy-Item -LiteralPath (Join-Path $DataDir 'logs') -Destination (Join-Path $Logs 'agent') -Recurse -ErrorAction SilentlyContinue

# ---------------------------------------------------------------- uninstall

Step 'install.ps1 -Uninstall -NonInteractive -DeleteSettings'
$env:ROWSAFE_PG_SUPERUSER_PASSWORD = $env:PGPASSWORD
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Dist 'install.ps1') -Uninstall -NonInteractive -DeleteSettings
Check ($LASTEXITCODE -eq 0) 'install.ps1 -Uninstall'
Check (-not (Get-Service -Name RowsafeAgent -ErrorAction SilentlyContinue)) 'the service is gone'
Check ((Psql "SELECT count(*) FROM pg_roles WHERE rolname = 'rowsafe'") -eq '0') 'the role rowsafe is gone'
Check ((Psql "SELECT count(*) FROM pg_replication_slots WHERE slot_name = 'rowsafe'") -eq '0') 'the replication slot is gone'
Check ([IO.File]::ReadAllText($hba) -eq $prepared) "pg_hba.conf is as it was before the install"
Check (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Rowsafe'))) "$env:ProgramFiles\Rowsafe is gone"
Check (-not (Test-Path -LiteralPath $DataDir)) "$DataDir is gone"
Check (-not (([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';') -contains (Join-Path $env:ProgramFiles 'Rowsafe'))) 'the PATH is as it was'

[IO.File]::WriteAllText($hba, $orig)
[void](Psql 'SELECT pg_reload_conf()')
Stop-Process -Id $rclone.Id -Force -ErrorAction SilentlyContinue

Write-Host ''
if ($script:Failures.Count) {
    Write-Host "$($script:Failures.Count) check(s) failed:" -ForegroundColor Red
    $script:Failures | ForEach-Object { Write-Host "  - $_" }
    exit 1
}
Write-Host 'Every check passed.' -ForegroundColor Green
