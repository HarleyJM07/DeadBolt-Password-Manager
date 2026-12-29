# Update an installed DeadBolt while the browser's helper is running, the way
# the in-app updater does: the app ends, and the new MSI is installed at once.
# Windows can't replace a running program, so this shows that the helper gets
# out of the way. Run it only on a throwaway machine: it installs DeadBolt
# and overwrites its settings.
#
#   test-msi-update.ps1 -Old old.msi -New new.msi -NewVersion 99.0.0

param(
    [Parameter(Mandatory)] [string] $Old,
    [Parameter(Mandatory)] [string] $New,
    [Parameter(Mandatory)] [string] $NewVersion
)
$ErrorActionPreference = "Stop"
if (-not $env:CI) { throw "This would change your own DeadBolt. Run it in CI." }

$id = "io.github.harleyjm07.deadbolt"

function Install([string] $msi) {
    $log = Join-Path $env:RUNNER_TEMP "msi.log"
    $process = Start-Process msiexec -Wait -PassThru -ArgumentList "/i", "`"$msi`"", "/qn", "/norestart", "/l*v", "`"$log`""
    # 3010 would mean: done, but only after a restart, since a file was in use.
    if ($process.ExitCode -ne 0) {
        Get-Content $log -Tail 80
        throw "installing $msi failed: $($process.ExitCode)"
    }
}

function WaitFor([string] $what, [scriptblock] $check) {
    foreach ($i in 1..150) {
        if (& $check) { return }
        Start-Sleep -Milliseconds 200
    }
    throw "timed out waiting for $what"
}

Install (Resolve-Path $Old)
$config = Join-Path $env:APPDATA $id
New-Item -ItemType Directory -Force $config | Out-Null
'{"checkForUpdates":false,"browserExtension":true}' | Set-Content (Join-Path $config "config.json")
$app = Start-Process (Join-Path $env:ProgramFiles "DeadBolt\deadbolt.exe") -PassThru

$key = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$id"
WaitFor "the helper to be registered" { Test-Path $key }
$helper = (Get-Content (Get-Item $key).GetValue("") -Raw | ConvertFrom-Json).path
Write-Output "helper: $helper, version $((Get-Item -LiteralPath $helper).VersionInfo.ProductVersion)"

# Connect it to the app, as a browser would, and leave it connected.
$start = [Diagnostics.ProcessStartInfo]::new($helper)
$start.RedirectStandardInput = $start.RedirectStandardOutput = $true
$browser = [Diagnostics.Process]::Start($start)
$request = [Text.Encoding]::UTF8.GetBytes('{"show":{}}')
$stdin = $browser.StandardInput.BaseStream
$stdin.Write([BitConverter]::GetBytes([uint32] $request.Length), 0, 4)
$stdin.Write($request, 0, $request.Length)
$stdin.Flush()
$reader = [IO.BinaryReader]::new($browser.StandardOutput.BaseStream)
$answer = [Text.Encoding]::UTF8.GetString($reader.ReadBytes($reader.ReadUInt32()))
if ($answer -ne '{"done":{}}') { throw "unexpected answer: $answer" }
if ($browser.HasExited) { throw "the helper should stay connected" }

$app.Kill()
Install (Resolve-Path $New)
if (-not $browser.HasExited) { throw "the helper is still running" }
$version = (Get-Item -LiteralPath $helper).VersionInfo.ProductVersion
if ($version -ne $NewVersion) { throw "the helper wasn't replaced: it is version $version" }
Write-Output "The helper was replaced while in use."
