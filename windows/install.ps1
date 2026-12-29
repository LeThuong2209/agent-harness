# Builds the image and adds the harness command for this Windows user. Run it again to update. Needs no administrator rights.
$source = Split-Path -Parent $PSScriptRoot

function Stop-With($message) {
    [Console]::Error.WriteLine("error: $message")
    exit 2
}

# The new PATH, or $null when the folder is already on it.
function Add-ToPath($path, $folder) {
    $parts = @($path -split ';' | Where-Object { $_ })
    if ($parts | Where-Object { $_.TrimEnd('\') -ieq $folder.TrimEnd('\') }) { return $null }
    return ($parts + $folder) -join ';'
}

if ($env:HARNESS_PS1_TEST) { return }

$target = Join-Path $env:LOCALAPPDATA 'agent-harness'
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Stop-With 'install Docker Desktop first: https://www.docker.com/products/docker-desktop/' }
docker version *> $null
if ($LASTEXITCODE -ne 0) { Stop-With 'Docker is not running; start Docker Desktop, wait until it is ready, and try again' }
Write-Host 'Building the harness. The first time this downloads a few hundred megabytes.'
docker build -t agent-harness -f (Join-Path $PSScriptRoot 'Dockerfile') $source
if ($LASTEXITCODE -ne 0) { Stop-With 'the image could not be built' }
New-Item -ItemType Directory -Force -Path $target | Out-Null
foreach ($name in 'harness.cmd', 'harness.ps1', 'seccomp.json') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $target -Force
}
# Read the raw value: other entries may hold variables such as %USERPROFILE% that must stay as they are.
$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
$changed = Add-ToPath ([string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')) $target
if ($changed) {
    $key.SetValue('Path', $changed, 'ExpandString')
    # Setting any variable this way tells Windows that the environment changed.
    [Environment]::SetEnvironmentVariable('AGENT_HARNESS_HOME', $target, 'User')
}
$key.Close()
Write-Host ''
Write-Host 'Done. Open a new PowerShell window, go to your project and type: harness'
