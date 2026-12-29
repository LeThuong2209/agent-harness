# Opens the harness for the folder you are in, inside Docker. Installed by install.cmd.
$image = 'agent-harness'
$volume = 'agent-harness-home'

function Stop-With($message) {
    [Console]::Error.WriteLine("error: $message")
    exit 2
}

function Test-Same($a, $b) {
    return $a.TrimEnd('\') -ieq $b.TrimEnd('\')
}

# The folder with harness.yaml, or the root of the git repository; otherwise the folder itself. Never the user's own folder.
function Find-Project($start, $profileFolder) {
    $folder = $start
    while ($folder -and $folder.TrimEnd('\').Length -gt 2 -and -not (Test-Same $folder $profileFolder)) {
        if (Test-Path -LiteralPath "$folder\harness.yaml") { return $folder }
        if (Test-Path -LiteralPath "$folder\.git") { return $folder }
        $folder = $folder.Substring(0, $folder.LastIndexOf('\'))
    }
    return $start
}

# A drive, the user's folder, or a folder around it: agents would reach far more than one project.
function Test-TooWide($folder, $profileFolder) {
    $inside = $profileFolder.TrimEnd('\') + '\'
    return $inside.StartsWith($folder.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or $folder.TrimEnd('\').Length -le 2
}

# C:\code\app -> /c/code/app. Each project keeps a path of its own, so "always allow" is remembered for one project only.
function ConvertTo-ContainerPath($folder) {
    return '/' + $folder.Substring(0, 1).ToLowerInvariant() + $folder.Substring(2).Replace('\', '/').TrimEnd('/')
}

function Get-DockerArguments($start, $profileFolder, $seccomp, $rest) {
    $project = Find-Project $start $profileFolder
    return @(
        'run', '--rm', '-it', '--init', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--security-opt', "seccomp=$seccomp",
        '-v', "${volume}:/home/node", '-v', "${project}:$(ConvertTo-ContainerPath $project)", '-w', (ConvertTo-ContainerPath $start), $image
    ) + $rest
}

# Loaded by the check in tools/windows_check.ps1: only the functions.
if ($env:HARNESS_PS1_TEST) { return }

$start = (Get-Location).ProviderPath
if ($start -notmatch '^[A-Za-z]:\\') { Stop-With 'open a folder on a drive such as C: first' }
if (Test-TooWide (Find-Project $start $env:USERPROFILE) $env:USERPROFILE) { Stop-With 'go into the folder of one project first, for example: cd C:\code\my-app' }
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Stop-With 'Docker Desktop is not installed' }
docker version *> $null
if ($LASTEXITCODE -ne 0) { Stop-With 'Docker is not running; start Docker Desktop and try again' }
docker image inspect $image *> $null
if ($LASTEXITCODE -ne 0) { Stop-With 'the harness is not installed; run install.cmd again' }
$env:DOCKER_CLI_HINTS = 'false'
$arguments = Get-DockerArguments $start $env:USERPROFILE (Join-Path $PSScriptRoot 'seccomp.json') $args
& docker $arguments
exit $LASTEXITCODE
