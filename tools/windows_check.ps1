# Checks the path logic of the Windows scripts by hand, with any PowerShell (also on Linux): pwsh tools/windows_check.ps1
$env:HARNESS_PS1_TEST = '1'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'windows/harness.ps1')
. (Join-Path $root 'windows/install.ps1')
$script:failed = 0
function Check($name, $got, $wanted) {
    if ("$got" -cne "$wanted") { $script:failed++; Write-Host "FAIL $name`n  got    $got`n  wanted $wanted" } else { Write-Host "ok   $name" }
}
$there = @()
function Test-Path { param($LiteralPath) return $script:there -contains $LiteralPath }
$me = 'C:\Users\An Le'

$there = @('C:\code\app\harness.yaml', 'C:\code\app\.git')
Check 'the project is found from below' (Find-Project 'C:\code\app\src\ui' $me) 'C:\code\app'
$there = @('C:\code\.git', 'C:\code\harness.yaml', 'C:\code\app\.git')
Check 'the search stops at the git root' (Find-Project 'C:\code\app\src' $me) 'C:\code\app'
$there = @("$me\harness.yaml", "$me\.git", 'C:\Users\.git')
Check 'the search stops before the user folder' (Find-Project "$me\app\src" $me) "$me\app\src"
$there = @()
Check 'a plain folder is itself' (Find-Project 'D:\app' $me) 'D:\app'
Check 'the root of a drive ends the search' (Find-Project 'D:\' $me) 'D:\'

foreach ($wide in 'C:\', 'D:\', 'C:\Users', $me, 'c:\users\an le', "$me\") { Check "too wide: $wide" (Test-TooWide $wide $me) 'True' }
foreach ($fine in "$me\app", 'C:\code', 'C:\Users\An', 'D:\x') { Check "fine: $fine" (Test-TooWide $fine $me) 'False' }

Check 'container path' (ConvertTo-ContainerPath 'C:\code\My App') '/c/code/My App'
$there = @('C:\code\app\harness.yaml')
$made = Get-DockerArguments 'C:\code\app\src' $me 'C:\h\seccomp.json' @('--task-file', 'my request.md')
Check 'one project is mounted at its own path' ($made -contains 'C:\code\app:/c/code/app') 'True'
Check 'it starts where the user is' $made[[array]::IndexOf($made, '-w') + 1] '/c/code/app/src'
Check 'the arguments of the user come last' ($made[-3..-1] -join '|') 'agent-harness|--task-file|my request.md'

Check 'PATH gets the folder' (Add-ToPath '%USERPROFILE%\bin;C:\x' 'C:\h') '%USERPROFILE%\bin;C:\x;C:\h'
Check 'PATH gets it only once' ($null -eq (Add-ToPath 'C:\x;c:\H\' 'C:\h')) 'True'
Check 'an empty PATH' (Add-ToPath '' 'C:\h') 'C:\h'
if ($script:failed) { Write-Host "$($script:failed) failed"; exit 1 }
Write-Host 'all ok'
