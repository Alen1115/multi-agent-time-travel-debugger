# MATD one-line install (Windows PowerShell):
#   irm https://raw.githubusercontent.com/Alen1115/multi-agent-time-travel-debugger/main/install.ps1 | iex
$Repo = "Alen1115/multi-agent-time-travel-debugger"
$Dest = Join-Path $env:LOCALAPPDATA "Programs\matd"
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
Write-Host "Downloading matd-windows-x86_64.exe ..."
Invoke-WebRequest "https://github.com/$Repo/releases/latest/download/matd-windows-x86_64.exe" -OutFile (Join-Path $Dest "matd.exe")
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$Dest*") {
  [Environment]::SetEnvironmentVariable("Path", "$UserPath;$Dest", "User")
  Write-Host "Added $Dest to your PATH (open a new terminal)."
}
Write-Host "Installed: $Dest\matd.exe"
Write-Host "Try it:    matd help"
